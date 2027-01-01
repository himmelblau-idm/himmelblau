//! Test policies use only Mittelblau's public API. No authentication shortcuts.
use crate::adapter::fixtures;
use anyhow::{Context, Result, ensure};
use mittelblau::{
    crypto::url64,
    server::{EntraServer, authentication::*},
};
use openssl::rsa::Rsa;
use openssl::{
    ec::{EcGroup, EcKey},
    nid::Nid,
    pkey::PKey,
};
use serde_json::Value;
use std::{
    collections::HashMap,
    fs,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

pub const PASSWORD: &str = "Smoke-test-password-42!";
pub const TAP: &str = fixtures::TAP;
pub const NEW_PASSWORD: &str = "Changed-smoke-test-password-43!";
pub const TOTP_SECRET: &[u8] = b"12345678901234567890";
pub fn initialize(directory: &Path) -> Result<()> {
    fixtures::make_pki(directory)?;
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let key = PKey::from_ec_key(EcKey::generate(&group)?)?;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(directory.join("fido.key"))?
        .write_all(&key.private_key_to_pem_pkcs8()?)?;
    let key = PKey::from_rsa(Rsa::generate(2048)?)?;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(directory.join("fido-rsa.key"))?
        .write_all(&key.private_key_to_pem_pkcs8()?)?;
    Ok(())
}
struct Delivery {
    directory: PathBuf,
    denied: bool,
    failure: bool,
    immediate: bool,
    polls: Mutex<HashMap<String, (usize, String, bool)>>,
}
impl DeliveryProvider for Delivery {
    fn send(&self, _: &str, method: &str, transaction: &str, code: &str) -> Result<()> {
        ensure!(!self.failure, "test delivery unavailable");
        let notification = method == "PhoneAppNotification";
        let path = self.directory.join(if notification {
            "authenticator-delivery.json"
        } else {
            "delivered-code"
        });
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        if notification {
            serde_json::to_writer(
                &mut file,
                &serde_json::json!({"transaction":transaction,"number":code}),
            )?;
        } else {
            file.write_all(code.as_bytes())?;
        }
        self.polls
            .lock()
            .unwrap()
            .insert(transaction.into(), (0, code.into(), notification));
        Ok(())
    }
    fn poll(&self, transaction: &str) -> Result<DeliveryStatus> {
        let mut polls = self.polls.lock().unwrap();
        let (count, number, notification) = polls
            .get_mut(transaction)
            .context("unknown delivery transaction")?;
        *count += 1;
        if *count == 1 && !(*notification && self.immediate) {
            return Ok(DeliveryStatus::Pending);
        }
        if *notification {
            let path = self.directory.join("authenticator-action.json");
            let action: Value = match fs::read(path)
                .ok()
                .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            {
                Some(action) => action,
                None => return Ok(DeliveryStatus::Pending),
            };
            if action["transaction"].as_str() != Some(transaction) {
                return Ok(DeliveryStatus::Pending);
            }
            return Ok(
                if action["number"].as_str() != Some(number.as_str())
                    || action["decision"] == "deny"
                {
                    DeliveryStatus::Denied
                } else if action["decision"] == "approve" {
                    DeliveryStatus::Approved
                } else {
                    DeliveryStatus::Pending
                },
            );
        }
        Ok(if self.denied {
            DeliveryStatus::Denied
        } else {
            DeliveryStatus::Approved
        })
    }
}
pub fn backend(directory: &Path, name: &str) -> Result<EntraServer> {
    let scenarios: Vec<Value> = serde_json::from_str(include_str!(
        "../../../.github/scripts/auth_smoke_scenarios.json"
    ))?;
    let scenario = scenarios
        .iter()
        .find(|s| s["name"] == name)
        .context("unknown authentication scenario")?;
    let mut config = fixtures::fixture();
    if scenario["driver"] == "sdk" {
        for client in &mut config.clients {
            client
                .permissions
                .get_mut("https://graph.microsoft.com")
                .unwrap()
                .extend(["User.Read.All".into(), "Group.Read.All".into()]);
        }
    }
    let clock_file = directory.join("clock-offset");
    let mut server = EntraServer::with_clock(directory, config, move || {
        let offset = if clock_file.exists() {
            fs::read_to_string(&clock_file)?.parse::<u64>()?
        } else {
            0
        };
        Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() + offset)
    })?;
    if matches!(
        name,
        "normal" | "fallback" | "fallback-consent" | "tap-legacy-wrong-length"
    ) {
        return Ok(server);
    }
    let method = scenario["method"].as_str().unwrap_or("");
    let multiple = scenario["multiple_methods"] == true;
    let mut policy = AuthenticationPolicy {
        password: if scenario["primary"] == "fido" {
            None
        } else {
            Some(Password::new(PASSWORD)?)
        },
        legacy_tap: false,
        tap_passwordless: false,
        require_mfa: true,
        ..Default::default()
    };
    if method == "PhoneAppOTP" || multiple {
        policy.totp = Some(Totp::new(TOTP_SECRET)?);
    }
    if method == "AccessPass" || multiple {
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let (starts, expires) = match scenario["tap"].as_str() {
            Some("expired") => (now - 120, now - 60),
            Some("future") => (now + 3600, now + 7200),
            _ => (now - 1, now + 3600),
        };
        if scenario["tap"] != "disabled" {
            policy.tap = Some(TemporaryAccessPass::new(
                fixtures::TAP,
                starts,
                expires,
                scenario["tap_single_use"].as_bool().unwrap_or(true),
            )?);
        }
    }
    if method == "FidoKey" || multiple {
        let key = PKey::private_key_from_pem(&fs::read(directory.join(
            if scenario["key_algo"] == "rsa" {
                "fido-rsa.key"
            } else {
                "fido.key"
            },
        ))?)?;
        policy.security_keys = vec![SecurityKey {
            credential_id: url64(b"smoke-security-key"),
            public_key_der: key.public_key_to_der()?,
            rp_id: fixtures::HOSTS[0].into(),
            origins: vec![format!("https://{}", fixtures::HOSTS[0])],
            user_handle: None,
            sign_count: 0,
            require_user_verification: true,
        }];
    }
    if method.starts_with("TwoWayVoice")
        || matches!(
            method,
            "OneWaySMS" | "ConsolidatedTelephony" | "EmailOTP" | "PhoneAppNotification"
        )
        || scenario["remote_ngc"] == true
        || scenario["primary"] == "authenticator"
        || multiple
    {
        policy.delivery_methods = vec![DeliveryMethod {
            id: if multiple {
                "OneWaySMS"
            } else if matches!(method, "PhoneAppOTP" | "AccessPass" | "FidoKey" | "") {
                "PhoneAppNotification"
            } else {
                method
            }
            .into(),
            display: "***1234".into(),
        }];
        if multiple {
            policy.delivery_methods.push(DeliveryMethod {
                id: "EmailOTP".into(),
                display: "u***@example.test".into(),
            });
        }
        if (method == "PhoneAppNotification"
            || scenario["remote_ngc"] == true
            || scenario["primary"] == "authenticator")
            && !policy
                .delivery_methods
                .iter()
                .any(|m| m.id == "PhoneAppNotification")
        {
            policy.delivery_methods.push(DeliveryMethod {
                id: "PhoneAppNotification".into(),
                display: "Authenticator".into(),
            });
        }
        server.set_delivery_provider(Arc::new(Delivery {
            directory: directory.into(),
            denied: scenario["denied"] == true,
            failure: scenario["delivery_failure"] == true
                || scenario["push_delivery_failure"] == true,
            immediate: scenario["immediate_approval"] == true,
            polls: Mutex::new(HashMap::new()),
        }));
    }
    if let Some(required) = scenario["require_mfa"].as_bool() {
        policy.require_mfa = required;
    }
    policy.password_change_required = scenario["password_change"] == true;
    if scenario["primary"] == "tap" {
        policy.password = None;
        policy.tap_passwordless = true;
    }
    policy.remote_ngc = scenario["remote_ngc"] == true || scenario["primary"] == "authenticator";
    if scenario["primary"] == "authenticator" {
        policy.password = None;
    }
    if name == "broker" {
        policy.password = Some(Password::new(PASSWORD)?);
        policy.totp = Some(Totp::new(TOTP_SECRET)?);
        policy.tap = Some(TemporaryAccessPass::new(fixtures::TAP, 1, u64::MAX, false)?);
    }
    server.set_authentication(policy)?;
    if name == "rejections" {
        server.register_confidential_client(
            "ci",
            "interop-confidential-secret",
            HashMap::from([(
                "https://graph.microsoft.com".into(),
                vec!["User.Read.All".into()],
            )]),
        )?;
    }
    ensure!(!name.is_empty(), "scenario required");
    Ok(server)
}

#[cfg(test)]
mod notification_tests {
    use super::*;
    #[test]
    fn approval_is_bound_to_notification_transaction_and_matching_number() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let provider = Delivery {
            directory: directory.path().into(),
            denied: false,
            failure: false,
            immediate: false,
            polls: Mutex::new(HashMap::new()),
        };
        provider.send("user", "PhoneAppNotification", "a", "42")?;
        assert!(matches!(provider.poll("a")?, DeliveryStatus::Pending));
        for bytes in [b"".as_slice(), b"{\"transaction\":", b"invalid"] {
            fs::write(directory.path().join("authenticator-action.json"), bytes)?;
            assert!(matches!(provider.poll("a")?, DeliveryStatus::Pending));
        }
        fs::write(
            directory.path().join("authenticator-action.json"),
            r#"{"transaction":"b","number":"42","decision":"approve"}"#,
        )?;
        assert!(matches!(provider.poll("a")?, DeliveryStatus::Pending));
        fs::write(
            directory.path().join("authenticator-action.json"),
            r#"{"transaction":"a","number":"43","decision":"approve"}"#,
        )?;
        assert!(matches!(provider.poll("a")?, DeliveryStatus::Denied));
        provider.send("user", "PhoneAppNotification", "b", "55")?;
        assert!(matches!(provider.poll("b")?, DeliveryStatus::Pending));
        for bytes in [b"".as_slice(), b"{\"transaction\":", b"invalid"] {
            fs::write(directory.path().join("authenticator-action.json"), bytes)?;
            assert!(matches!(provider.poll("a")?, DeliveryStatus::Pending));
        }
        fs::write(
            directory.path().join("authenticator-action.json"),
            r#"{"transaction":"b","number":"55","decision":"approve"}"#,
        )?;
        assert!(matches!(provider.poll("b")?, DeliveryStatus::Approved));
        Ok(())
    }
}
