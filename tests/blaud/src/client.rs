// Adapted from Mittelblau 9804a7e tests/interop (GPL-3.0-or-later).
use crate::client_error;
use anyhow::{Context, Result, ensure};
use blaud::adapter::fixtures::{TENANT, USER};
use blaud::profiles::*;
use himmelblau::{
    auth::{AuthOption, MFAAuthContinue, PublicClientApplication},
    error::MsalError,
};
use mittelblau::crypto::url64;
use openssl::{hash::MessageDigest, pkey::PKey, sign::Signer};
use serde_json::{Value, json};
use std::{
    fs,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
pub fn request_rows(directory: &Path) -> Result<Vec<Value>> {
    fs::read_to_string(directory.join("requests.jsonl"))?
        .lines()
        .map(|line| serde_json::from_str(line).map_err(Into::into))
        .collect()
}
pub const CLIENT_TIMEOUT: Duration = Duration::from_secs(30);
pub const GRAPH: &str = "https://graph.microsoft.com";
pub fn authority() -> String {
    format!("https://login.microsoftonline.com/{TENANT}")
}
pub fn app() -> Result<PublicClientApplication> {
    PublicClientApplication::new(
        "29d9ed98-a469-4536-ade2-f981bc1d605e",
        Some(&authority()),
        CLIENT_TIMEOUT,
    )
    .map_err(client_error)
}
pub fn http() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .timeout(CLIENT_TIMEOUT)
        .default_headers(reqwest::header::HeaderMap::from_iter([(
            reqwest::header::HeaderName::from_static("x-mittelblau-driver"),
            reqwest::header::HeaderValue::from_static("fixture"),
        )]))
        .redirect(reqwest::redirect::Policy::none())
        .build()?)
}
pub fn totp() -> Result<String> {
    let mut now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    if now % 30 > 25 {
        std::thread::sleep(Duration::from_secs(31 - now % 30));
        now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    }
    let key = PKey::hmac(b"12345678901234567890")?;
    let mut signer = Signer::new(MessageDigest::sha1(), &key)?;
    let digest = signer.sign_oneshot_to_vec(&(now / 30).to_be_bytes())?;
    let offset = (digest[19] & 15) as usize;
    Ok(format!(
        "{:06}",
        (u32::from_be_bytes(digest[offset..offset + 4].try_into()?) & 0x7fff_ffff) % 1_000_000
    ))
}
pub fn fido_assertion(directory: &Path, flow: &MFAAuthContinue, count: u32) -> Result<String> {
    let challenge = flow
        .fido_challenge
        .as_ref()
        .context("missing FIDO challenge")?;
    let client = serde_json::to_vec(
        &json!({"type":"webauthn.get","challenge":url64(challenge.as_bytes()),"origin":"https://login.microsoftonline.com","crossOrigin":false}),
    )?;
    let mut auth = openssl::sha::sha256(b"login.microsoftonline.com").to_vec();
    auth.push(5);
    auth.extend(count.to_be_bytes());
    let private = PKey::private_key_from_pem(&fs::read(directory.join("fido.key"))?)?;
    let mut signer = Signer::new(MessageDigest::sha256(), &private)?;
    signer.update(&auth)?;
    signer.update(&openssl::sha::sha256(&client))?;
    Ok(json!({"id":url64(b"smoke-security-key"),"clientDataJSON":url64(&client),"authenticatorData":url64(&auth),"signature":url64(&signer.sign_to_vec()?)}).to_string())
}
pub async fn run(directory: &Path, scenario: &str) -> Result<()> {
    if scenario.starts_with("authenticator-") {
        return crate::authenticator::run(directory, scenario).await;
    }
    if scenario == "broker" {
        return crate::broker::run(directory).await;
    }
    if scenario == "rejections" {
        return rejections(directory).await;
    }
    let app = app()?;
    if scenario == "password" {
        return password_and_pkce(&app, directory).await;
    }
    if scenario == "device" {
        return device(&app, directory).await;
    }
    let password = if scenario == "password-change" {
        app.handle_password_change(USER, PASSWORD, NEW_PASSWORD)
            .await
            .map_err(client_error)?;
        NEW_PASSWORD
    } else {
        PASSWORD
    };
    let method = match scenario {
        "totp" | "password-change" => "PhoneAppOTP",
        "sms" => "OneWaySMS",
        "email" => "EmailOTP",
        "telephony" => "ConsolidatedTelephony",
        "voice" | "voice-denied" => "TwoWayVoiceOffice",
        "voice-mobile" => "TwoWayVoiceMobile",
        "voice-alternate" => "TwoWayVoiceAlternateMobile",
        "tap" | "tap-stepup" => "AccessPass",
        "fido" => "FidoKey",
        _ => anyhow::bail!("unknown client scenario"),
    };
    let mut options = vec![AuthOption::NoDAGFallback, AuthOption::ForceMFA];
    if scenario == "fido" {
        options.push(AuthOption::PasswordlessSecurityKey);
    }
    let mut flow = app
        .initiate_acquire_token_by_mfa_flow(
            USER,
            Some(password),
            vec!["https://graph.microsoft.com/User.Read"],
            None,
            &options,
            None,
            Some(method),
        )
        .await
        .map_err(client_error)?;
    ensure!(
        flow.mfa_method() == method,
        "unexpected fallback/method {}",
        flow.mfa_method()
    );
    let token = if scenario.starts_with("voice") {
        ensure!(
            matches!(
                app.acquire_token_by_mfa_flow(USER, None, Some(1), &mut flow)
                    .await,
                Err(MsalError::MFAPollContinue)
            ),
            "first voice poll must remain pending"
        );
        tokio::time::sleep(Duration::from_secs(5)).await;
        let denial_mark = request_rows(directory)?.len();
        let result = app
            .acquire_token_by_mfa_flow(USER, None, Some(2), &mut flow)
            .await;
        if scenario == "voice-denied" {
            ensure!(
                matches!(result, Err(MsalError::AuthorizationDenied)),
                "voice denial did not return AuthorizationDenied"
            );
            ensure!(
                request_rows(directory)?[denial_mark..]
                    .iter()
                    .any(|row| row["path"] == "/common/SAS/EndAuth"
                        && row["status"] == 200
                        && row["auth_method"] == "TwoWayVoiceOffice"
                        && row["auth_success"] == false
                        && row["auth_result"] == "AuthenticationFailed"),
                "voice denial has no new terminal server rejection"
            );
            return Ok(());
        }
        result.map_err(client_error)?
    } else {
        if matches!(scenario, "totp" | "sms" | "telephony" | "email") {
            ensure!(
                matches!(
                    app.acquire_token_by_mfa_flow(USER, Some("invalid"), None, &mut flow)
                        .await,
                    Err(MsalError::MFAInvalidCode(_))
                ),
                "wrong OTP must be a recoverable code rejection"
            );
        }
        let data = match scenario {
            "tap" | "tap-stepup" => TAP.into(),
            "sms" | "telephony" | "email" => fs::read_to_string(directory.join("delivered-code"))?,
            "fido" => fido_assertion(directory, &flow, 1)?,
            _ => totp()?,
        };
        app.acquire_token_by_mfa_flow(USER, Some(&data), None, &mut flow)
            .await
            .map_err(client_error)?
    };
    ensure!(
        token.amr_mfa().map_err(client_error)?,
        "missing MFA assurance"
    );
    let refreshed = app
        .acquire_token_by_refresh_token(
            &token.refresh_token,
            vec!["https://graph.microsoft.com/User.Read"],
        )
        .await
        .map_err(client_error)?;
    ensure!(
        refreshed.amr_mfa().map_err(client_error)?,
        "refresh lost MFA assurance"
    );
    if scenario == "tap" {
        let mark = request_rows(directory)?.len();
        ensure!(
            matches!(
                app.initiate_acquire_token_by_mfa_flow(
                    USER,
                    None,
                    vec![],
                    None,
                    &[AuthOption::NoDAGFallback],
                    None,
                    None
                )
                .await,
                // Consumed TAP disappears from credential discovery. With no other
                // passwordless method, native authentication disables fallback.
                Err(MsalError::MFADAGFallbackDisabled)
            ),
            "consumed TAP did not become unavailable"
        );
        ensure!(
            request_rows(directory)?[mark..]
                .iter()
                .any(|r| r["path"] == "/common/GetCredentialType"
                    && r["status"] == 200
                    && r["tap_available"] == false),
            "TAP availability was not checked by the server"
        );
    }
    if scenario == "fido" {
        // No passwordless flag: exercise password + FidoKey from ConvergedTFA.
        let mut flow = app
            .initiate_acquire_token_by_mfa_flow(
                USER,
                Some(PASSWORD),
                vec!["https://graph.microsoft.com/User.Read"],
                None,
                &[AuthOption::NoDAGFallback, AuthOption::ForceMFA],
                None,
                Some("FidoKey"),
            )
            .await
            .map_err(client_error)?;
        let assertion = fido_assertion(directory, &flow, 2)?;
        let token = app
            .acquire_token_by_mfa_flow(USER, Some(&assertion), None, &mut flow)
            .await
            .map_err(client_error)?;
        ensure!(
            token.amr_mfa().map_err(client_error)?,
            "second-factor FIDO lost MFA"
        );
    }
    Ok(())
}
async fn password_and_pkce(app: &PublicClientApplication, directory: &Path) -> Result<()> {
    let mark = request_rows(directory)?.len();
    ensure!(
        matches!(app.acquire_token_by_username_password(
            USER,
            "wrong",
            vec!["https://graph.microsoft.com/User.Read"]
        )
        .await, Err(MsalError::AcquireTokenFailed(ref error)) if error.error == "invalid_grant"),
        "wrong password did not produce invalid_grant"
    );
    ensure!(
        request_rows(directory)?[mark..]
            .iter()
            .any(|r| r["method"] == "POST" && r["status"] == 400 && r["grant_type"] == "password"),
        "no new password-grant rejection"
    );
    let token = app
        .acquire_token_by_username_password(
            USER,
            PASSWORD,
            vec!["https://graph.microsoft.com/User.Read"],
        )
        .await
        .map_err(client_error)?;
    ensure!(
        !token.amr_mfa().map_err(client_error)? && !token.amr_ngcmfa().map_err(client_error)?,
        "password became MFA"
    );
    let refreshed = app
        .acquire_token_by_refresh_token(
            &token.refresh_token,
            vec!["https://graph.microsoft.com/User.Read"],
        )
        .await
        .map_err(client_error)?;
    ensure!(
        !refreshed.amr_mfa().map_err(client_error)?,
        "refresh elevated password assurance"
    );
    let mut flow = app
        .initiate_acquire_token_by_mfa_flow(
            USER,
            Some(PASSWORD),
            vec!["https://graph.microsoft.com/User.Read"],
            None,
            &[AuthOption::NoDAGFallback],
            None,
            None,
        )
        .await
        .map_err(client_error)?;
    ensure!(
        flow.auth_code.is_some(),
        "optional-MFA sign-in failed to return code"
    );
    app.acquire_token_by_mfa_flow(USER, None, None, &mut flow)
        .await
        .map_err(client_error)?;
    let flow = app
        .initiate_authorization_code_pkce_flow(
            vec!["https://graph.microsoft.com/User.Read"],
            "msauth://Microsoft.AAD.BrokerPlugin",
        )
        .map_err(client_error)?;
    let client = http()?;
    let response = client.get(flow.auth_url()).send().await?;
    ensure!(response.status().is_success(), "authorize failed");
    let text = response.text().await?;
    let config: Value = serde_json::from_str(
        text.split_once("$Config=")
            .context("missing config")?
            .1
            .split_once(";\n")
            .context("bad config")?
            .0,
    )?;
    let response = client
        .post(config["urlPost"].as_str().context("missing login url")?)
        .form(&[
            ("login", USER),
            ("passwd", PASSWORD),
            ("ctx", config["sCtx"].as_str().unwrap()),
            ("flowToken", config["sFT"].as_str().unwrap()),
            ("canary", config["canary"].as_str().unwrap()),
        ])
        .send()
        .await?;
    ensure!(response.status().is_redirection(), "PKCE login failed");
    let redirect = response.headers()["location"].to_str()?;
    // Rejected redirects must not redeem or consume the still-valid code.
    let malformed_mark = request_rows(directory)?.len();
    for mutation in ["missing-state", "wrong-state", "missing-code"] {
        let mut altered = url::Url::parse(redirect)?;
        let mut pairs: Vec<(String, String)> = altered.query_pairs().into_owned().collect();
        if mutation == "missing-state" {
            pairs.retain(|(k, _)| k != "state");
        }
        if mutation == "missing-code" {
            pairs.retain(|(k, _)| k != "code");
        }
        if mutation == "wrong-state" {
            for (key, value) in &mut pairs {
                if key == "state" {
                    *value = "unrelated-state".into();
                }
            }
        }
        altered.set_query(None);
        altered.query_pairs_mut().extend_pairs(pairs);
        ensure!(
            matches!(
                app.acquire_token_by_authorization_code_pkce_flow(&flow, altered.as_str())
                    .await,
                Err(MsalError::InvalidParse(_))
            ),
            "PKCE redirect validation accepted {mutation}"
        );
    }
    ensure!(
        matches!(app.acquire_token_by_authorization_code_pkce_flow(&flow,
        "https://example.test/callback?error=access_denied").await,
        Err(MsalError::AcquireTokenFailed(ref e)) if e.error == "access_denied"),
        "OAuth authorization denial was not surfaced"
    );
    ensure!(
        !request_rows(directory)?[malformed_mark..]
            .iter()
            .any(|row| row["method"] == "POST"
                && row["grant_type"] == "authorization_code"
                && row["path"]
                    .as_str()
                    .is_some_and(|path| path.ends_with("/token"))),
        "malformed callback sent a token request"
    );
    let token = app
        .acquire_token_by_authorization_code_pkce_flow(&flow, redirect)
        .await
        .map_err(client_error)?;
    ensure!(
        !token.amr_mfa().map_err(client_error)?,
        "PKCE password became MFA"
    );
    let replay_mark = request_rows(directory)?.len();
    ensure!(
        matches!(app.acquire_token_by_authorization_code_pkce_flow(&flow, redirect).await,
                 Err(MsalError::AcquireTokenFailed(ref error)) if error.error == "invalid_grant"),
        "authorization code replay did not return invalid_grant"
    );
    ensure!(
        request_rows(directory)?[replay_mark..]
            .iter()
            .any(|row| row["method"] == "POST"
                && row["status"] == 400
                && row["path"]
                    .as_str()
                    .is_some_and(|path| path.ends_with("/token"))
                && row["grant_type"] == "authorization_code"),
        "authorization code replay has no new server rejection witness"
    );
    Ok(())
}
async fn device(app: &PublicClientApplication, directory: &Path) -> Result<()> {
    let user = app
        .acquire_token_by_username_password(
            USER,
            PASSWORD,
            vec!["https://graph.microsoft.com/User.Read"],
        )
        .await
        .map_err(client_error)?;
    let flow = app
        .initiate_device_flow(vec!["https://graph.microsoft.com/User.Read"])
        .await
        .map_err(client_error)?;
    ensure!(
        matches!(app.acquire_token_by_device_flow(flow.clone()).await,Err(MsalError::AcquireTokenFailed(error)) if error.error=="authorization_pending"),
        "missing pending response"
    );
    ensure!(
        matches!(app.acquire_token_by_device_flow(flow.clone()).await,Err(MsalError::AcquireTokenFailed(error)) if error.error=="slow_down"),
        "missing slowdown response"
    );
    let response = http()?
        .post("https://login.microsoftonline.com/common/device")
        .bearer_auth(user.access_token.as_ref().context("access token")?)
        .form(&[
            ("user_code", flow.user_code.as_str()),
            ("decision", "approve"),
        ])
        .send()
        .await?;
    ensure!(response.status().is_success(), "approval failed");
    tokio::time::sleep(Duration::from_secs(10)).await;
    let token = app
        .acquire_token_by_device_flow(flow.clone())
        .await
        .map_err(client_error)?;
    ensure!(
        !token.amr_mfa().map_err(client_error)?,
        "device token elevated assurance"
    );
    let replay_mark = request_rows(directory)?.len();
    ensure!(
        matches!(app.acquire_token_by_device_flow(flow).await,
                 Err(MsalError::AcquireTokenFailed(ref error)) if error.error == "invalid_grant"),
        "device code replay did not return invalid_grant"
    );
    ensure!(
        request_rows(directory)?[replay_mark..]
            .iter()
            .any(|row| row["method"] == "POST"
                && row["status"] == 400
                && row["path"]
                    .as_str()
                    .is_some_and(|path| path.ends_with("/token"))
                && row["grant_type"] == "urn:ietf:params:oauth:grant-type:device_code"),
        "device code replay has no new server rejection witness"
    );
    let flow = app
        .initiate_device_flow(vec!["https://graph.microsoft.com/User.Read"])
        .await
        .map_err(client_error)?;
    http()?
        .post("https://login.microsoftonline.com/common/device")
        .bearer_auth(user.access_token.as_ref().unwrap())
        .form(&[("user_code", flow.user_code.as_str()), ("decision", "deny")])
        .send()
        .await?
        .error_for_status()?;
    ensure!(
        matches!(app.acquire_token_by_device_flow(flow).await,Err(MsalError::AcquireTokenFailed(error)) if error.error=="access_denied"),
        "device denial ignored"
    );
    Ok(())
}
async fn rejections(_directory: &Path) -> Result<()> {
    crate::broker::rejections().await
}
