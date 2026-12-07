// Test-only fixture adapted from Mittelblau 9804a7e tests/support/mod.rs (GPL-3.0-or-later).
//! Disposable test identities and PKI. Never compiled into the shared library.
use anyhow::Result;
use mittelblau::{
    crypto::*,
    server::{ClientConfig, ServerConfig},
};
use openssl::{
    asn1::Asn1Time,
    bn::{BigNum, MsbOption},
    hash::MessageDigest,
    pkey::{PKey, Private, Public},
    x509::{
        X509, X509NameBuilder,
        extension::{
            AuthorityKeyIdentifier, BasicConstraints, KeyUsage, SubjectAlternativeName,
            SubjectKeyIdentifier,
        },
    },
};
use serde_json::json;
use std::{fs, os::unix::fs::OpenOptionsExt, path::Path};
fn now() -> Result<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs())
}
fn certificate(
    key: &PKey<Public>,
    ca: Option<&X509>,
    signer: &PKey<Private>,
    cn: &str,
    root: bool,
    hosts: &[String],
) -> Result<X509> {
    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_text("CN", cn)?;
    let name = name.build();
    let mut builder = X509::builder()?;
    builder.set_version(2)?;
    let mut serial = BigNum::new()?;
    serial.rand(128, MsbOption::MAYBE_ZERO, false)?;
    let serial = serial.to_asn1_integer()?;
    builder.set_serial_number(&serial)?;
    builder.set_subject_name(&name)?;
    builder.set_issuer_name(ca.map_or(name.as_ref(), |ca| ca.subject_name()))?;
    builder.set_pubkey(key)?;
    let before = Asn1Time::from_unix(now()? as i64 - 300)?;
    builder.set_not_before(&before)?;
    let after = Asn1Time::days_from_now(2)?;
    builder.set_not_after(&after)?;
    if root {
        builder.append_extension(BasicConstraints::new().critical().ca().build()?)?;
        builder.append_extension(
            KeyUsage::new()
                .critical()
                .key_cert_sign()
                .crl_sign()
                .build()?,
        )?;
    } else {
        builder.append_extension(BasicConstraints::new().critical().build()?)?;
        builder.append_extension(
            KeyUsage::new()
                .critical()
                .digital_signature()
                .key_encipherment()
                .build()?,
        )?;
    }
    if !hosts.is_empty() {
        let mut san = SubjectAlternativeName::new();
        for host in hosts {
            san.dns(host);
        }
        let extension = san.build(&builder.x509v3_context(ca.map(|v| v.as_ref()), None))?;
        builder.append_extension(extension)?;
    }
    let ski =
        SubjectKeyIdentifier::new().build(&builder.x509v3_context(ca.map(|v| v.as_ref()), None))?;
    builder.append_extension(ski)?;
    if ca.is_some() {
        let aki = AuthorityKeyIdentifier::new()
            .keyid(true)
            .build(&builder.x509v3_context(ca.map(|v| v.as_ref()), None))?;
        builder.append_extension(aki)?;
    }
    builder.sign(signer, MessageDigest::sha256())?;
    Ok(builder.build())
}

pub const DOMAIN: &str = "example.test";
pub const USER: &str = "tux@example.test";
pub const TENANT: &str = "6973bb37-65f8-440e-b39e-dd57da64f6cf";
pub const OID: &str = "d0f8b3a7-1c2e-4f5a-9b6c-7d8e9f0a1b2c";
pub const GROUP: &str = "9921a5b0-a2b7-4fcb-a61e-20525f341d60";
pub const DEVICE: &str = "f1a8af55-bccb-4315-bc61-cd713d950dc1";
pub const TAP: &str = "CI-Temporary-Access-Pass";
pub const HOSTS: [&str; 4] = [
    "login.microsoftonline.com",
    "enterpriseregistration.windows.net",
    "graph.microsoft.com",
    "odc.officeapps.live.com",
];

pub fn fixture() -> ServerConfig {
    ServerConfig {
        domain: DOMAIN.into(),
        user: USER.into(),
        tenant: TENANT.into(),
        oid: OID.into(),
        group: GROUP.into(),
        device: DEVICE.into(),
        tap: TAP.into(),
        display_name: "CI Tux".into(),
        group_name: "ci-users".into(),
        extra_groups: vec![(
            "11111111-2222-4333-8444-555555555555".into(),
            "ci-unrelated".into(),
        )],
        group_page_size: 1,
        hosts: HOSTS.iter().map(|v| v.to_string()).collect(),
        clients: [
            "ci",
            "client",
            "29d9ed98-a469-4536-ade2-f981bc1d605e",
            "b743a22d-6705-4147-8670-d92fa515ee2b",
            "d7b530a4-7680-4c23-a8bf-c52c121d2e87",
        ]
        .into_iter()
        .map(|id| ClientConfig {
            client_id: id.into(),
            redirect_uris: if matches!(id, "ci" | "client") {
                vec!["https://example.test/callback".into()]
            } else {
                vec![
                    "https://login.microsoftonline.com/common/oauth2/nativeclient".into(),
                    "ms-aadj-redir://auth/drs".into(),
                    "msauth://Microsoft.AAD.BrokerPlugin".into(),
                    "companyportal://com.microsoft.CompanyPortal".into(),
                    "himmelblau://Himmelblau.EntraId.BrokerPlugin".into(),
                ]
            },
            permissions: std::collections::HashMap::from([
                (
                    "https://graph.microsoft.com".into(),
                    vec!["User.Read".into(), "GroupMember.Read.All".into()],
                ),
                (
                    "01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9".into(),
                    vec!["user_impersonation".into()],
                ),
            ]),
            allow_prt: matches!(id, "ci" | "29d9ed98-a469-4536-ade2-f981bc1d605e"),
        })
        .collect(),
    }
}
/// Generate fresh CI-only CA/TLS material and the fixture's public configuration.
pub fn make_pki(directory: &Path) -> Result<()> {
    make_pki_with(directory, write_pki)
}

fn make_pki_with(directory: &Path, write_pki: impl FnOnce(&Path) -> Result<()>) -> Result<()> {
    fs::create_dir_all(directory)?;
    anyhow::ensure!(
        fs::read_dir(directory)?.next().is_none(),
        "fixture output directory must be empty"
    );
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(directory.join(".fixture-owner"))?;
    let owner = directory.join(".fixture-owner");
    let mut published = Vec::new();
    let result: Result<()> = (|| {
        let staging = tempfile::tempdir_in(directory)?;
        write_pki(staging.path())?;
        for entry in fs::read_dir(staging.path())? {
            let entry = entry?;
            let target = directory.join(entry.file_name());
            fs::rename(entry.path(), &target)?;
            published.push(target);
        }
        Ok(())
    })();
    if result.is_err() {
        for path in published {
            fs::remove_file(path)?;
        }
        fs::remove_file(owner)?;
    }
    result
}

fn write_pki(directory: &Path) -> Result<()> {
    let ca_key = certificate_key()?;
    let public = PKey::public_key_from_der(&ca_key.public_key_to_der()?)?;
    let ca = certificate(&public, None, &ca_key, "Himmelblau CI CA", true, &[])?;
    let server_key = certificate_key()?;
    let public = PKey::public_key_from_der(&server_key.public_key_to_der()?)?;
    let server = certificate(
        &public,
        Some(&ca),
        &ca_key,
        HOSTS[0],
        false,
        &fixture().hosts,
    )?;
    fs::write(directory.join("ca.pem"), ca.to_pem()?)?;
    fs::write(directory.join("server.pem"), server.to_pem()?)?;
    for (name, key) in [("ca.key", ca_key), ("server.key", server_key)] {
        use std::io::Write;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(directory.join(name))?;
        file.write_all(&key.private_key_to_pem_pkcs8()?)?;
    }
    fs::write(
        directory.join("fixture.json"),
        serde_json::to_vec_pretty(&json!({
        "domain":DOMAIN, "user":USER, "tenant":TENANT, "oid":OID,
        "group":GROUP, "device":DEVICE, "tap":TAP, "hosts":HOSTS}))?,
    )?;
    Ok(())
}

#[cfg(test)]
mod creation_tests {
    use super::*;
    #[test]
    fn failed_initialization_releases_its_claim_and_partial_output() -> Result<()> {
        let root = tempfile::tempdir()?;
        let result = make_pki_with(root.path(), |directory| {
            fs::write(directory.join("server.pem"), b"partial")?;
            anyhow::bail!("simulated certificate write failure");
        });
        assert!(result.is_err());
        assert!(fs::read_dir(root.path())?.next().is_none());
        make_pki(root.path())?;
        assert!(make_pki(root.path()).is_err());
        Ok(())
    }

    #[test]
    fn repeated_initialization_never_overwrites_existing_certificates() -> Result<()> {
        let root = tempfile::tempdir()?;
        make_pki(root.path())?;
        let old = fs::read(root.path().join("ca.pem"))?;
        assert!(make_pki(root.path()).is_err());
        assert_eq!(fs::read(root.path().join("ca.pem"))?, old);
        let cert = X509::from_pem(&old)?;
        let key = PKey::private_key_from_pem(&fs::read(root.path().join("ca.key"))?)?;
        assert!(cert.public_key()?.public_eq(&key));
        Ok(())
    }
}
