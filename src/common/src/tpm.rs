/*
 * Unix Azure Entra ID implementation
 * Copyright (C) William Brown <william@blackhats.net.au> and the Kanidm team 2018-2024
 * Copyright (C) David Mulder <dmulder@samba.org> 2024
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
use kanidm_hsm_crypto::provider::BoxedDynTpm;
#[cfg(not(feature = "tpm"))]
use kanidm_hsm_crypto::provider::SoftTpm;
use kanidm_hsm_crypto::structures::LoadableStorageKey;
use kanidm_hsm_crypto::AuthValue;
use std::error::Error;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use tokio::fs::File;
use tokio::io::AsyncReadExt;
use zeroize::{Zeroize, Zeroizing};

use crate::unix_config::HsmType;

/// Validates that the HSM PIN file path is within the expected directory
fn validate_hsm_pin_path(hsm_pin_path: &str) -> Result<PathBuf, Box<dyn Error>> {
    let path = Path::new(hsm_pin_path);
    if path
        .components()
        .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Invalid HSM PIN path component: {}", hsm_pin_path),
        )
        .into());
    }

    let canonical = path.canonicalize().or_else(|_| {
        // If the file doesn't exist yet, canonicalize the parent directory
        if let Some(parent) = path.parent() {
            let file_name = path.file_name().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("Invalid HSM PIN path: {}", hsm_pin_path),
                )
            })?;
            parent.canonicalize().map(|p| p.join(file_name))
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("Invalid HSM PIN path: {}", hsm_pin_path),
            ))
        }
    })?;

    // Accept the himmelblaud state directory (with and without the systemd
    // DynamicUser `/var/lib/private/` prefix) and the runtime credentials
    // directory that `LoadCredentialEncrypted=` materialises for the unit.
    const ALLOWED_PREFIXES: &[&str] = &[
        "/var/lib/himmelblaud",
        "/var/lib/private/himmelblaud",
        "/run/credentials/himmelblaud.service",
    ];
    if !ALLOWED_PREFIXES.iter().any(|p| canonical.starts_with(p))
        && !is_private_workspace_hsm_pin(&canonical)
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "HSM PIN path must be within one of {:?}, got: {}",
                ALLOWED_PREFIXES,
                canonical.display()
            ),
        )
        .into());
    }

    Ok(canonical)
}

/// The optional Flatpak stores its software-HSM material in its own persistent
/// data directory. This exception does not change native daemon defaults.
fn is_private_workspace_hsm_pin(path: &Path) -> bool {
    if std::env::var("FLATPAK_ID").as_deref() != Ok("org.himmelblau_idm.Workspace")
        || !Path::new("/.flatpak-info").is_file()
    {
        return false;
    }
    let Some(data_home) = std::env::var_os("XDG_DATA_HOME") else {
        return false;
    };
    let Ok(data_home) = Path::new(&data_home).canonicalize() else {
        return false;
    };
    let Ok(state) = data_home.join("himmelblau-workspace").canonicalize() else {
        return false;
    };
    if !state.starts_with(&data_home) || path != state.join("hsm-pin") {
        return false;
    }
    // Both the state directory and any existing PIN must belong to this app's
    // UID and exclude group/other access. The launcher creates them with 0077.
    let uid = unsafe { libc::geteuid() };
    let Ok(metadata) = std::fs::metadata(&state) else {
        return false;
    };
    if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o077 != 0 {
        return false;
    }
    match std::fs::metadata(path) {
        Ok(metadata) => metadata.is_file() && metadata.uid() == uid && metadata.mode() & 0o077 == 0,
        Err(error) => error.kind() == std::io::ErrorKind::NotFound,
    }
}

/// Returns whether a PIN path is provided as a decrypted systemd service credential.
pub fn is_systemd_credential(hsm_pin_path: &str) -> bool {
    let Some(credentials_directory) = std::env::var_os("CREDENTIALS_DIRECTORY") else {
        return false;
    };
    Path::new(hsm_pin_path).starts_with(Path::new(&credentials_directory))
}

pub fn decrypt_hsm_pin(hsm_pin_path: &str) -> Result<Zeroizing<Vec<u8>>, Box<dyn Error>> {
    let validated_path = validate_hsm_pin_path(hsm_pin_path)?;
    let mut child = Command::new("systemd-creds")
        .arg("decrypt")
        .arg("--name=hsm-pin")
        .arg(&validated_path)
        .arg("-")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;

    let mut stdout = child.stdout.take().ok_or({
        std::io::Error::other(format!(
            "Failed decrypting HSM PIN from {}",
            validated_path.display()
        ))
    })?;
    let mut buf = Vec::new();
    stdout.read_to_end(&mut buf)?;

    // Wait for child exit
    let status = child.wait()?;
    if !status.success() {
        let code = status.code().unwrap_or(-1);
        buf.zeroize();
        return Err(std::io::Error::other(format!(
            "Failed decrypting HSM PIN from {}: {}",
            validated_path.display(),
            code
        ))
        .into());
    }

    while buf.last().copied() == Some(b'\n') {
        buf.pop();
    }

    Ok(buf.into())
}

pub async fn read_hsm_pin(hsm_pin_path: &str) -> Result<Zeroizing<Vec<u8>>, Box<dyn Error>> {
    let validated_path = validate_hsm_pin_path(hsm_pin_path)?;

    if !validated_path.exists() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("HSM PIN file '{}' not found", validated_path.display()),
        )
        .into());
    }

    let mut file = File::open(&validated_path).await?;
    let mut contents = vec![];
    file.read_to_end(&mut contents).await?;
    Ok(contents.into())
}

pub async fn write_hsm_pin(hsm_pin_path: &str) -> Result<(), Box<dyn Error>> {
    let validated_path = validate_hsm_pin_path(hsm_pin_path)?;

    if !validated_path.exists() {
        let new_pin = AuthValue::generate().map_err(|hsm_err| {
            error!(?hsm_err, "Unable to generate new pin");
            std::io::Error::other("Unable to generate new pin")
        })?;

        std::fs::write(&validated_path, new_pin)?;

        info!("Generated new HSM pin");
    }

    Ok(())
}

#[cfg(feature = "tpm")]
pub fn open_tpm(tcti_name: &str) -> Option<BoxedDynTpm> {
    use kanidm_hsm_crypto::provider::{BoxedDynTpm, TssTpm};
    match TssTpm::new(tcti_name) {
        Ok(tpm) => {
            debug!("opened hw tpm");
            Some(BoxedDynTpm::new(tpm))
        }
        Err(tpm_err) => {
            error!(?tpm_err, "Unable to open requested tpm device");
            None
        }
    }
}

#[cfg(not(feature = "tpm"))]
pub fn open_tpm(_tcti_name: &str) -> Option<BoxedDynTpm> {
    error!("Hardware TPM supported was not enabled in this build. Unable to proceed");
    None
}

#[cfg(feature = "tpm")]
pub fn open_tpm_if_possible(tcti_name: &str) -> BoxedDynTpm {
    use kanidm_hsm_crypto::provider::{BoxedDynTpm, SoftTpm, TssTpm};
    match TssTpm::new(tcti_name) {
        Ok(tpm) => {
            debug!("opened hw tpm");
            BoxedDynTpm::new(tpm)
        }
        Err(tpm_err) => {
            warn!(
                ?tpm_err,
                "Unable to open requested tpm device, falling back to soft tpm"
            );
            BoxedDynTpm::new(SoftTpm::new())
        }
    }
}

#[cfg(not(feature = "tpm"))]
pub fn open_tpm_if_possible(_tcti_name: &str) -> BoxedDynTpm {
    debug!("opened soft tpm");
    BoxedDynTpm::new(SoftTpm::new())
}

#[doc(hidden)]
pub fn resolve_hsm_type(
    configured_hsm_type: &HsmType,
    existing_machine_key: Option<&LoadableStorageKey>,
) -> HsmType {
    match (configured_hsm_type, existing_machine_key) {
        (
            HsmType::TpmIfPossible,
            Some(
                LoadableStorageKey::SoftAes256GcmV1 { .. }
                | LoadableStorageKey::SoftAes256GcmV2 { .. },
            ),
        ) => HsmType::Soft,
        (HsmType::TpmIfPossible, Some(LoadableStorageKey::TpmAes128CfbV1 { .. })) => HsmType::Tpm,
        (configured_hsm_type, _) => configured_hsm_type.clone(),
    }
}

#[macro_export]
macro_rules! tpm_init {
    ($cfg:ident, $loadable_machine_key_fut:expr, $on_error:expr) => {{
        use himmelblau_unix_common::constants::DEFAULT_HSM_PIN_PATH_ENC;
        use himmelblau_unix_common::tpm::{
            decrypt_hsm_pin, is_systemd_credential, open_tpm, open_tpm_if_possible, read_hsm_pin,
            write_hsm_pin,
        };
        use himmelblau_unix_common::unix_config::HsmType;
        use kanidm_hsm_crypto::provider::{BoxedDynTpm, SoftTpm};
        use kanidm_hsm_crypto::AuthValue;

        // Do not conflate a missing key with an error retrieving the key;
        // doing so could discard and invalidate existing TPM state.
        let existing_machine_key = match $loadable_machine_key_fut.await {
            Ok(loadable_machine_key) => loadable_machine_key,
            Err(err) => {
                error!(?err, "Unable to access hsm loadable machine key");
                $on_error
            }
        };

        let hsm_pin_path = $cfg.get_hsm_pin_path();
        let hsm_pin = if is_systemd_credential(&hsm_pin_path) {
            match read_hsm_pin(&hsm_pin_path).await {
                Ok(hsm_pin) => hsm_pin,
                Err(err) => {
                    error!(
                        ?err,
                        "Failed to read HSM PIN from systemd credential {}", hsm_pin_path
                    );
                    $on_error
                }
            }
        } else {
            // Non-systemd callers may need to decrypt the stored PIN themselves.
            match decrypt_hsm_pin(DEFAULT_HSM_PIN_PATH_ENC) {
                Ok(hsm_pin) => hsm_pin,
                Err(e) => {
                    trace!("Failed reading encrypted HSM PIN: {}", e);

                    if let Err(err) = write_hsm_pin(&hsm_pin_path).await {
                        error!(?err, "Failed to create HSM PIN into {}", hsm_pin_path);
                        $on_error
                    };
                    match read_hsm_pin(&hsm_pin_path).await {
                        Ok(hsm_pin) => hsm_pin,
                        Err(err) => {
                            error!(?err, "Failed to read HSM PIN from {}", hsm_pin_path);
                            $on_error
                        }
                    }
                }
            }
        };

        let auth_value = match AuthValue::try_from(hsm_pin.as_slice()) {
            Ok(av) => av,
            Err(err) => {
                error!(?err, "invalid hsm pin");
                $on_error
            }
        };

        let configured_hsm_type = $cfg.get_hsm_type();
        let target_hsm_type = $crate::tpm::resolve_hsm_type(
            &configured_hsm_type,
            existing_machine_key.as_ref(),
        );

        if configured_hsm_type == HsmType::TpmIfPossible && target_hsm_type != configured_hsm_type
        {
            info!(
                ?target_hsm_type,
                "TpmIfPossible has resolved to {target_hsm_type:?} to align with the existing machine key."
            );
        }

        let mut hsm = match target_hsm_type {
            HsmType::Soft => BoxedDynTpm::new(SoftTpm::new()),
            HsmType::TpmIfPossible => open_tpm_if_possible(&$cfg.get_tpm_tcti_name()),
            HsmType::Tpm => match open_tpm(&$cfg.get_tpm_tcti_name()) {
                Some(hsm) => hsm,
                None => $on_error,
            },
        };

        (auth_value, hsm)
    }};
}

#[macro_export]
macro_rules! tpm_loadable_machine_key {
    ($db:ident, $hsm:ident, $auth_value:ident, $create:ident, $on_error:expr) => {{
        let mut db_txn = $db.write().await;
        let loadable_machine_key = match db_txn.get_hsm_machine_key() {
            Ok(Some(lmk)) => lmk,
            Ok(None) => {
                if $create {
                    // No machine key found - create one, and store it.
                    let loadable_machine_key = match $hsm.root_storage_key_create(&$auth_value) {
                        Ok(lmk) => lmk,
                        Err(err) => {
                            error!(?err, "Unable to create hsm loadable machine key");
                            $on_error
                        }
                    };

                    if let Err(err) = db_txn.insert_hsm_machine_key(&loadable_machine_key) {
                        error!(?err, "Unable to persist hsm loadable machine key");
                        $on_error
                    }

                    loadable_machine_key
                } else {
                    error!("Unable to access hsm loadable machine key");
                    $on_error
                }
            }
            Err(err) => {
                error!(?err, "Unable to access hsm loadable machine key");
                $on_error
            }
        };

        if $create {
            if let Err(err) = db_txn.commit() {
                error!(
                    ?err,
                    "Failed to commit database transaction, unable to proceed"
                );
                $on_error
            }
        }

        loadable_machine_key
    }};
}

#[macro_export]
macro_rules! tpm_machine_key {
    ($hsm:ident, $auth_value:ident, $loadable_machine_key:ident, $cfg:ident, $on_error:expr) => {
        match $hsm.root_storage_key_load(&$auth_value, &$loadable_machine_key) {
            Ok(mk) => mk,
            Err(err) => {
                error!(?err, "Unable to load machine root key - This can occur if you have changed your HSM pin");
                error!("To proceed you must remove the content of the cache db ({}) to reset all keys", &$cfg.get_db_path());
                $on_error
            }
        }
    };
}

pub fn confidential_client_creds<D: crate::db::KeyStoreTxn + Send>(
    hsm: &mut kanidm_hsm_crypto::provider::BoxedDynTpm,
    keystore: &mut D,
    machine_key: &kanidm_hsm_crypto::structures::StorageKey,
    domain: &str,
) -> Result<Option<(String, himmelblau::ClientCredential)>, crate::idprovider::interface::IdpError>
{
    use crate::constants::{
        CONFIDENTIAL_CLIENT_CERT_KEY_TAG, CONFIDENTIAL_CLIENT_CERT_TAG,
        CONFIDENTIAL_CLIENT_SECRET_TAG,
    };
    use crate::idprovider::interface::IdpError;
    use serde_json::Value;
    use x509_cert::der::asn1::Utf8StringRef;
    use x509_cert::der::Decode;

    let secret_tag = format!("{}/{}", domain, CONFIDENTIAL_CLIENT_SECRET_TAG);
    if let Ok(Some(sealed_secret)) = keystore.get_tagged_hsm_key(&secret_tag) {
        if let Ok(secret_info) = hsm.unseal_data(machine_key, &sealed_secret) {
            let value: Value =
                serde_json::from_str(&String::from_utf8(secret_info.to_vec()).map_err(|e| {
                    error!(?e, "Failed extracting secret from cache");
                    IdpError::KeyStore
                })?)
                .map_err(|e| {
                    error!(?e, "Failed extracting secret from cache");
                    IdpError::KeyStore
                })?;

            let secret = value["secret"].as_str().ok_or_else(|| {
                error!("Failed extracting secret from cache");
                IdpError::KeyStore
            })?;
            let client_id = value["client_id"].as_str().ok_or_else(|| {
                error!("Failed extracting secret client_id from cache");
                IdpError::KeyStore
            })?;

            return Ok(Some((
                client_id.to_string(),
                himmelblau::ClientCredential::from_secret(secret.to_string()),
            )));
        }
    }

    let key_tag = format!("{}/{}", domain, CONFIDENTIAL_CLIENT_CERT_KEY_TAG);
    if let Ok(Some(loadable_cert_key)) = keystore.get_tagged_hsm_key(&key_tag) {
        let key = hsm
            .msoapxbc_rsa_key_load(machine_key, &loadable_cert_key)
            .map_err(|e| {
                error!("Failed to load IdentityKey: {:?}", e);
                IdpError::KeyStore
            })?;

        let cert_tag = format!("{}/{}", domain, CONFIDENTIAL_CLIENT_CERT_TAG);
        if let Ok(Some(sealed_cert)) = keystore.get_tagged_hsm_key(&cert_tag) {
            let cert = x509_cert::Certificate::from_der(
                &hsm.unseal_data(machine_key, &sealed_cert).map_err(|e| {
                    error!("Failed to unseal certificate: {:?}", e);
                    IdpError::KeyStore
                })?,
            )
            .map_err(|e| {
                error!("Failed to load certificate: {:?}", e);
                IdpError::KeyStore
            })?;

            let client_id = cert
                .tbs_certificate()
                .subject()
                .iter()
                .find_map(|attr| {
                    (attr.oid.to_string() == "2.5.4.3")
                        .then(|| attr.value.decode_as::<Utf8StringRef>().ok())
                        .flatten()
                })
                .ok_or_else(|| {
                    error!("Failed extracting client_id from certificate");
                    IdpError::KeyStore
                })?
                .to_string();

            return Ok(Some((
                client_id,
                himmelblau::ClientCredential::from_certificate(&cert, key),
            )));
        }
    }

    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::resolve_hsm_type;
    use crate::unix_config::HsmType;
    use kanidm_hsm_crypto::structures::LoadableStorageKey;
    use zeroize::Zeroizing;

    fn soft_machine_key() -> LoadableStorageKey {
        LoadableStorageKey::SoftAes256GcmV1 {
            key: Zeroizing::new(vec![0; 32]),
            tag: [0; 16],
            iv: [0; 16],
        }
    }

    #[test]
    fn tpm_if_possible_without_persisted_state_remains_dynamic() {
        assert_eq!(
            resolve_hsm_type(&HsmType::TpmIfPossible, None),
            HsmType::TpmIfPossible
        );
    }

    #[test]
    fn tpm_if_possible_reuses_persisted_soft_state() {
        let machine_key = soft_machine_key();
        assert_eq!(
            resolve_hsm_type(&HsmType::TpmIfPossible, Some(&machine_key)),
            HsmType::Soft
        );
    }

    #[cfg(not(feature = "tpm"))]
    #[test]
    fn tpm_if_possible_reuses_persisted_tpm_state() {
        let machine_key = LoadableStorageKey::TpmAes128CfbV1 {
            private: (),
            public: (),
            sk_private: (),
            sk_public: (),
        };
        assert_eq!(
            resolve_hsm_type(&HsmType::TpmIfPossible, Some(&machine_key)),
            HsmType::Tpm
        );
    }

    #[test]
    fn explicit_hsm_type_overrides_persisted_state() {
        let machine_key = soft_machine_key();
        assert_eq!(
            resolve_hsm_type(&HsmType::Tpm, Some(&machine_key)),
            HsmType::Tpm
        );
    }
}
