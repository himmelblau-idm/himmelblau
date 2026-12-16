/*
   Unix Azure Entra ID implementation
   Copyright (C) David Mulder <dmulder@samba.org> 2024

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License for more details.

   You should have received a copy of the GNU General Public License
   along with this program.  If not, see <http://www.gnu.org/licenses/>.
*/
use super::interface::{
    AuthCacheAction, AuthCredHandler, AuthRequest, AuthResult, CacheState, GroupToken, Id,
    IdProvider, IdpError, UserToken,
};
use crate::auth_handle_mfa_resp;
use crate::config::split_username;
use crate::config::HimmelblauConfig;
use crate::config::{IdAttr, JoinType};
use crate::constants::DEFAULT_APP_ID;
use crate::constants::EDGE_BROWSER_CLIENT_ID;
use crate::constants::ID_MAP_CACHE;
use crate::db::KeyStoreTxn;
use crate::i18n::{tr, tr_fmt};
use crate::idmap_cache::StaticIdCache;
use crate::idprovider::common::build_online_probe_client;
use crate::idprovider::common::flip_displayname_comma;
use crate::idprovider::common::sealed_refresh_token_or;
use crate::idprovider::common::should_block_hello_pin_attempts;
use crate::idprovider::common::KeyType;
use crate::idprovider::common::RefreshCacheEntry;
use crate::idprovider::common::TotpEnrollmentRecord;
use crate::idprovider::common::PRT_REFRESH_AGE;
use crate::idprovider::common::{BadPinCounter, RefreshCache};
use crate::idprovider::interface::{tpm, UserTokenState};
use crate::reserved_ids::{is_systemd_dynamic_id, SYSTEMD_DYNAMIC_ID_MAX, SYSTEMD_DYNAMIC_ID_MIN};
use crate::tpm::confidential_client_creds;
use crate::unix_proto::PamAuthRequest;
use crate::user_map::UserMap;
use crate::{
    cache_token_with_loaded_hello_key, check_hello_totp_enabled, check_hello_totp_setup,
    entra_id_prt_token_fetch, entra_id_refresh_token_token_fetch, extract_base_url,
    handle_hello_bad_pin_count, impl_change_auth_token, impl_check_online,
    impl_create_decoupled_hello_key, impl_handle_hello_pin_totp_auth,
    impl_himmelblau_hello_key_helpers, impl_himmelblau_offline_auth_init,
    impl_himmelblau_offline_auth_step, impl_himmelblau_try_unseal, impl_offline_break_glass,
    impl_probe_online, impl_provision_hello_key, impl_provision_or_create_hello_key,
    impl_setup_hello_totp_with_storage_key, impl_unix_user_access, load_cached_prt,
    load_cached_prt_for_try_unseal, seal_prt_with_existing_hello_key,
};
use anyhow::{anyhow, Result};
use async_trait::async_trait;
use himmelblau::auth::{
    AuthorizationCodePkceFlow, BrokerClientApplication, LoadedMsHelloKey, PublicClientApplication,
    UserToken as UnixUserToken, BROKER_APP_ID,
};
use himmelblau::discovery::EnrollAttrs;
use himmelblau::error::{MsalError, DEVICE_AUTH_FAIL};
use himmelblau::graph::UserObject;
use himmelblau::graph::{DirectoryObject, Graph};
use himmelblau::intune::{fetch_intune_portal_versions, IntuneForLinux};
use himmelblau::{AuthOption, MFAAuthContinue};
use himmelblau::{ClientToken, ConfidentialClientApplication};
use idmap::{AadSid, Idmap};
use kanidm_hsm_crypto::{
    structures::LoadableMsDeviceEnrolmentKey, structures::LoadableMsHelloKey,
    structures::LoadableMsOapxbcRsaKey, structures::SealedData, PinValue,
};
use libkrimes::proto::KerberosCredentials;
use rand::RngExt;
use reqwest::Url;
use std::collections::HashMap;
use std::io::{self, BufRead};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::{broadcast, Mutex, OnceCell};
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;
use zeroize::Zeroizing;

#[cfg(test)]
mod password_first_tests;
#[cfg(test)]
mod test_client;

#[cfg(not(test))]
type ProviderClient = BrokerClientApplication;
#[cfg(test)]
type ProviderClient = test_client::TestBrokerClient;

// AADSTS65002: Consent between first party application and resource is required.
// This occurs when a tenant has not granted consent for an application to access
// the Graph API. When this happens, we should gracefully fallback and continue
// authentication without group name resolution.
const CONSENT_REQUIRED: u32 = 65002;
// AADSTS50125: PasswordResetRegistrationRequiredInterrupt
const PASSWORD_RESET_REGISTRATION_REQUIRED: u32 = 50125;
// AADSTS50072/50074/50076: Strong auth/MFA is required for this request.
const MFA_REQUIRED_FOR_ENROLLMENT: [u32; 3] = [50072, 50074, 50076];
// AADSTS90055: TenantThrottlingError - There are too many incoming requests.
const THROTTLING_ERROR: u32 = 90055;
// AADSTS90006: ExternalServerRetryableError - The service is temporarily unavailable.
const RETRYABLE_ERROR: u32 = 90006;

// Only a user-backed refresh can update cached memberships. Keep app-first
// discovery for new users and the directory fallback after a cache miss.
async fn try_app_lookup(
    cached_user: bool,
    refresh: &Result<RefreshCacheEntry, IdpError>,
    lookup: impl std::future::Future<Output = Result<Option<UserToken>, IdpError>>,
) -> Result<Option<UserTokenState>, IdpError> {
    if cached_user && refresh.is_ok() {
        return Ok(None);
    }
    match lookup.await {
        Ok(user) => Ok(user.map(UserTokenState::LookupOnly)),
        Err(_) if refresh.is_ok() => Ok(None),
        Err(e) => Err(e),
    }
}

fn unexpired_prt_entry(prt: SealedData, prt_expired: bool) -> Option<RefreshCacheEntry> {
    (!prt_expired).then_some(RefreshCacheEntry::Prt(prt))
}

fn is_unavailable_mfa_method_error(msg: &str, requested_method: &str) -> bool {
    let expected_prefix =
        format!("Requested MFA method '{requested_method}' not available. Available methods: ");
    msg.starts_with(&expected_prefix)
}

fn mfa_flow_uses_push_hint(flow: &MFAAuthContinue) -> bool {
    flow.get_default_mfa_method_details()
        .map(|method| {
            matches!(
                method.auth_method_id.as_str(),
                "PhoneAppNotification" | "CompanionAppsNotification"
            )
        })
        .unwrap_or(false)
}

/// Map the initial passwordless response to the next PAM request.
fn passwordless_mfa_response(
    flow: MFAAuthContinue,
) -> Result<(AuthRequest, AuthCredHandler), IdpError> {
    auth_handle_mfa_resp!(
        flow,
        // Check if Azure provided FIDO credentials (passwordless FIDO)
        {
            let fido_challenge = match flow.fido_challenge.clone() {
                Some(fido_challenge) => fido_challenge,
                None => return Err(IdpError::BadRequest),
            };
            let fido_allow_list = match flow.fido_allow_list.clone() {
                Some(fido_allow_list) => fido_allow_list,
                None => return Err(IdpError::BadRequest),
            };
            let has_physical_security_key = flow.has_physical_security_key;
            let has_cross_device = flow.has_cross_device_passkey;
            Ok((
                AuthRequest::Fido {
                    fido_challenge,
                    fido_allow_list,
                    has_physical_security_key,
                    has_cross_device,
                },
                AuthCredHandler::MFA {
                    flow: Box::new(flow),
                    password: None,
                    extra_data: None,
                    reauth_hello_pin: None,
                },
            ))
        },
        // Prompt, such as AccessPass
        {
            let msg = flow.msg.clone();
            Ok((
                AuthRequest::Input {
                    enrollment: None,
                    msg,
                    echo_on: false,
                },
                AuthCredHandler::MFA {
                    flow: Box::new(flow),
                    password: None,
                    extra_data: None,
                    reauth_hello_pin: None,
                },
            ))
        },
        {
            let msg = flow.msg.clone();
            let polling_interval = flow.polling_interval.unwrap_or(5000);
            Ok((
                AuthRequest::MFAPoll {
                    enrollment: None,
                    msg,
                    // Kanidm pam expects a polling_interval in
                    // seconds, not milliseconds.
                    polling_interval: polling_interval / 1000,
                    show_push_hint: mfa_flow_uses_push_hint(&flow),
                },
                AuthCredHandler::MFA {
                    flow: Box::new(flow),
                    password: None,
                    extra_data: None,
                    reauth_hello_pin: None,
                },
            ))
        }
    )
}

fn reauth_mfa_response(
    flow: MFAAuthContinue,
    pin: Zeroizing<String>,
) -> Result<(AuthRequest, AuthCredHandler), IdpError> {
    // Preserve the existing preference for a complete FIDO challenge.
    if let (Some(fido_challenge), Some(fido_allow_list)) =
        (flow.fido_challenge.clone(), flow.fido_allow_list.clone())
    {
        let request = AuthRequest::Fido {
            fido_challenge,
            fido_allow_list,
            has_physical_security_key: flow.has_physical_security_key,
            has_cross_device: flow.has_cross_device_passkey,
        };
        return Ok((
            request,
            AuthCredHandler::MFA {
                flow: Box::new(flow),
                password: None,
                extra_data: None,
                reauth_hello_pin: Some(pin),
            },
        ));
    }
    let (request, mut handler) = passwordless_mfa_response(flow)?;
    if let AuthCredHandler::MFA {
        ref mut reauth_hello_pin,
        ..
    } = handler
    {
        *reauth_hello_pin = Some(pin);
    }
    Ok((request, handler))
}

fn fido_unavailable_handler(pin: Option<Zeroizing<String>>) -> AuthCredHandler {
    match pin {
        Some(reauth_hello_pin) => AuthCredHandler::ReauthPassword { reauth_hello_pin },
        None => AuthCredHandler::None,
    }
}

fn is_device_removed_error(error_codes: &[u32]) -> bool {
    error_codes.contains(&(135011_u32)) || error_codes.contains(&DEVICE_AUTH_FAIL)
}

fn is_client_request_loop(error: &MsalError) -> bool {
    const CLIENT_REQUEST_LOOP: u32 = 50196;
    match error {
        MsalError::AcquireTokenFailed(response) => {
            response.error_codes.contains(&CLIENT_REQUEST_LOOP)
        }
        MsalError::AADSTSError(response) => response.code == CLIENT_REQUEST_LOOP,
        _ => false,
    }
}

const SIGN_IN_FREQUENCY_EXPIRED: u32 = 70043;

fn is_sign_in_frequency_expired(error_codes: &[u32]) -> bool {
    error_codes.contains(&SIGN_IN_FREQUENCY_EXPIRED) && !is_device_removed_error(error_codes)
}

#[derive(Clone, Copy)]
enum PrtCacheUpdate {
    Fresh,
    Reused,
}

fn is_mfa_required_for_enrollment(e: &MsalError) -> bool {
    match e {
        MsalError::AcquireTokenFailed(resp) => resp
            .error_codes
            .iter()
            .any(|code| MFA_REQUIRED_FOR_ENROLLMENT.contains(code)),
        MsalError::AADSTSError(aadsts_err) => {
            MFA_REQUIRED_FOR_ENROLLMENT.contains(&aadsts_err.code)
        }
        MsalError::MFARequired => true,
        _ => false,
    }
}

/// A transient, zeroizing provisioning credential read from redirected input.
pub struct DeviceEnrollmentSecret(Zeroizing<String>);

impl DeviceEnrollmentSecret {
    pub fn bulk_package(
        &self,
        metadata: ::himmelblau::auth::BulkEnrollmentMetadata,
    ) -> Result<::himmelblau::auth::BulkEnrollmentPackage, MsalError> {
        ::himmelblau::auth::BulkEnrollmentPackage::import(metadata, &self.0)
    }

    pub fn read_from(input: impl BufRead) -> io::Result<Self> {
        Self::read_bounded(input, 4096)
    }

    pub fn read_bulk_from(input: impl BufRead) -> io::Result<Self> {
        Self::read_bounded(input, 65536)
    }

    fn read_bounded(input: impl BufRead, limit: usize) -> io::Result<Self> {
        let mut password = Zeroizing::new(String::new());
        input.take((limit + 3) as u64).read_line(&mut password)?;
        if password.ends_with('\n') {
            password.pop();
            if password.ends_with('\r') {
                password.pop();
            }
        }
        if password.is_empty() || password.len() > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Expected a nonempty enrollment credential within the input size limit",
            ));
        }
        Ok(Self(password))
    }
}

#[cfg(test)]
#[test]
fn device_enrollment_password_reads_one_bounded_line() -> io::Result<()> {
    let password = DeviceEnrollmentSecret::read_from(&b"  pass words  \r\nignored\n"[..])?;
    assert_eq!(password.0.as_str(), "  pass words  ");
    let maximum = vec![b'a'; 4096];
    assert!(DeviceEnrollmentSecret::read_from(maximum.as_slice()).is_ok());
    assert!(DeviceEnrollmentSecret::read_from(vec![b'a'; 4097].as_slice()).is_err());
    assert!(DeviceEnrollmentSecret::read_from(&b"\n"[..]).is_err());
    assert!(DeviceEnrollmentSecret::read_from(&b"\xff"[..]).is_err());
    Ok(())
}

#[cfg(test)]
#[test]
fn bulk_enrollment_secret_reads_one_bounded_line() {
    let input = vec![b'a'; 65536];
    assert!(DeviceEnrollmentSecret::read_bulk_from(input.as_slice()).is_ok());
    assert!(DeviceEnrollmentSecret::read_bulk_from(vec![b'a'; 65537].as_slice()).is_err());
    let secret = DeviceEnrollmentSecret::read_bulk_from(&b"bulk-secret\r\nignored"[..]).unwrap();
    assert_eq!(secret.0.as_str(), "bulk-secret");
    assert!(DeviceEnrollmentSecret::read_bulk_from(&b"\n"[..]).is_err());
    assert!(DeviceEnrollmentSecret::read_bulk_from(&b"\xff"[..]).is_err());
}

fn certificate_tag(domain: &str) -> String {
    format!("{domain}/certificate")
}

fn transport_tag(domain: &str) -> String {
    format!("{domain}/transport")
}

/// Identify a fully persisted enrollment without authenticating as an Entra user.
pub fn existing_device_enrollment<D: KeyStoreTxn>(
    cfg: &HimmelblauConfig,
    domain: &str,
    keystore: &mut D,
) -> Result<Option<Uuid>, String> {
    let generated = HimmelblauConfig::generated_enrollment_config()?;
    let stored_id = generated.get(domain, "device_id");
    if cfg.get(domain, "device_id") != stored_id {
        return Err("The configured device ID does not match the generated enrollment".into());
    }
    let certificate: Option<LoadableMsDeviceEnrolmentKey> = keystore
        .get_tagged_hsm_key(&certificate_tag(domain))
        .map_err(|_| "Could not read the stored device certificate")?;
    let transport: Option<LoadableMsOapxbcRsaKey> = keystore
        .get_tagged_hsm_key(&transport_tag(domain))
        .map_err(|_| "Could not read the stored device transport key")?;
    match (stored_id, certificate, transport) {
        (None, None, None) if generated.get(domain, "intune_device_id").is_none() => Ok(None),
        (Some(id), Some(_), Some(_)) => Uuid::parse_str(&id)
            .map(Some)
            .map_err(|_| "The stored Entra device ID is invalid".into()),
        _ => Err("Incomplete Entra device enrollment on disk. Reconcile the device state before retrying.".into()),
    }
}

fn device_enrollment_error(error: &MsalError) -> String {
    if is_mfa_required_for_enrollment(error) {
        return "Entra requires MFA for this account. Unattended password enrollment was denied."
            .into();
    }
    match error {
        MsalError::AADSTSError(err) => {
            format!("Entra rejected device enrollment (AADSTS{})", err.code)
        }
        MsalError::AcquireTokenFailed(response) => response.error_codes.first().map_or_else(
            || "Entra rejected device enrollment".into(),
            |code| format!("Entra rejected device enrollment (AADSTS{code})"),
        ),
        error => enrollment_error_to_user_message(error),
    }
}

fn enrollment_error_to_user_message(e: &MsalError) -> String {
    if let MsalError::GeneralFailure(message) = e {
        if message.contains("Reason 'DeviceCapReached'") {
            return tr("Your account has reached the Microsoft Entra device registration limit. Contact your administrator.");
        }
    }
    tr("Failed to join domain. Please contact your administrator.")
}

fn password_change_handler(
    old_cred: String,
    reauth_hello_pin: Option<Zeroizing<String>>,
) -> AuthCredHandler {
    match reauth_hello_pin {
        Some(reauth_hello_pin) => AuthCredHandler::ReauthChangePassword {
            old_cred,
            reauth_hello_pin,
        },
        None => AuthCredHandler::ChangePassword { old_cred },
    }
}

// Do not turn a mixed response containing another policy/device failure into an
// MFA retry. Enrollment keeps its existing error handling above.
fn is_mfa_required_for_token(e: &MsalError) -> bool {
    match e {
        MsalError::AcquireTokenFailed(resp) => {
            !resp.error_codes.is_empty()
                && resp
                    .error_codes
                    .iter()
                    .all(|code| MFA_REQUIRED_FOR_ENROLLMENT.contains(code))
        }
        _ => is_mfa_required_for_enrollment(e),
    }
}

// The caller may escape the password-only path on an MFA demand. An empty
// callback preserves the error, which is essential after MFA has already run.
// Evaluate the request before the callback so no client lock is held by it.
macro_rules! on_token_mfa_required {
    ($result:expr, $on_mfa_required:block) => {{
        let result = $result;
        if matches!(&result, Err(e) if is_mfa_required_for_token(e)) {
            $on_mfa_required
        }
        result
    }};
}

fn password_change_required(
    cred_handler: &mut AuthCredHandler,
    old_cred: String,
) -> (AuthResult, AuthCacheAction) {
    *cred_handler = AuthCredHandler::ChangePassword { old_cred };
    (
        AuthResult::Next(AuthRequest::ChangePassword {
            msg: tr("Update your password\nYou need to update your password because this is\nthe first time you are signing in, or because your\npassword has expired."),
        }),
        AuthCacheAction::None,
    )
}

/// Convert an MsalError to a short, user-friendly message for PAM display.
/// This intentionally ignores the internal string contents of error variants
/// to avoid leaking verbose or sensitive information to the user.
fn msal_error_to_user_message(e: &MsalError) -> String {
    match e {
        MsalError::InvalidJson(_)
        | MsalError::InvalidBase64(_)
        | MsalError::InvalidParse(_)
        | MsalError::InvalidRegex(_)
        | MsalError::FormatError(_) => tr("Authentication failed: Invalid server response."),
        MsalError::AcquireTokenFailed(error_response) => {
            if error_response
                .error_codes
                .contains(&PASSWORD_RESET_REGISTRATION_REQUIRED)
            {
                return tr("Password reset registration required. Complete setup at https://aka.ms/ssprsetup from another device, then try again.");
            }
            // This case is typically handled separately with error_description,
            // but provide a fallback if it reaches this function.
            error_response.error_description.to_string()
        }
        MsalError::RequestFailed(_) => {
            tr("Authentication failed: Unable to reach authentication server.")
        }
        MsalError::AuthTypeUnsupported => {
            tr("Authentication failed: Authentication method not supported.")
        }
        MsalError::TPMFail(_) => tr("Authentication failed: Security hardware error."),
        MsalError::URLFormatFailed(_) => tr("Authentication failed: Configuration error."),
        MsalError::DeviceEnrollmentFail(_) => {
            tr("Device enrollment failed. Please contact your administrator.")
        }
        MsalError::CryptoFail(_) => tr("Authentication failed: Cryptographic error."),
        MsalError::ConfigError(_) => tr("Authentication failed: Configuration error."),
        MsalError::MFAPollContinue => {
            // This is an internal state, should not reach the user.
            tr("Authentication in progress.")
        }
        MsalError::AADSTSError(aadsts_err) => {
            if aadsts_err.code == PASSWORD_RESET_REGISTRATION_REQUIRED {
                return tr("Password reset registration required. Complete setup at https://aka.ms/ssprsetup from another device, then try again.");
            }
            // AADSTSError has a useful description from Azure AD
            aadsts_err.to_string()
        }
        MsalError::Missing(_) => tr("Authentication failed: Missing required data."),
        MsalError::ChangePassword => {
            // Internal state, should not bubble up to user.
            tr("Password change required. Please contact your administrator.")
        }
        MsalError::PasswordRequired => {
            // Internal state, should not bubble up to user.
            tr("Password entry required.")
        }
        MsalError::ConsentRequested(_) => {
            // Internal state, should not bubble up to user.
            tr("Consent required. Please contact your administrator.")
        }
        MsalError::AuthCodeReceived(_) => {
            // Internal state, should not bubble up to user.
            tr("Authentication in progress.")
        }
        MsalError::MFARequired => {
            // Internal state, should not bubble up to user.
            tr("Multi-factor authentication required.")
        }
        _ => tr("Authentication failed. Please contact your administrator."),
    }
}

// If the provider is offline, we need to backoff and wait a bit.
const OFFLINE_NEXT_CHECK: Duration = Duration::from_secs(15);

// When a cached PRT is reused for a Hello PIN login, the cloud Kerberos TGT it
// carries was issued together with the PRT and is not renewed by the reuse. If
// that TGT expires within this window, the PRT is exchanged for a new one that
// carries a fresh TGT, so the credential cache is not rebuilt from an expired
// ticket.
const TGT_MIN_REMAINING_ON_REUSE: Duration = Duration::from_secs(2 * 60 * 60);

fn cloud_tgt_is_fresh(remaining: Duration) -> bool {
    remaining >= TGT_MIN_REMAINING_ON_REUSE
}

/// Reads the end time (seconds since the Unix epoch) from the serialized form
/// of a `KerberosCredentials`.
///
/// TODO: Use a libkrimes end-time accessor when one is available.
fn kerberos_credentials_end_secs(serialized: &serde_json::Value) -> Option<u64> {
    serialized
        .get("kdc_reply")?
        .get("end_time")?
        .get("secs_since_epoch")?
        .as_u64()
}

/// Returns how long a ticket ending at `end_secs` remains valid at `now`
/// (zero once it has expired).
fn ticket_remaining_validity(end_secs: u64, now: SystemTime) -> Option<Duration> {
    let now_secs = now.duration_since(SystemTime::UNIX_EPOCH).ok()?.as_secs();
    Some(Duration::from_secs(end_secs.saturating_sub(now_secs)))
}

async fn probe_entra_authority(
    authority_url: &str,
    request_timeout: u64,
    now: SystemTime,
) -> CacheState {
    // The authority root may redirect to an unrelated, proxy-blocked host.
    // A response from the authority itself is sufficient for reachability.
    let client = match build_online_probe_client(request_timeout, reqwest::redirect::Policy::none())
    {
        Ok(c) => c,
        Err(e) => {
            error!(?e, "Failed to build HTTP client for online check");
            return CacheState::OfflineNextCheck(now + OFFLINE_NEXT_CHECK);
        }
    };
    match client.get(authority_url).send().await {
        Ok(_) => {
            debug!("provider is now online");
            CacheState::Online
        }
        Err(err) => {
            error!(?err, "Provider online failed");
            CacheState::OfflineNextCheck(now + OFFLINE_NEXT_CHECK)
        }
    }
}

pub struct HimmelblauProvider {
    state: Mutex<CacheState>,
    client: Mutex<ProviderClient>,
    config: Arc<Mutex<HimmelblauConfig>>,
    domain: String,
    graph: Graph,
    refresh_cache: RefreshCache,
    idmap: Arc<Mutex<Idmap>>,
    init: OnceCell<()>,
    bad_pin_counter: BadPinCounter,
}

const ENTRA_BROWSER_REDIRECT: &str = "https://login.microsoftonline.com/applebroker/msauth";

pub struct EntraBrowserFlow {
    flow: AuthorizationCodePkceFlow,
    expires: Instant,
    force_mfa: bool,
    reauth_hello_pin: Option<Zeroizing<String>>,
}

fn graph_token_target(graph_url: &str) -> (String, String) {
    let resource = graph_url.trim_end_matches('/').to_string();
    let scope = format!("{resource}/.default");
    (resource, scope)
}

fn graph_refresh_scopes(graph_scope: &str, is_consumer: bool) -> Vec<&str> {
    // Personal Microsoft accounts reject the Graph /.default scope on refresh.
    if is_consumer {
        vec![]
    } else {
        vec![graph_scope]
    }
}

impl HimmelblauProvider {
    async fn graph_token_target(&self) -> Result<(String, String), IdpError> {
        let graph_url = self.graph.graph_url().await.map_err(|e| {
            error!("Failed discovering the graph_url: {}", e);
            IdpError::BadRequest
        })?;
        Ok(graph_token_target(&graph_url))
    }

    async fn begin_browser_auth(
        &self,
        account_id: &str,
        force_mfa: bool,
        reauth_hello_pin: Option<Zeroizing<String>>,
    ) -> Option<(AuthRequest, AuthCredHandler)> {
        let flow = self
            .client
            .lock()
            .await
            .initiate_authorization_code_pkce_flow(
                vec!["https://enrollment.manage.microsoft.com/.default"],
                ENTRA_BROWSER_REDIRECT,
            )
            .ok()?;
        let mut url = Url::parse(flow.auth_url()).ok()?;
        url.query_pairs_mut()
            .append_pair("login_hint", account_id)
            .append_pair("prompt", "login");
        if force_mfa {
            url.query_pairs_mut().append_pair("amr_values", "ngcmfa");
        }
        let (challenge, expires) =
            greeter_browser::Challenge::new(url.into(), flow.redirect_uri().to_string());
        Some((
            AuthRequest::BrowserSignIn(challenge),
            AuthCredHandler::EntraBrowser(Box::new(EntraBrowserFlow {
                flow,
                expires,
                force_mfa,
                reauth_hello_pin,
            })),
        ))
    }

    async fn begin_device_auth(
        &self,
        force_mfa: bool,
        is_remote_service: bool,
        reauth_hello_pin: Option<Zeroizing<String>>,
    ) -> Result<(AuthRequest, AuthCredHandler), MsalError> {
        let mut auth_options = Vec::new();
        if force_mfa {
            auth_options.push(AuthOption::ForceMFA);
        }
        if is_remote_service {
            auth_options.push(AuthOption::RemoteSession);
        }
        let flow: MFAAuthContinue = self
            .client
            .lock()
            .await
            .initiate_device_flow_for_device_enrollment(&auth_options)
            .await?
            .into();
        Ok((
            AuthRequest::MFAPoll {
                enrollment: None,
                msg: flow.msg.clone(),
                polling_interval: flow.polling_interval.unwrap_or(5000) / 1000,
                show_push_hint: false,
            },
            AuthCredHandler::MFA {
                flow: Box::new(flow),
                password: None,
                extra_data: None,
                reauth_hello_pin,
            },
        ))
    }

    pub fn new(
        client: BrokerClientApplication,
        config: &Arc<Mutex<HimmelblauConfig>>,
        domain: &str,
        graph: Graph,
        idmap: &Arc<Mutex<Idmap>>,
    ) -> Result<Self, IdpError> {
        #[cfg(test)]
        let client = ProviderClient::from(client);
        Ok(HimmelblauProvider {
            state: Mutex::new(CacheState::OfflineNextCheck(SystemTime::now())),
            client: Mutex::new(client),
            config: config.clone(),
            domain: domain.to_string(),
            graph,
            refresh_cache: RefreshCache::new(),
            idmap: idmap.clone(),
            init: OnceCell::new(),
            bad_pin_counter: BadPinCounter::new(),
        })
    }

    #[cfg(test)]
    pub(super) fn client(&self) -> &Mutex<ProviderClient> {
        &self.client
    }

    #[cfg(not(test))]
    pub fn client(&self) -> &Mutex<BrokerClientApplication> {
        &self.client
    }

    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// Export PRT entries for FD store persistence.
    pub async fn export_broker_prts(&self) -> Result<Vec<u8>, serde_json::Error> {
        self.refresh_cache.export_broker_prts().await
    }

    /// Import PRT entries from FD store data.
    pub async fn import_broker_prts(&self, data: &[u8]) -> Result<(), serde_json::Error> {
        self.refresh_cache.import_broker_prts(data).await
    }

    async fn token_matches_account(
        &self,
        account_id: &str,
        token: &UnixUserToken,
    ) -> Result<bool, IdpError> {
        let spn = token.spn().map_err(|e| {
            error!("Failed fetching user spn: {:?}", e);
            IdpError::BadRequest
        })?;
        if account_id.to_lowercase() == spn.to_lowercase() {
            return Ok(true);
        }
        // Alias domains may return a different UPN for the same user. A
        // different local part must still be denied, even in the same tenant.
        let (requested, requested_domain) = split_username(account_id).ok_or_else(|| {
            error!("Failed splitting account_id username");
            IdpError::BadRequest
        })?;
        let (authenticated, authenticated_domain) = split_username(&spn).ok_or_else(|| {
            error!("Failed splitting spn username");
            IdpError::BadRequest
        })?;
        if requested.to_lowercase() != authenticated.to_lowercase() {
            return Ok(false);
        }
        let mut cfg = self.config.lock().await;
        Ok(cfg
            .domains_are_aliases(requested_domain, authenticated_domain)
            .await)
    }

    /// Initiate MFA flow with automatic fallback if the requested method is unavailable.
    /// If a specific MFA method is requested but not available, this will automatically
    /// retry with no method specified (allowing Azure to choose the default).
    async fn initiate_mfa_flow_with_fallback(
        &self,
        account_id: &str,
        password: Option<&str>,
        auth_options: &[AuthOption],
        auth_init: Option<himmelblau::auth::AuthInit>,
        mfa_method: Option<String>,
    ) -> Result<himmelblau::auth::MFAAuthContinue, MsalError> {
        let result = self
            .client
            .lock()
            .await
            .initiate_acquire_token_by_mfa_flow_for_device_enrollment(
                account_id,
                password,
                auth_options,
                auth_init.clone(),
                mfa_method.as_deref(),
            )
            .await;

        match result {
            Ok(flow) => Ok(flow),
            Err(MsalError::GeneralFailure(ref msg))
                if mfa_method
                    .as_deref()
                    .map(|method| is_unavailable_mfa_method_error(msg, method))
                    .unwrap_or(false) =>
            {
                // Requested MFA method not available, fall back to default
                warn!("{} Retrying with default MFA method.", msg);
                self.client
                    .lock()
                    .await
                    .initiate_acquire_token_by_mfa_flow_for_device_enrollment(
                        account_id,
                        password,
                        package,
                        auth_options,
                        auth_init,
                        None, // Retry without specifying MFA method
                    )
                    .await
            }
            Err(e) => Err(e),
        }
    }
}

enum TokenOrObj {
    UserToken(Box<UnixUserToken>),
    UserObj((ClientToken, UserObject)),
}

macro_rules! check_new_device_enrollment_required {
    ($aadsts_err:expr, $self:expr, $keystore:expr) => {{
        if is_device_removed_error(&$aadsts_err.error_codes) {
            let csr_tag = $self.fetch_cert_key_tag();
            if let Err(e) = $keystore.delete_tagged_hsm_key(&csr_tag) {
                error!("Failed to delete CSR key: {:?}", e);
                return Ok((
                    AuthResult::Denied(
                        msal_error_to_user_message(&MsalError::AcquireTokenFailed($aadsts_err))
                            + " "
                            + &tr("Failed to delete CSR key"),
                    ),
                    AuthCacheAction::None,
                ));
            }
            let intune_tag = $self.fetch_intune_key_tag();
            if let Err(e) = $keystore.delete_tagged_hsm_key(&intune_tag) {
                error!("Failed to delete intune key: {:?}", e);
                return Ok((
                    AuthResult::Denied(
                        msal_error_to_user_message(&MsalError::AcquireTokenFailed($aadsts_err))
                            + " "
                            + &tr("Failed to delete intune key"),
                    ),
                    AuthCacheAction::None,
                ));
            }

            return Ok((
                AuthResult::Denied(
                    tr("Device has been removed from the domain.")
                        + " "
                        + &msal_error_to_user_message(&MsalError::AcquireTokenFailed($aadsts_err)),
                ),
                AuthCacheAction::None,
            ));
        }
        return Ok((
            AuthResult::Denied(msal_error_to_user_message(&MsalError::AcquireTokenFailed(
                $aadsts_err,
            ))),
            AuthCacheAction::None,
        ));
    }};
}

fn is_sspr_required(e: &MsalError) -> bool {
    match e {
        MsalError::AcquireTokenFailed(resp) => resp
            .error_codes
            .contains(&PASSWORD_RESET_REGISTRATION_REQUIRED),
        MsalError::AADSTSError(err) => err.code == PASSWORD_RESET_REGISTRATION_REQUIRED,
        _ => false,
    }
}

fn throttle_backoff_delay(attempt: usize) -> Duration {
    let base_ms = match attempt {
        0 => 1_000,
        1 => 3_000,
        _ => 7_000,
    };

    let jitter_ms = rand::rng().random_range(250..=750);

    Duration::from_millis(base_ms + jitter_ms)
}

#[async_trait]
impl IdProvider for HimmelblauProvider {
    async fn offline_break_glass(&self, ttl: Option<u64>) -> Result<(), IdpError> {
        impl_offline_break_glass!(self, ttl)
    }

    #[instrument(level = "debug", skip_all)]
    async fn check_online(&self, _tpm: &mut tpm::provider::BoxedDynTpm, now: SystemTime) -> bool {
        impl_check_online!(self, now)
    }

    #[instrument(level = "debug", skip_all)]
    async fn probe_online(&self, _account_id: Option<&str>, now: SystemTime) -> bool {
        impl_probe_online!(self, now)
    }

    #[instrument(skip(
        self,
        id,
        old_token,
        _keystore,
        tpm,
        machine_key,
        redirect_uri,
        req_cnf
    ))]
    async fn unix_user_access<D: KeyStoreTxn + Send>(
        &self,
        id: &Id,
        scopes: Vec<String>,
        old_token: Option<&UserToken>,
        client_id: Option<String>,
        redirect_uri: Option<String>,
        req_cnf: Option<String>,
        _keystore: &mut D,
        tpm: &mut tpm::provider::BoxedDynTpm,
        machine_key: &tpm::structures::StorageKey,
    ) -> Result<UnixUserToken, IdpError> {
        // Opportunistic PRT renewal: if the cached PRT is older than 4 hours,
        // attempt to refresh it before using it for access-token acquisition.
        // Renewal failure is non-fatal, as the existing (stale but still valid)
        // PRT will be used.
        let account_id = match old_token {
            Some(token) => token.spn.clone(),
            None => id.to_string().clone(),
        };
        if let Some(age) = self.refresh_cache.prt_age(&account_id).await {
            if age >= PRT_REFRESH_AGE {
                debug!(
                    "PRT for {} is {:?} old (>= {:?}), attempting renewal",
                    account_id, age, PRT_REFRESH_AGE
                );
                if let Ok(RefreshCacheEntry::Prt(old_prt)) =
                    self.refresh_cache.refresh_token(&account_id).await
                {
                    match self
                        .client
                        .lock()
                        .await
                        .exchange_prt_for_prt(&old_prt, tpm, machine_key, true)
                        .await
                    {
                        Ok(new_prt) => {
                            self.refresh_cache
                                .add(&account_id, &RefreshCacheEntry::Prt(new_prt))
                                .await;
                            info!("Opportunistic PRT renewal succeeded for {}", account_id);
                        }
                        Err(e) => {
                            warn!(
                                "Opportunistic PRT renewal failed for {} (will use existing PRT): {:?}",
                                account_id, e
                            );
                        }
                    }
                }
            }
        }

        impl_unix_user_access!(
            self,
            old_token,
            scopes,
            client_id,
            redirect_uri,
            req_cnf,
            id,
            tpm,
            machine_key,
            entra_id_prt_token_fetch,
            entra_id_refresh_token_token_fetch
        )
    }

    #[instrument(skip_all)]
    async fn unix_user_tgts<D: KeyStoreTxn + Send>(
        &self,
        id: &Id,
        old_token: Option<&UserToken>,
        _keystore: &mut D,
        tpm: &mut tpm::provider::BoxedDynTpm,
        machine_key: &tpm::structures::StorageKey,
    ) -> (
        Option<Box<KerberosCredentials>>,
        Option<Box<KerberosCredentials>>,
        Option<String>,
        Option<String>,
    ) {
        if (self.delayed_init().await).is_err() {
            // We can't fetch krb5 tgts when initialization hasn't
            // completed. This only happens when we're offline during first
            // startup. This should never happen!
            return (None, None, None, None);
        }

        if !self.check_online(tpm, SystemTime::now()).await {
            // We can't fetch krb5 tgts when offline
            return (None, None, None, None);
        }

        let account_id = match old_token {
            Some(token) => token.spn.clone(),
            None => id.to_string().clone(),
        };
        let refresh_cache_entry = match self.refresh_cache.refresh_token(&account_id).await {
            Ok(refresh_cache_entry) => refresh_cache_entry,
            Err(e) => {
                error!(
                    "Failed fetching refresh cache entry for Kerberos CCache: {:?}",
                    e
                );
                return (None, None, None, None);
            }
        };
        let prt = match refresh_cache_entry {
            RefreshCacheEntry::Prt(prt) => prt,
            RefreshCacheEntry::RefreshToken(_) => {
                // We need a PRT to fetch Kerberos CCaches
                return (None, None, None, None);
            }
        };
        let cloud_ccache = self
            .client
            .lock()
            .await
            .fetch_cloud_tgt(&prt, tpm, machine_key)
            .ok();
        let ad_ccache = self
            .client
            .lock()
            .await
            .fetch_ad_tgt(&prt, tpm, machine_key)
            .ok();
        let top_level_names = self
            .client
            .lock()
            .await
            .unseal_prt_kerberos_top_level_names(&prt, tpm, machine_key)
            .ok();
        let tenant_id = match old_token {
            Some(t) => t.tenant_id.map(|u| u.to_string()),
            None => match self.config.lock().await.get_tenant_id(&self.domain) {
                Some(t) => Some(t),
                None => self.graph.tenant_id().await.ok(),
            },
        };

        (cloud_ccache, ad_ccache, top_level_names, tenant_id)
    }

    #[instrument(skip_all)]
    async fn unix_user_prt_cookie<D: KeyStoreTxn + Send>(
        &self,
        id: &Id,
        old_token: Option<&UserToken>,
        sso_nonce: Option<&str>,
        _keystore: &mut D,
        tpm: &mut tpm::provider::BoxedDynTpm,
        machine_key: &tpm::structures::StorageKey,
    ) -> Result<String, IdpError> {
        if (self.delayed_init().await).is_err() {
            // We can't fetch a PRT cookie when initialization hasn't
            // completed. This only happens when we're offline during first
            // startup. This should never happen!
            debug!("Provider not initialized");
            return Err(IdpError::BadRequest);
        }

        /* Use the prt mem cache to generate the sso cookie */
        let account_id = match old_token {
            Some(token) => token.spn.clone(),
            None => id.to_string().clone(),
        };

        // PRTs are persisted via memfd/FileDescriptorStore.
        let prt = match self.refresh_cache.refresh_token(&account_id).await {
            Ok(RefreshCacheEntry::Prt(prt)) => prt,
            _ => {
                debug!("No PRT available in refresh cache");
                return Err(IdpError::NotFound {
                    what: "account_id".to_string(),
                    where_: "refresh_cache".to_string(),
                });
            }
        };

        self.client
            .lock()
            .await
            .acquire_prt_sso_cookie_with_nonce(&prt, sso_nonce, tpm, machine_key)
            .await
            .map_err(|e| {
                error!("Failed to request prt cookie: {:?}", e);
                IdpError::BadRequest
            })
    }

    #[instrument(skip_all)]
    async fn change_auth_token<D: KeyStoreTxn + Send>(
        &self,
        account_id: &str,
        token: &UnixUserToken,
        new_tok: &str,
        keystore: &mut D,
        tpm: &mut tpm::provider::BoxedDynTpm,
        machine_key: &tpm::structures::StorageKey,
    ) -> Result<bool, IdpError> {
        impl_change_auth_token!(
            self,
            account_id,
            token,
            new_tok,
            keystore,
            tpm,
            machine_key,
            token.amr_ngcmfa().map_err(|e| {
                error!("{:?}", e);
                IdpError::NotFound {
                    what: "NGC MFA authorization in UnixUserToken".to_string(),
                    where_: format!("access token ({})", token.token_type),
                }
            })?,
            impl_provision_or_create_hello_key
        )
    }

    #[instrument(skip_all)]
    async fn unix_user_get<D: KeyStoreTxn + Send>(
        &self,
        id: &Id,
        old_token: Option<&UserToken>,
        keystore: &mut D,
        tpm: &mut tpm::provider::BoxedDynTpm,
        machine_key: &tpm::structures::StorageKey,
    ) -> Result<UserTokenState, IdpError> {
        macro_rules! net_down_check {
            ($res:expr, $($pat:pat => $result:expr),*) => {
                match $res {
                    Ok(val) => val,
                    Err(MsalError::RequestFailed(msg)) => {
                        let url = extract_base_url!(msg);
                        info!(?url, "Network down detected");
                        let mut state = self.state.lock().await;
                        *state = CacheState::OfflineNextCheck(SystemTime::now() + OFFLINE_NEXT_CHECK);
                        return Ok(UserTokenState::UseCached)
                    },
                    $($pat => $result),*
                }
            }
        }

        if (self.delayed_init().await).is_err() {
            // Initialization failed. Report that the system is offline. We
            // can't proceed with initialization until the system is online.
            info!("Network down detected");
            let mut state = self.state.lock().await;
            *state = CacheState::OfflineNextCheck(SystemTime::now() + OFFLINE_NEXT_CHECK);
            return Ok(UserTokenState::UseCached);
        }

        if !self.check_online(tpm, SystemTime::now()).await {
            // We are offline, return that we should use a cached token.
            return Ok(UserTokenState::UseCached);
        }

        // Look for common names of local systemd, sssd, etc users, and warn
        // that the nss configuration is possibly incorrect.
        let account_id = match old_token {
            Some(token) => token.spn.clone(),
            None => id.to_string().clone(),
        };
        if let Some((cn, _)) = split_username(&account_id) {
            let other_module_warn_users =
                ["gdm", "sssd", "gnome-initial-setup", "systemd-coredump"];
            if other_module_warn_users.contains(&cn) {
                warn!(
                    "'{}' appears to be a systemd or other local user \
                      account. Please reconfigure your nsswitch.conf to \
                      place himmelblau at the end",
                    cn
                );
            }
        }

        macro_rules! fetch_user_confidential_client {
            ($client_id:expr, $client_credential:expr) => {{
                let (authority_host, tenant_id, ip_versions) = {
                    let cfg = self.config.lock().await;
                    let authority_host = cfg.get_authority_host(&self.domain);
                    let tenant_id = cfg.get_tenant_id(&self.domain).ok_or_else(|| {
                        error!("tenant_id not found");
                        IdpError::BadRequest
                    })?;
                    let ip_versions = cfg.get_ip_versions();
                    (authority_host, tenant_id, ip_versions)
                };
                let authority = format!("https://{}/{}", authority_host, tenant_id);
                let request_timeout = self.config.lock().await.get_request_timeout();
                let app = ConfidentialClientApplication::new(
                    $client_id,
                    Some(&authority),
                    $client_credential,
                    Duration::from_secs(request_timeout),
                    &ip_versions,
                )
                .map_err(|e| {
                    error!(?e, "Failed initializing confidential client");
                    IdpError::BadRequest
                })?;

                match app
                    .acquire_token_silent(
                        vec!["00000003-0000-0000-c000-000000000000/.default"],
                        Some(&mut *tpm),
                )
                .await
                {
                    Ok(token) => {
                        match self.graph.request_user(&token.access_token, &account_id).await {
                            Ok(userobj) => {
                                match self
                                    .user_token_from_unix_user_token(
                                        &account_id,
                                        TokenOrObj::UserObj((token, userobj)),
                                        old_token,
                                    )
                                    .await
                                {
                                    Ok(mut token) => {
                                        /* Set the GECOS from the old_token, since MS doesn't
                                         * provide this during a silent acquire
                                         */
                                        if let Some(old_token) = old_token {
                                            token.displayname.clone_from(&old_token.displayname)
                                        }
                                        return Ok(Some(token));
                                    }
                                    Err(e) => {
                                        error!(?e, "Failed to obtain token from user object using confidential client");
                                    }
                                }
                            }
                            Err(e) => {
                                error!(?e, "Failed to acquire user object from graph using confidential client creds");
                            }
                        }
                    }
                    Err(e) => {
                        error!(?e, "Failed to acquire token silently using confidential client");
                    }
                }
            }};
        }

        let refresh = self.refresh_cache.refresh_token(&account_id).await;
        let app_lookup = async {
            if let Ok(Some((client_id, creds))) =
                confidential_client_creds(tpm, keystore, machine_key, &self.domain)
            {
                fetch_user_confidential_client!(&client_id, creds);
            }
            Ok(None)
        };
        if let Some(user) = try_app_lookup(old_token.is_some(), &refresh, app_lookup).await? {
            return Ok(user);
        }

        let idmap_cache = StaticIdCache::new(ID_MAP_CACHE, false).map_err(|e| {
            error!("Failed reading from the idmap cache: {:?}", e);
            IdpError::BadRequest
        })?;

        macro_rules! fake_user {
            () => {
                match old_token {
                    // If we have an existing token, keep it without extending
                    // cache_timeout: no online validation succeeded.
                    Some(_) => return Ok(UserTokenState::UseCached),
                    // Otherwise, see if we should fake it
                    None => {
                        let mut auth_options = vec![];
                        if self.config.lock().await.get_use_intune_auth_resource() {
                            auth_options.push(AuthOption::IntuneEnable);
                        }
                        // This existence probe can report a false positive.
                        // Never cache the locally fabricated identity it
                        // permits us to return.
                        let auth_init = net_down_check!(
                            self.client
                                .lock()
                                .await
                                .check_user_exists(&account_id, &auth_options)
                                .await,
                            Err(e) => {
                                error!("Failed checking if the user exists: {:?}", e);
                                return Err(IdpError::BadRequest);
                            }
                        );
                        if auth_init.try_exists().map_err(|e| {
                            error!(?e, "Failed checking user existence");
                            IdpError::BadRequest
                        })? {
                            // Never synthesize a user from a numeric identifier
                            if let Id::Gid(_) = id {
                                debug!(?id, "Rejecting to synthesize user from numeric ID");
                                return Err(IdpError::NotFound {
                                    what: "account_id".to_string(),
                                    where_: format!("account_id: {}", account_id)
                                });
                            } else if split_username(&account_id).is_none() {
                                debug!(?id, "Rejecting to synthesize user from plain name");
                                return Err(IdpError::NotFound {
                                    what: "account_id".to_string(),
                                    where_: format!("account_id: {}", account_id)
                                });
                            }

                            // Generate a lookup-only UserToken. Its real UUID
                            // requires a provider-backed token.
                            let id_attr_map = self.config.lock().await.get_id_attr_map();
                            let (uid, gid) = match idmap_cache.get_user_by_name(&account_id) {
                                Some(user) => {
                                    (user.uid, user.gid)
                                },
                                None => match id_attr_map {
                                    IdAttr::Uuid => {
                                        // Attempt to map the UPN to an Object Id.
                                        let sidtoname = self.client
                                            .lock()
                                            .await
                                            .resolve_nametosid(
                                                &account_id,
                                                tpm,
                                                machine_key
                                            )
                                            .await
                                            .map_err(|e| {
                                                error!("Failed mapping UPN to Object Id: {:?}", e);
                                                IdpError::BadRequest
                                            })?;
                                        let sid = AadSid::from_sid_str(&sidtoname.sid).map_err(|e| {
                                            error!("Failed parsing SID: {:?}", e);
                                            IdpError::BadRequest
                                        })?;
                                        let uid = self.idmap.lock().await.object_id_to_unix_id(&self.graph.tenant_id().await.map_err(|e| {
                                            error!("Failed fetching tenant id: {:?}", e);
                                            IdpError::BadRequest
                                        })?, &sid).map_err(|e| {
                                            error!("Failed mapping object id to uid: {:?}", e);
                                            IdpError::BadRequest
                                        })?;
                                        (uid, uid)
                                    },
                                    IdAttr::Name | IdAttr::Rfc2307 => {
                                        let gid = self.idmap.lock().await.gen_to_unix(&self.graph.tenant_id().await.map_err(|e| {
                                            error!("{:?}", e);
                                            IdpError::BadRequest
                                        })?, &account_id).map_err(
                                            |e| {
                                                error!("{:?}", e);
                                                IdpError::BadRequest
                                            },
                                        )?;
                                        (gid, gid)
                                    }
                                },
                            };
                            let fake_uuid = Uuid::new_v4();
                            let groups = vec![GroupToken {
                                name: account_id.clone(),
                                spn: account_id.clone(),
                                uuid: fake_uuid,
                                gidnumber: uid,
                            }];
                            return Ok(UserTokenState::Provisional(UserToken {
                                name: account_id.clone(),
                                spn: account_id.clone(),
                                uuid: fake_uuid,
                                real_gidnumber: Some(gid),
                                gidnumber: uid,
                                displayname: "".to_string(),
                                shell: Some(self.config.lock().await.get_shell(Some(&self.domain))),
                                groups,
                                tenant_id: Some(Uuid::parse_str(&self.graph.tenant_id().await.map_err(|e| {
                                        error!("{:?}", e);
                                        IdpError::BadRequest
                                    })?).map_err(|e| {
                                    error!("{:?}", e);
                                    IdpError::BadRequest
                                })?),
                                valid: true,
                            }));
                        } else {
                            // This is the one time we really should return
                            // UserTokenState::NotFound, because this user doesn't exist.
                            return Ok(UserTokenState::NotFound);
                        }
                    }
                }
            };
        }
        let refresh_cache_entry = match refresh {
            Ok(refresh_cache_entry) => refresh_cache_entry,
            Err(IdpError::NotFound { .. }) => fake_user!(),
            Err(e) => return Err(e),
        };
        // If an app_id is defined in the config, the app should have the
        // GroupMember.Read.All API permission.
        let (graph_resource, graph_scope) = self.graph_token_target().await?;
        let group_scope = format!("{graph_resource}/GroupMember.Read.All");
        let (client_id, scopes) = if self.config.lock().await.get_app_id(&self.domain).is_some() {
            (None, vec![group_scope.as_str()])
        } else {
            (Some(EDGE_BROWSER_CLIENT_ID), vec![graph_scope.as_str()])
        };
        let token = match refresh_cache_entry {
            RefreshCacheEntry::Prt(prt) => {
                let mtoken = self
                    .client
                    .lock()
                    .await
                    .exchange_prt_for_access_token(
                        &prt,
                        scopes.clone(),
                        None,
                        client_id,
                        tpm,
                        machine_key,
                        None,
                        None,
                    )
                    .await;
                // Error fallbacks can call fake_user!, which locks the broker again.
                // Bind each exchange result before handling it so its guard is dropped.
                match mtoken {
                    Ok(val) => val,
                    Err(MsalError::RequestFailed(_)) => {
                        // Retry on network failure, as these can be rather common
                        tokio::time::sleep(Duration::from_millis(500)).await;
                        let retry_result = self
                            .client
                            .lock()
                            .await
                            .exchange_prt_for_access_token(
                                &prt,
                                scopes,
                                None,
                                client_id,
                                tpm,
                                machine_key,
                                None,
                                None,
                            )
                            .await;
                        net_down_check!(
                            retry_result,
                            Err(e) => {
                                error!("{:?}", e);
                                // Never return IdpError::NotFound. This deletes the existing
                                // user from the cache.
                                fake_user!()
                            }
                        )
                    }
                    Err(MsalError::AcquireTokenFailed(err_resp))
                        if err_resp.error_codes.contains(&CONSENT_REQUIRED) =>
                    {
                        /* Consent has not been granted for the application
                         * to access the Graph API. Retry without Graph API
                         * scopes - authentication can still proceed but group
                         * names will not be resolved. */
                        warn!(
                            "Consent not granted for Graph API access. \
                               Retrying token exchange without Graph API scopes."
                        );
                        let retry_result = self
                            .client
                            .lock()
                            .await
                            .exchange_prt_for_access_token(
                                &prt,
                                vec![],
                                Some(graph_resource.clone()),
                                None,
                                tpm,
                                machine_key,
                                None,
                                None,
                            )
                            .await;
                        match retry_result {
                            Ok(val) => val,
                            Err(e) => {
                                error!("{:?}", e);
                                // Never return IdpError::NotFound. This deletes the existing
                                // user from the cache.
                                fake_user!()
                            }
                        }
                    }
                    Err(MsalError::AcquireTokenFailed(err_resp))
                        if client_id == Some(EDGE_BROWSER_CLIENT_ID) =>
                    {
                        /* Authentication failed with Edge Browser client ID.
                         * Fall back to default app ID - group names may not
                         * be resolved but authentication can proceed. */
                        info!(
                            "Token acquisition failed with Edge Browser app ({}). \
                             Retrying with default app ID.",
                            err_resp.error_description
                        );
                        let retry_result = self
                            .client
                            .lock()
                            .await
                            .exchange_prt_for_access_token(
                                &prt,
                                scopes,
                                None,
                                Some(DEFAULT_APP_ID),
                                tpm,
                                machine_key,
                                None,
                                None,
                            )
                            .await;
                        match retry_result {
                            Ok(val) => val,
                            Err(e) => {
                                error!("{:?}", e);
                                // Never return IdpError::NotFound. This deletes the existing
                                // user from the cache.
                                fake_user!()
                            }
                        }
                    }
                    Err(MsalError::AADSTSError(_)) if client_id == Some(EDGE_BROWSER_CLIENT_ID) => {
                        /* AADSTS error with Edge Browser client ID (e.g. CA
                         * policy requiring device compliance). Fall back to
                         * default app ID. */
                        info!(
                            "AADSTS error with Edge Browser app. \
                             Retrying with default app ID."
                        );
                        let retry_result = self
                            .client
                            .lock()
                            .await
                            .exchange_prt_for_access_token(
                                &prt,
                                scopes,
                                None,
                                Some(DEFAULT_APP_ID),
                                tpm,
                                machine_key,
                                None,
                                None,
                            )
                            .await;
                        match retry_result {
                            Ok(val) => val,
                            Err(e) => {
                                error!("{:?}", e);
                                // Never return IdpError::NotFound. This deletes the existing
                                // user from the cache.
                                fake_user!()
                            }
                        }
                    }
                    Err(e) => {
                        error!("{:?}", e);
                        // Never return IdpError::NotFound. This deletes the existing
                        // user from the cache.
                        fake_user!()
                    }
                }
            }
            RefreshCacheEntry::RefreshToken(refresh_token) => {
                let (ip_versions, request_timeout) = {
                    let cfg = self.config.lock().await;
                    (cfg.get_ip_versions(), cfg.get_request_timeout())
                };
                let client = PublicClientApplication::new(
                    BROKER_APP_ID,
                    None,
                    Duration::from_secs(request_timeout),
                    &ip_versions,
                )
                .map_err(|e| {
                    error!("Failed to create public client application: {:?}", e);
                    IdpError::BadRequest
                })?;
                let refresh_scopes =
                    graph_refresh_scopes(&graph_scope, self.is_consumer_tenant().await);
                let mtoken = client
                    .acquire_token_by_refresh_token(&refresh_token, refresh_scopes.clone())
                    .await;
                match mtoken {
                    Ok(val) => val,
                    Err(MsalError::RequestFailed(_)) => {
                        // Retry on network failure, as these can be rather common
                        tokio::time::sleep(Duration::from_millis(500)).await;
                        net_down_check!(
                            client
                                .acquire_token_by_refresh_token(&refresh_token, refresh_scopes)
                                .await,
                            Err(e) => {
                                error!("{:?}", e);
                                // Never return IdpError::NotFound. This deletes the existing
                                // user from the cache.
                                fake_user!()
                            }
                        )
                    }
                    Err(e) => {
                        error!("{:?}", e);
                        // Never return IdpError::NotFound. This deletes the existing
                        // user from the cache.
                        fake_user!()
                    }
                }
            }
        };
        match self
            .token_validate(&account_id, &token, old_token, PrtCacheUpdate::Fresh)
            .await
        {
            Ok(AuthResult::Success { mut token }) => {
                /* Set the GECOS from the old_token, since MS doesn't
                 * provide this during a silent acquire
                 */
                if let Some(old_token) = old_token {
                    token.displayname.clone_from(&old_token.displayname)
                }
                Ok(UserTokenState::Update(token))
            }
            // Never return IdpError::NotFound. This deletes the existing
            // user from the cache.
            Ok(AuthResult::Denied(_)) | Ok(AuthResult::Next(_)) => fake_user!(),
            Err(_) => fake_user!(),
        }
    }

    #[instrument(skip(self, account_id, _token, keystore, _tpm, _machine_key, _shutdown_rx))]
    async fn unix_user_online_auth_init<D: KeyStoreTxn + Send>(
        &self,
        account_id: &str,
        _token: Option<&UserToken>,
        service: &str,
        no_hello_pin: bool,
        force_reauth: bool,
        gdm_browser: bool,
        keystore: &mut D,
        _tpm: &mut tpm::provider::BoxedDynTpm,
        _machine_key: &tpm::structures::StorageKey,
        _shutdown_rx: &broadcast::Receiver<()>,
    ) -> Result<(AuthRequest, AuthCredHandler), IdpError> {
        macro_rules! net_down_check {
            ($res:expr, $($pat:pat => $result:expr),*) => {
                match $res {
                    Ok(val) => val,
                    Err(MsalError::RequestFailed(msg)) => {
                        let url = extract_base_url!(msg);
                        info!(?url, "Network down detected");
                        let mut state = self.state.lock().await;
                        *state = CacheState::OfflineNextCheck(SystemTime::now() + OFFLINE_NEXT_CHECK);
                        return Ok((
                            AuthRequest::InitDenied {
                                msg: "Network outage detected."
                                    .to_string(),
                            },
                            AuthCredHandler::None,
                        ));
                    },
                    $($pat => $result),*
                }
            }
        }

        let hello_key = match self.fetch_hello_key(account_id, keystore) {
            Ok((hello_key, _keytype)) => Some(hello_key),
            Err(_) => None,
        };
        let remote_services = self
            .config
            .lock()
            .await
            .get_password_only_remote_services_deny_list();
        // Check if this is a remote service:
        // - Service starts with "remote:" (set by PAM module when PAM_RHOST is set)
        // - Service name contains any entry from remote_services_deny_list
        let is_remote_service = service.starts_with("remote:")
            || remote_services
                .iter()
                .any(|s| !s.is_empty() && service.contains(s));
        let hello_totp_enabled = check_hello_totp_enabled!(self);
        let console_password_only = self.config.lock().await.get_allow_console_password_only();
        let allow_remote_hello = self.config.lock().await.get_allow_remote_hello();
        // Skip Hello authentication if it is disabled by config
        let hello_enabled = self.config.lock().await.get_enable_hello();
        let hello_pin_retry_count = self.config.lock().await.get_hello_pin_retry_count();
        let intune_enrollment_required =
            self.config.lock().await.get_apply_policy() && !self.is_intune_enrolled(keystore).await;
        if !self.is_domain_joined(keystore).await
            || hello_key.is_none()
            || !hello_enabled
            || (is_remote_service && !hello_totp_enabled && !allow_remote_hello)
            || should_block_hello_pin_attempts(
                self.bad_pin_counter.bad_pin_count(account_id).await,
                hello_pin_retry_count,
            )
            || intune_enrollment_required
            || no_hello_pin
            || force_reauth
        {
            if (self.delayed_init().await).is_err() {
                // Initialization failed. Report that the system is offline. We
                // can't proceed with initialization until the system is online.
                info!("Network down detected");
                let mut state = self.state.lock().await;
                *state = CacheState::OfflineNextCheck(SystemTime::now() + OFFLINE_NEXT_CHECK);
                return Ok((
                    AuthRequest::InitDenied {
                        msg: tr("Network outage detected."),
                    },
                    AuthCredHandler::None,
                ));
            }
            // For remote connections (SSH), force MFA to ensure security.
            // For local terminal authentication (GDM, etc.), don't force MFA
            // to allow natural passwordless flow without prematurely triggering
            // MFA notifications.
            debug!(
                "Service '{}' remote_service={} console_password_only={}",
                service, is_remote_service, console_password_only
            );
            if self.config.lock().await.get_enable_experimental_mfa() {
                let mut auth_options = vec![];
                if self.config.lock().await.get_enable_passwordless() {
                    auth_options.push(AuthOption::Passwordless);
                }
                if !is_remote_service {
                    auth_options.push(AuthOption::Fido);
                    let cfg = self.config.lock().await;
                    if cfg.get_enable_experimental_passwordless_fido() {
                        auth_options.push(AuthOption::PasswordlessFido);
                    }
                    if cfg.get_enable_passwordless_security_key() {
                        auth_options.push(AuthOption::PasswordlessSecurityKey);
                    }
                    if cfg.get_enable_passwordless_qr_bluetooth() {
                        auth_options.push(AuthOption::PasswordlessQrBluetooth);
                    }
                }

                if is_remote_service || !console_password_only {
                    auth_options.push(AuthOption::ForceMFA);
                }
                if is_remote_service {
                    auth_options.push(AuthOption::RemoteSession);
                }
                if self.config.lock().await.get_use_intune_auth_resource() {
                    auth_options.push(AuthOption::IntuneEnable);
                }

                let mut attempts = 0;
                let auth_init = loop {
                    let auth_init_attempt = net_down_check!(
                        self.client
                            .lock()
                            .await
                            .check_user_exists(account_id, &auth_options)
                            .await,
                        Err(e) => {
                            error!("{:?}", e);
                            return Err(IdpError::BadRequest);
                        }
                    );
                    let delay = throttle_backoff_delay(attempts);
                    attempts += 1;
                    match auth_init_attempt.try_exists() {
                        Ok(_) => break auth_init_attempt,
                        Err(MsalError::AADSTSError(e)) => {
                            if attempts > 2 {
                                error!("{:?}", e);
                                return Ok((
                                    AuthRequest::InitDenied {
                                        msg: tr("Authentication service is temporarily unavailable. Please try again shortly."),
                                    },
                                    AuthCredHandler::None,
                                ));
                            }
                            match e.code {
                                THROTTLING_ERROR => {
                                    info!(?e, "Throttling authentication attempt");
                                    tokio::time::sleep(delay).await;
                                    continue;
                                }
                                RETRYABLE_ERROR => {
                                    info!(?e, "Transient error, retrying");
                                    tokio::time::sleep(delay).await;
                                    continue;
                                }
                                _ => {
                                    error!("{:?}", e);
                                    return Err(IdpError::BadRequest);
                                }
                            }
                        }
                        Err(e) => {
                            error!("{:?}", e);
                            return Err(IdpError::BadRequest);
                        }
                    }
                };

                // Sign-in frequency optimization: For console logins with password_only mode,
                // request password first and use PasswordFirst handler. This allows us to
                // validate the password via ROPC and check PRT for sign-in frequency before
                // potentially skipping MFA (if the frequency is satisfied).
                if console_password_only && !is_remote_service && !auth_init.passwordless() {
                    debug!(
                        "Console password-only mode: requesting password first to check sign-in frequency",
                    );
                    // Check if the network is up before prompting for password
                    if !self.attempt_online(SystemTime::now()).await {
                        return Ok((
                            AuthRequest::InitDenied {
                                msg: tr("Network outage detected."),
                            },
                            AuthCredHandler::None,
                        ));
                    }
                    let is_domain_joined = self.is_domain_joined(keystore).await;
                    return Ok((
                        AuthRequest::Password {
                            prompt: None,
                            long_prompt: None,
                        },
                        AuthCredHandler::PasswordFirst {
                            auth_options,
                            is_domain_joined,
                            gdm_browser: false,
                        },
                    ));
                }

                if !auth_init.passwordless() {
                    // Check if the network is even up prior to sending a
                    // password prompt.
                    if !self.attempt_online(SystemTime::now()).await {
                        return Ok((
                            AuthRequest::InitDenied {
                                msg: tr("Network outage detected."),
                            },
                            AuthCredHandler::None,
                        ));
                    }
                    Ok((
                        AuthRequest::Password {
                            prompt: None,
                            long_prompt: None,
                        },
                        AuthCredHandler::None,
                    ))
                } else {
                    let mfa_method = self.config.lock().await.get_mfa_method();
                    let flow = net_down_check!(
                        self.initiate_mfa_flow_with_fallback(
                                account_id,
                                None,
                                &auth_options,
                                Some(auth_init),
                                mfa_method
                            )
                            .await,
                        Err(MsalError::PasswordRequired) => {
                            return Ok((
                                AuthRequest::Password {
                                    prompt: None,
                                    long_prompt: None,
                                },
                                AuthCredHandler::None,
                            ));
                        },
                        Err(e) => {
                            error!("{:?}", e);
                            return Err(IdpError::BadRequest);
                        }
                    );
                    passwordless_mfa_response(flow)
                }
            } else {
                let force_mfa = is_remote_service || !console_password_only;
                if gdm_browser && !is_remote_service {
                    if let Some(prompt) = self.begin_browser_auth(account_id, force_mfa, None).await
                    {
                        return Ok(prompt);
                    }
                }
                Ok(net_down_check!(
                    self.begin_device_auth(force_mfa, is_remote_service, None).await,
                    Err(e) => {
                        error!(?e, "Failed to start device authorization");
                        return Err(IdpError::BadRequest);
                    }
                ))
            }
        } else {
            // Check if the network is even up prior to sending a PIN prompt,
            // otherwise we duplicate the PIN prompt when the network goes down.
            if !self.attempt_online(SystemTime::now()).await {
                // We are offline, fail the authentication now
                debug!("Network down encountered during online auth init");
                return Err(IdpError::BadRequest);
            }

            let handler = if gdm_browser && !is_remote_service {
                AuthCredHandler::GdmBrowserPin
            } else {
                AuthCredHandler::None
            };
            Ok((AuthRequest::Pin, handler))
        }
    }

    #[instrument(skip(
        self,
        account_id,
        old_token,
        cred_handler,
        pam_next_req,
        keystore,
        tpm,
        machine_key,
        _shutdown_rx
    ))]
    async fn unix_user_online_auth_step<D: KeyStoreTxn + Send>(
        &self,
        account_id: &str,
        old_token: &UserToken,
        service: &str,
        no_hello_pin: bool,
        cred_handler: &mut AuthCredHandler,
        pam_next_req: PamAuthRequest,
        keystore: &mut D,
        tpm: &mut tpm::provider::BoxedDynTpm,
        machine_key: &tpm::structures::StorageKey,
        _shutdown_rx: &broadcast::Receiver<()>,
    ) -> Result<(AuthResult, AuthCacheAction), IdpError> {
        macro_rules! net_down_check {
            ($res:expr, $($pat:pat => $result:expr),*) => {
                match $res {
                    Err(MsalError::RequestFailed(msg)) => {
                        let url = extract_base_url!(msg);
                        info!(?url, "Network down detected");
                        let mut state = self.state.lock().await;
                        *state = CacheState::OfflineNextCheck(SystemTime::now() + OFFLINE_NEXT_CHECK);
                        // Report the network outage to the user via PAM INFO.
                        return Ok((AuthResult::Denied(tr("Network outage detected.")), AuthCacheAction::None));
                    },
                    Err(MsalError::AcquireTokenFailed(e)) => {
                        check_new_device_enrollment_required!(e, self, keystore)
                    },
                    $($pat => $result),*
                }
            }
        }

        if (self.delayed_init().await).is_err() {
            // Initialization failed. Report that the system is offline. We
            // can't proceed with initialization until the system is online.
            info!("Network down detected");
            let mut state = self.state.lock().await;
            *state = CacheState::OfflineNextCheck(SystemTime::now() + OFFLINE_NEXT_CHECK);
            // Report the network outage to the user via PAM INFO.
            return Ok((
                AuthResult::Denied(tr("Network outage detected.")),
                AuthCacheAction::None,
            ));
        }

        let remote_services = self
            .config
            .lock()
            .await
            .get_password_only_remote_services_deny_list();
        let is_remote_service = service.starts_with("remote:")
            || remote_services
                .iter()
                .any(|s| !s.is_empty() && service.contains(s));
        let hello_totp_enabled = check_hello_totp_enabled!(self);
        let console_password_only = self.config.lock().await.get_allow_console_password_only();
        let require_hello_totp =
            hello_totp_enabled && (is_remote_service || !console_password_only);

        macro_rules! intune_enroll {
            ($token:ident) => {
                match self
                    .intune_enroll(None, None, tpm, &$token, machine_key)
                    .await
                {
                    Ok((intune_key, intune_device_id)) => {
                        {
                            let mut config = self.config.lock().await;
                            config.set(&self.domain, "intune_device_id", &intune_device_id);
                            if let Err(e) = config.write_server_config() {
                                error!(?e, "Failed to write Intune join configuration.");
                                return Ok((
                                    AuthResult::Denied(tr("Failed to save device configuration. Please contact your administrator.")),
                                    AuthCacheAction::None,
                                ));
                            }
                        }
                        let intune_tag = self.fetch_intune_key_tag();
                        if let Err(e) = keystore.insert_tagged_hsm_key(&intune_tag, &intune_key) {
                            error!(?e, "Failed inserting the intune key into the keystore.");
                            return Ok((
                                AuthResult::Denied(tr("Failed to store device credentials. Please contact your administrator.")),
                                AuthCacheAction::None,
                            ));
                        }
                    }
                    Err(IdpError::NotFound { .. }) => {}
                    Err(e) => {
                        error!(?e, "Failed to enroll in Intune, will retry later.");
                    }
                }
            };
        }
        macro_rules! enroll_and_obtain_enrolled_token {
            // Only PasswordFirst opts into the downstream MFA transition. In
            // particular, a repeated demand after MFA completion must deny.
            ($token:ident, $cred:expr) => {{
                enroll_and_obtain_enrolled_token!($token, $cred, {})
            }};
            ($token:ident, $cred:expr, $on_mfa_required:block) => {{
                if !self.is_domain_joined(keystore).await {
                    debug!("Device is not enrolled. Enrolling now.");
                    if let Err(e) = self.join_domain(tpm, &$token, keystore, machine_key).await {
                        if is_mfa_required_for_enrollment(&e) {
                            info!("Device enrollment requires MFA; restarting authentication with ForceMFA.");

                            let (
                                console_password_only,
                                remote_services,
                                enable_experimental_passwordless_fido,
                                enable_passwordless_security_key,
                                enable_passwordless_qr_bluetooth,
                                enable_passwordless,
                                mfa_method,
                                use_intune_auth_resource,
                            ) = {
                                let cfg = self.config.lock().await;
                                (
                                    cfg.get_allow_console_password_only(),
                                    cfg.get_password_only_remote_services_deny_list(),
                                    cfg.get_enable_experimental_passwordless_fido(),
                                    cfg.get_enable_passwordless_security_key(),
                                    cfg.get_enable_passwordless_qr_bluetooth(),
                                    cfg.get_enable_passwordless(),
                                    cfg.get_mfa_method(),
                                    cfg.get_use_intune_auth_resource(),
                                )
                            };
                            let is_remote_service = service.starts_with("remote:")
                                || remote_services
                                    .iter()
                                    .any(|s| !s.is_empty() && service.contains(s));
                            let mut auth_options = vec![AuthOption::ForceMFA];
                            if enable_passwordless {
                                auth_options.push(AuthOption::Passwordless);
                            }
                            if !is_remote_service {
                                auth_options.push(AuthOption::Fido);
                                if enable_experimental_passwordless_fido {
                                    auth_options.push(AuthOption::PasswordlessFido);
                                }
                                if enable_passwordless_security_key {
                                    auth_options.push(AuthOption::PasswordlessSecurityKey);
                                }
                                if enable_passwordless_qr_bluetooth {
                                    auth_options.push(AuthOption::PasswordlessQrBluetooth);
                                }
                            }
                            if is_remote_service {
                                auth_options.push(AuthOption::RemoteSession);
                            } else if console_password_only {
                                debug!(
                                    "Forcing MFA for device enrollment despite console password-only mode."
                                );
                            }
                            if use_intune_auth_resource {
                                auth_options.push(AuthOption::IntuneEnable);
                            }

                            let enrollment_cred: Option<String> = $cred;
                            let flow = net_down_check!(
                                self.initiate_mfa_flow_with_fallback(
                                    account_id,
                                    enrollment_cred.as_deref(),
                                    &auth_options,
                                    None,
                                    mfa_method,
                                )
                                .await,
                                Ok(flow) => flow,
                                Err(MsalError::ChangePassword) => {
                                    if let Some(old_cred) = enrollment_cred.as_ref() {
                                        return Ok(password_change_required(cred_handler, old_cred.clone()));
                                    }
                                    error!("Password change required, but no old password is available.");
                                    return Ok((
                                        AuthResult::Denied(msal_error_to_user_message(&MsalError::ChangePassword)),
                                        AuthCacheAction::None,
                                    ));
                                },
                                Err(e) => {
                                    error!("MFA flow initiation failed after enrollment MFA demand: {:?}", e);
                                    return Ok((
                                        AuthResult::Denied(msal_error_to_user_message(&e)),
                                        AuthCacheAction::None,
                                    ));
                                }
                            );
                            nested_auth_handle_mfa_resp!(flow, enrollment_cred)
                        }
                        error!("Failed to join domain: {:?}", e);
                        return Ok((
                            AuthResult::Denied(enrollment_error_to_user_message(&e)),
                            AuthCacheAction::None,
                        ));
                    }
                } else if !self.is_intune_enrolled(keystore).await {
                    intune_enroll!($token);
                }
                // If an app_id is defined in the config, the app should have the
                // GroupMember.Read.All API permission.
                let (graph_resource, graph_scope) = self.graph_token_target().await?;
                let group_scope = format!("{graph_resource}/GroupMember.Read.All");
                let (client_id, scopes) = if self.config.lock().await.get_app_id(&self.domain).is_some() {
                    (None, vec![group_scope.as_str()])
                } else {
                    (
                        Some(EDGE_BROWSER_CLIENT_ID),
                        vec![graph_scope.as_str()],
                    )
                };
                let mtoken2 = self
                    .client
                    .lock()
                    .await
                    .acquire_token_by_refresh_token(
                        &$token.refresh_token,
                        scopes.clone(),
                        None,
                        client_id,
                        tpm,
                        machine_key,
                    )
                    .await;
                let mtoken2 = on_token_mfa_required!(mtoken2, $on_mfa_required);
                net_down_check!(mtoken2,
                    Ok(token) => token,
                    Err(e) => {
                        error!("{:?}", e);
                        // If the caller did not opt into the password-only
                        // escape, MFA is still required. Do not try a different
                        // client to work around that demand after MFA completion.
                        if is_mfa_required_for_token(&e) {
                            return Ok((
                                AuthResult::Denied(msal_error_to_user_message(&e)),
                                AuthCacheAction::None,
                            ));
                        }
                        match e {
                            MsalError::AcquireTokenFailed(err_resp) => {
                                if err_resp.error_codes.contains(&DEVICE_AUTH_FAIL) {
                                    /* A device authentication failure may happen
                                     * if Azure hasn't finished replicating the new
                                     * device object. Wait 5 seconds and try again. */
                                    info!("Azure hasn't finished replicating the device...");
                                    info!("Retrying in 5 seconds");
                                    tokio::time::sleep(Duration::from_secs(5)).await;
                                    net_down_check!(
                                        self.client
                                            .lock()
                                            .await
                                            .acquire_token_by_refresh_token(
                                                &$token.refresh_token,
                                                scopes,
                                                None,
                                                client_id,
                                                tpm,
                                                machine_key,
                                            )
                                            .await,
                                        Ok(token) => token,
                                        Err(e) => {
                                            error!("{:?}", e);
                                            return Ok((
                                                AuthResult::Denied(msal_error_to_user_message(&e)),
                                                AuthCacheAction::None,
                                            ));
                                        }
                                    )
                                } else if err_resp.error_codes.contains(&CONSENT_REQUIRED) {
                                    /* Consent has not been granted for the application
                                     * to access the Graph API. Continue authentication
                                     * without group name resolution - groups will use
                                     * object_id as the name instead. */
                                    warn!("Consent not granted for Graph API access. \
                                           Group names will not be resolved.");
                                    $token.clone()
                                } else if client_id == Some(EDGE_BROWSER_CLIENT_ID) {
                                    /* Authentication failed with Edge Browser client ID.
                                     * Fall back to default app ID - group names may not
                                     * be resolved but authentication can proceed. */
                                    info!(
                                        "Token acquisition failed with Edge Browser app ({}). \
                                         Retrying with default app ID.",
                                        err_resp.error_description
                                    );
                                    match self.client
                                        .lock()
                                        .await
                                        .acquire_token_by_refresh_token(
                                            &$token.refresh_token,
                                            scopes,
                                            None,
                                            Some(DEFAULT_APP_ID),
                                            tpm,
                                            machine_key,
                                        )
                                        .await
                                    {
                                        Ok(token) => token,
                                        Err(e) => {
                                            error!("{:?}", e);
                                            return Ok((
                                                AuthResult::Denied(msal_error_to_user_message(&e)),
                                                AuthCacheAction::None,
                                            ));
                                        }
                                    }
                                } else {
                                    // Return the AAD error description to the user
                                    return Ok((
                                        AuthResult::Denied(err_resp.error_description.clone()),
                                        AuthCacheAction::None,
                                    ));
                                }
                            }
                            MsalError::AADSTSError(_)
                                if client_id == Some(EDGE_BROWSER_CLIENT_ID) =>
                            {
                                /* AADSTS error with Edge Browser client ID
                                 * (e.g. CA policy). Fall back to default app ID. */
                                info!(
                                    "AADSTS error with Edge Browser app. \
                                     Retrying with default app ID."
                                );
                                let retry = self.client
                                    .lock()
                                    .await
                                    .acquire_token_by_refresh_token(
                                        &$token.refresh_token,
                                        scopes,
                                        None,
                                        Some(DEFAULT_APP_ID),
                                        tpm,
                                        machine_key,
                                    )
                                    .await;
                                match on_token_mfa_required!(retry, $on_mfa_required) {
                                    Ok(token) => token,
                                    Err(e) => {
                                        error!("{:?}", e);
                                        return Ok((
                                            AuthResult::Denied(msal_error_to_user_message(&e)),
                                            AuthCacheAction::None,
                                        ));
                                    }
                                }
                            }
                            _ => {
                                // Return a user-friendly error message
                                return Ok((
                                    AuthResult::Denied(msal_error_to_user_message(&e)),
                                    AuthCacheAction::None,
                                ));
                            }
                        }
                    }
                )
            }};
        }
        // Issue #1051: Initiate online re-authentication when the cached
        // PRT/refresh token has expired but the Hello key and PIN are still valid.
        // The validated PIN is carried through so the new PRT can be sealed with
        // the existing Hello key after successful re-authentication.
        //
        // When experimental_mfa is enabled, uses the interactive MFA flow (push
        // notification, FIDO, code entry) for a smoother UX. Otherwise falls
        // back to browser sign-in or device authorization.
        macro_rules! request_reauth {
            ($reauth_pin:expr) => {{
                let reauth_pin_value = Zeroizing::new($reauth_pin);
                let (
                    console_password_only,
                    remote_services,
                    enable_experimental_mfa,
                    enable_experimental_passwordless_fido,
                    enable_passwordless_security_key,
                    enable_passwordless_qr_bluetooth,
                    enable_passwordless,
                    mfa_method,
                    use_intune_auth_resource,
                ) = {
                    let cfg = self.config.lock().await;
                    (
                        cfg.get_allow_console_password_only(),
                        cfg.get_password_only_remote_services_deny_list(),
                        cfg.get_enable_experimental_mfa(),
                        cfg.get_enable_experimental_passwordless_fido(),
                        cfg.get_enable_passwordless_security_key(),
                        cfg.get_enable_passwordless_qr_bluetooth(),
                        cfg.get_enable_passwordless(),
                        cfg.get_mfa_method(),
                        cfg.get_use_intune_auth_resource(),
                    )
                };
                let is_remote_service = service.starts_with("remote:")
                    || remote_services
                        .iter()
                        .any(|s| !s.is_empty() && service.contains(s));

                if enable_experimental_mfa {
                    // Interactive MFA flow: supports push notifications, FIDO,
                    // and code entry. Better UX than DAG for most users.
                    let mut auth_options = vec![];
                    if enable_passwordless {
                        auth_options.push(AuthOption::Passwordless);
                    }
                    if !is_remote_service {
                        auth_options.push(AuthOption::Fido);
                        if enable_experimental_passwordless_fido {
                            auth_options.push(AuthOption::PasswordlessFido);
                        }
                        if enable_passwordless_security_key {
                            auth_options.push(AuthOption::PasswordlessSecurityKey);
                        }
                        if enable_passwordless_qr_bluetooth {
                            auth_options.push(AuthOption::PasswordlessQrBluetooth);
                        }
                    }
                    if is_remote_service || !console_password_only {
                        auth_options.push(AuthOption::ForceMFA);
                    }
                    if is_remote_service {
                        auth_options.push(AuthOption::RemoteSession);
                    }
                    if use_intune_auth_resource {
                        auth_options.push(AuthOption::IntuneEnable);
                    }

                    let flow = match self
                        .initiate_mfa_flow_with_fallback(
                            account_id,
                            None, // No password — we only have the PIN
                            &auth_options,
                            None, // No auth_init — user already exists
                            mfa_method
                        )
                        .await
                    {
                        Ok(flow) => flow,
                        Err(MsalError::RequestFailed(msg)) => {
                            let url = extract_base_url!(msg);
                            info!(?url, "Network down detected during reauth MFA initiation");
                            let mut state = self.state.lock().await;
                            *state = CacheState::OfflineNextCheck(
                                SystemTime::now() + OFFLINE_NEXT_CHECK,
                            );
                            return Ok((
                                AuthResult::Denied(tr("Network outage detected.")),
                                AuthCacheAction::None,
                            ));
                        }
                        Err(MsalError::PasswordRequired) => {
                            // Azure requires a password for this flow. Prompt for
                            // password and continue with the regular password+MFA
                            // path so we can avoid DAG when possible.
                            debug!("MFA flow requires password; prompting password reauth.");
                            *cred_handler = AuthCredHandler::ReauthPassword {
                                reauth_hello_pin: reauth_pin_value,
                            };
                            return Ok((
                                AuthResult::Next(AuthRequest::Password {
                                    prompt: None,
                                    long_prompt: None,
                                }),
                                AuthCacheAction::None,
                            ));
                        }
                        Err(e) => {
                            error!("Failed to initiate reauth MFA flow: {:?}", e);
                            return Ok((
                                AuthResult::Denied(
                                    tr("Your session has expired. Please sign in again."),
                                ),
                                AuthCacheAction::None,
                            ));
                        }
                    };

                    let (request, handler) = reauth_mfa_response(flow, reauth_pin_value)?;
                    *cred_handler = handler;
                    debug!("Session expired, initiating MFA re-authentication with existing Hello key.");
                    return Ok((AuthResult::Next(request), AuthCacheAction::None));
                } else {
                    let force_mfa = is_remote_service || !console_password_only;
                    if matches!(cred_handler, AuthCredHandler::GdmBrowserPin) && !is_remote_service {
                        if let Some((prompt, handler)) = self.begin_browser_auth(
                            account_id, force_mfa, Some(reauth_pin_value.clone()),
                        ).await {
                            *cred_handler = handler;
                            return Ok((AuthResult::Next(prompt), AuthCacheAction::None));
                        }
                    }
                    let (prompt, handler) = net_down_check!(
                        self.begin_device_auth(force_mfa, is_remote_service, Some(reauth_pin_value)).await,
                        Ok(result) => result,
                        Err(e) => {
                            error!(?e, "Failed to initiate reauth device flow");
                            return Ok((
                                AuthResult::Denied(tr("Your session has expired. Please sign in again.")),
                                AuthCacheAction::None,
                            ));
                        }
                    );
                    *cred_handler = handler;
                    return Ok((AuthResult::Next(prompt), AuthCacheAction::None));
                }
            }};
        }
        macro_rules! sspr_demand_hello_fallback {
            ($loaded_hello_key:ident, $cred:ident, $require_hello_totp:expr) => {{
                // Hello authentication already succeeded,
                // but SSPR demand was sent. Proceed and permit
                // this authentication so the user has the opportunity
                // to fix this (SSO will fail until this is fixed).
                warn!(
                    "AADSTS{} (SSPR required) encountered; permitting auth via local Hello Pin",
                    PASSWORD_RESET_REGISTRATION_REQUIRED
                );
                if $require_hello_totp {
                    if !check_hello_totp_setup!(self, account_id, keystore) {
                        return impl_setup_hello_totp_with_storage_key!(
                            account_id,
                            $loaded_hello_key.storage_key(),
                            $cred,
                            tpm,
                            cred_handler
                        );
                    } else {
                        *cred_handler = AuthCredHandler::HelloTOTP {
                            cred: $cred.clone(),
                            pending_sealed_totp: None,
                        };
                        return Ok((
                            AuthResult::Next(AuthRequest::HelloTOTP {
                                msg: tr(
                                    "Please enter your Hello TOTP code from your Authenticator:",
                                ) + " ",
                            }),
                            AuthCacheAction::None,
                        ));
                    }
                } else {
                    return Ok((
                        AuthResult::Success {
                            token: old_token.clone(),
                        },
                        AuthCacheAction::None,
                    ));
                }
            }};
        }
        macro_rules! auth_and_validate_hello_key {
            ($loaded_hello_key:ident, $keytype:ident, $cred:ident, $require_hello_totp:expr, $hello_key_was_just_provisioned:expr) => {{
                // If an app_id is defined in the config, the app should have the
                // GroupMember.Read.All API permission.
                let (graph_resource, graph_scope) = self.graph_token_target().await?;
                let group_scope = format!("{graph_resource}/GroupMember.Read.All");
                let (client_id, scopes) = if self.config.lock().await.get_app_id(&self.domain).is_some() {
                    (None, vec![group_scope.as_str()])
                } else {
                    (
                        Some(EDGE_BROWSER_CLIENT_ID),
                        vec![graph_scope.as_str()],
                    )
                };
                // Prefer an existing, unexpired PRT. The access-token exchange is
                // still an online authorization check, but does not issue another
                // PRT on every login.
                let cached_prt = if $keytype == KeyType::Hello {
                    match self.refresh_cache.refresh_token(account_id).await {
                        Ok(RefreshCacheEntry::Prt(prt)) => Some(prt),
                        Ok(RefreshCacheEntry::RefreshToken(_)) | Err(_)
                            if !$hello_key_was_just_provisioned =>
                        {
                            let hello_prt_tag = self.fetch_hello_prt_key_tag(account_id);
                            match keystore.get_tagged_hsm_key(&hello_prt_tag) {
                                Ok(Some(hello_prt)) => {
                                    let unsealed_prt = self
                                        .client
                                        .lock()
                                        .await
                                        .unseal_user_prt_with_loaded_ms_hello_key(
                                            &hello_prt,
                                            &$loaded_hello_key,
                                            tpm,
                                            machine_key,
                                        );
                                    match unsealed_prt {
                                        Ok((prt, false)) => Some(prt),
                                        Ok((_, true)) => None,
                                        Err(e) => {
                                            warn!(?e, "Failed to unseal cached PRT");
                                            None
                                        }
                                    }
                                }
                                Ok(None) | Err(_) => None,
                            }
                        }
                        Ok(RefreshCacheEntry::RefreshToken(_)) | Err(_) => None,
                    }
                } else {
                    None
                };

                let mut prt_renewed = false;
                let cached_prt_token = if let Some(prt) = cached_prt {
                    let exchange_result = self
                        .client
                        .lock()
                        .await
                        .exchange_prt_for_access_token(
                            &prt,
                            scopes.clone(),
                            None,
                            client_id,
                            tpm,
                            machine_key,
                            None,
                            None,
                        )
                        .await;
                    let exchange_result = match exchange_result {
                        // Once Entra requires reauthentication, do not retry an
                        // alternate app and accidentally treat a network failure
                        // from that retry as permission for offline Hello.
                        Err(MsalError::AcquireTokenFailed(e))
                            if is_sign_in_frequency_expired(&e.error_codes) =>
                        {
                            Err(MsalError::AcquireTokenFailed(e))
                        }
                        Err(MsalError::AcquireTokenFailed(e))
                            if e.error_codes.contains(&CONSENT_REQUIRED) =>
                        {
                            warn!("Consent not granted for Graph API access; retrying cached PRT without Graph scopes");
                            self.client
                                .lock()
                                .await
                                .exchange_prt_for_access_token(
                                    &prt,
                                    vec![],
                                    Some(graph_resource.clone()),
                                    None,
                                    tpm,
                                    machine_key,
                                    None,
                                    None,
                                )
                                .await
                        }
                        Err(MsalError::AcquireTokenFailed(_)) | Err(MsalError::AADSTSError(_))
                            if client_id == Some(EDGE_BROWSER_CLIENT_ID) =>
                        {
                            info!("Cached PRT exchange failed with Edge Browser app; retrying with default app ID");
                            self.client
                                .lock()
                                .await
                                .exchange_prt_for_access_token(
                                    &prt,
                                    scopes.clone(),
                                    None,
                                    Some(DEFAULT_APP_ID),
                                    tpm,
                                    machine_key,
                                    None,
                                    None,
                                )
                                .await
                        }
                        result => result,
                    };
                    match exchange_result {
                        Ok(mut token) => {
                            debug!("Reusing cached PRT for Hello token validation");
                            // A reused PRT carries a TGT as old as the PRT. Renew the
                            // PRT if that TGT is expiring; the new PRT is then cached
                            // and persisted as a fresh one.
                            match self
                                .renew_prt_if_cloud_tgt_expiring(account_id, &prt, tpm, machine_key)
                                .await
                            {
                                Some(new_prt) => {
                                    token.prt = Some(new_prt);
                                    prt_renewed = true;
                                }
                                None => token.prt = Some(prt),
                            }
                            Some(token)
                        }
                        Err(e) if $hello_key_was_just_provisioned
                            && !matches!(&e, MsalError::AcquireTokenFailed(response)
                                if is_sign_in_frequency_expired(&response.error_codes)) => {
                            debug!(?e, "Post-enrollment PRT reuse failed; using Hello fallback");
                            None
                        }
                        Err(MsalError::RequestFailed(msg)) => {
                            let url = extract_base_url!(msg);
                            info!(?url, "Network down detected");
                            let mut state = self.state.lock().await;
                            *state = CacheState::OfflineNextCheck(
                                SystemTime::now() + OFFLINE_NEXT_CHECK,
                            );
                            if $require_hello_totp {
                                if !check_hello_totp_setup!(self, account_id, keystore) {
                                    return impl_setup_hello_totp_with_storage_key!(
                                        account_id,
                                        $loaded_hello_key.storage_key(),
                                        $cred,
                                        tpm,
                                        cred_handler
                                    );
                                }
                                *cred_handler = AuthCredHandler::HelloTOTP {
                                    cred: $cred.clone(),
                                    pending_sealed_totp: None,
                                };
                                return Ok((
                                    AuthResult::Next(AuthRequest::HelloTOTP {
                                        msg: tr("Please enter your Hello TOTP code from your Authenticator:") + " ",
                                    }),
                                    AuthCacheAction::None,
                                ));
                            } else {
                                return Ok((
                                    AuthResult::Success {
                                        token: old_token.clone(),
                                    },
                                    AuthCacheAction::None,
                                ));
                            }
                        }
                        Err(ref e) if is_sspr_required(e) => {
                            sspr_demand_hello_fallback!($loaded_hello_key, $cred, $require_hello_totp)
                        }
                        Err(MsalError::AcquireTokenFailed(e)) => {
                            let hello_prt_tag = self.fetch_hello_prt_key_tag(account_id);
                            keystore.delete_tagged_hsm_key(&hello_prt_tag).map_err(|err| {
                                error!("Failed to delete rejected hello PRT: {:?}", err);
                                IdpError::Tpm
                            })?;
                            self.refresh_cache.remove_prt(account_id).await;
                            if is_device_removed_error(&e.error_codes) {
                                check_new_device_enrollment_required!(e, self, keystore)
                            } else {
                                warn!("Cached PRT acquisition failed; requesting online reauthentication");
                                request_reauth!($cred.clone());
                            }
                        }
                        Err(e) => {
                            warn!(?e, "Cached PRT was rejected; requesting online reauthentication");
                            let hello_prt_tag = self.fetch_hello_prt_key_tag(account_id);
                            keystore.delete_tagged_hsm_key(&hello_prt_tag).map_err(|e| {
                                error!("Failed to delete rejected hello PRT: {:?}", e);
                                IdpError::Tpm
                            })?;
                            self.refresh_cache.remove_prt(account_id).await;
                            request_reauth!($cred.clone());
                        }
                    }
                } else {
                    None
                };

                let mut prt_cache_update = PrtCacheUpdate::Fresh;
                let token = if let Some(token) = cached_prt_token {
                    if !prt_renewed {
                        prt_cache_update = PrtCacheUpdate::Reused;
                    }
                    self.bad_pin_counter.reset_bad_pin_count(account_id).await;
                    token
                } else if $keytype == KeyType::Hello {
                    // Release the client lock before reauthentication can lock it again.
                    let hello_result = self
                        .client
                        .lock()
                        .await
                        .acquire_token_by_loaded_ms_hello_key(
                            account_id,
                            &$loaded_hello_key,
                            scopes,
                            None,
                            client_id,
                            tpm,
                            machine_key,
                        )
                        .await;
                    match hello_result {
                        Ok(token) => {
                            self.bad_pin_counter.reset_bad_pin_count(account_id).await;
                            token
                        }
                        // If the network goes down during an online PIN auth, we can downgrade to an
                        // offline auth and permit the authentication to proceed.
                        Err(MsalError::RequestFailed(msg)) => {
                            let url = extract_base_url!(msg);
                            info!(?url, "Network down detected");
                            let mut state = self.state.lock().await;
                            *state =
                                CacheState::OfflineNextCheck(SystemTime::now() + OFFLINE_NEXT_CHECK);
                            if $require_hello_totp {
                                if !check_hello_totp_setup!(self, account_id, keystore) {
                                    return impl_setup_hello_totp_with_storage_key!(
                                        account_id,
                                        $loaded_hello_key.storage_key(),
                                        $cred,
                                        tpm,
                                        cred_handler
                                    );
                                } else {
                                    *cred_handler = AuthCredHandler::HelloTOTP {
                                        cred: $cred.clone(),
                                        pending_sealed_totp: None,
                                    };
                                    return Ok((AuthResult::Next(AuthRequest::HelloTOTP {
                                        msg: tr("Please enter your Hello TOTP code from your Authenticator:") + " ",
                                    }), AuthCacheAction::None));
                                }
                            } else {
                                return Ok((
                                    AuthResult::Success {
                                        token: old_token.clone(),
                                    },
                                    AuthCacheAction::None,
                                ));
                            }
                        }
                        // The SSPR cached-token fallback exists only to let a user reach a
                        // browser on the local machine and complete SSPR enrollment.
                        Err(ref e) if is_sspr_required(e) && !is_remote_service => {
                            sspr_demand_hello_fallback!($loaded_hello_key, $cred, $require_hello_totp)
                        }
                        Err(ref e) if is_sspr_required(e) && is_remote_service => {
                            return Ok((
                                AuthResult::Denied(msal_error_to_user_message(e)),
                                AuthCacheAction::None,
                            ));
                        }
                        Err(ref error) if !$hello_key_was_just_provisioned && is_client_request_loop(error) => {
                            info!("Entra stopped the Hello request loop; requesting online reauthentication");
                            request_reauth!($cred.clone());
                        }
                        Err(MsalError::AcquireTokenFailed(e)) => {
                            if is_sign_in_frequency_expired(&e.error_codes) {
                                self.bad_pin_counter.reset_bad_pin_count(account_id).await;
                                request_reauth!($cred.clone());
                            } else if e.error_codes.contains(&CONSENT_REQUIRED) {
                                /* Consent has not been granted for the application
                                 * to access the Graph API. Retry without Graph API
                                 * scopes - authentication can still proceed but group
                                 * names will not be resolved. */
                                warn!("Consent not granted for Graph API access. \
                                       Retrying authentication without Graph API scopes.");
                                let retry_result = self
                                    .client
                                    .lock()
                                    .await
                                    .acquire_token_by_loaded_ms_hello_key(
                                        account_id,
                                        &$loaded_hello_key,
                                        vec![],
                                        Some(graph_resource.clone()),
                                        None,
                                        tpm,
                                        machine_key,
                                    )
                                    .await;
                                match retry_result {
                                    Ok(token) => {
                                        self.bad_pin_counter.reset_bad_pin_count(account_id).await;
                                        token
                                    }
                                    Err(ref error) if !$hello_key_was_just_provisioned && is_client_request_loop(error) => {
                                        info!("Entra stopped the Hello request loop; requesting online reauthentication");
                                        request_reauth!($cred.clone());
                                    }
                                    Err(MsalError::AcquireTokenFailed(e)) if is_sign_in_frequency_expired(&e.error_codes) => {
                                        self.bad_pin_counter.reset_bad_pin_count(account_id).await;
                                        request_reauth!($cred.clone());
                                     }
                                    Err(e) => {
                                        error!("Failed to authenticate with hello key (retry): {:?}", e);
                                        let err_msg = msal_error_to_user_message(&e);
                                        handle_hello_bad_pin_count!(self, account_id, keystore, |msg: &str| {
                                            Ok((AuthResult::Denied(msg.to_string() + " " + &err_msg), AuthCacheAction::None))
                                        });
                                        return Ok((
                                            AuthResult::Denied(
                                                tr("Failed to authenticate with Hello PIN."),
                                            ),
                                            AuthCacheAction::None,
                                        ));
                                    }
                                }
                            } else if client_id == Some(EDGE_BROWSER_CLIENT_ID) {
                                /* Authentication failed with Edge Browser client ID.
                                 * Fall back to default app ID - group names may not
                                 * be resolved but authentication can proceed. */
                                info!(
                                    "Token acquisition failed with Edge Browser app ({}). \
                                     Retrying with default app ID.",
                                    e.error_description
                                );
                                let retry_result = self
                                    .client
                                    .lock()
                                    .await
                                    .acquire_token_by_loaded_ms_hello_key(
                                        account_id,
                                        &$loaded_hello_key,
                                        vec![graph_scope.as_str()],
                                        None,
                                        Some(DEFAULT_APP_ID),
                                        tpm,
                                        machine_key,
                                    )
                                    .await;
                                match retry_result {
                                    Ok(token) => {
                                        self.bad_pin_counter.reset_bad_pin_count(account_id).await;
                                        token
                                    }
                                    Err(ref error) if !$hello_key_was_just_provisioned && is_client_request_loop(error) => {
                                        info!("Entra stopped the Hello request loop; requesting online reauthentication");
                                        request_reauth!($cred.clone());
                                    }
                                    Err(MsalError::AcquireTokenFailed(e)) if is_sign_in_frequency_expired(&e.error_codes) => {
                                        self.bad_pin_counter.reset_bad_pin_count(account_id).await;
                                        request_reauth!($cred.clone());
                                     }
                                    Err(e) => {
                                        error!("Failed to authenticate with hello key (fallback): {:?}", e);
                                        let err_msg = msal_error_to_user_message(&e);
                                        handle_hello_bad_pin_count!(self, account_id, keystore, |msg: &str| {
                                            Ok((AuthResult::Denied(msg.to_string() + " " + &err_msg), AuthCacheAction::None))
                                        });
                                        return Ok((
                                            AuthResult::Denied(
                                                tr("Failed to authenticate with Hello PIN."),
                                            ),
                                            AuthCacheAction::None,
                                        ));
                                    }
                                }
                            } else {
                                check_new_device_enrollment_required!(e, self, keystore)
                            }
                        }
                        Err(MsalError::AADSTSError(_))
                            if client_id == Some(EDGE_BROWSER_CLIENT_ID) =>
                        {
                            /* AADSTS error with Edge Browser client ID
                             * (e.g. CA policy). Fall back to default app ID. */
                            info!(
                                "AADSTS error with Edge Browser app. \
                                 Retrying with default app ID."
                            );
                            let retry_result = self
                                .client
                                .lock()
                                .await
                                .acquire_token_by_loaded_ms_hello_key(
                                    account_id,
                                    &$loaded_hello_key,
                                    vec![graph_scope.as_str()],
                                    None,
                                    Some(DEFAULT_APP_ID),
                                    tpm,
                                    machine_key,
                                )
                                .await;
                            match retry_result {
                                Ok(token) => {
                                    self.bad_pin_counter.reset_bad_pin_count(account_id).await;
                                    token
                                }
                                Err(ref error) if !$hello_key_was_just_provisioned && is_client_request_loop(error) => {
                                    info!("Entra stopped the Hello request loop; requesting online reauthentication");
                                    request_reauth!($cred.clone());
                                }
                                Err(MsalError::AcquireTokenFailed(e)) if is_sign_in_frequency_expired(&e.error_codes) => {
                                    self.bad_pin_counter.reset_bad_pin_count(account_id).await;
                                    request_reauth!($cred.clone());
                                 }
                                Err(e) => {
                                    error!("Failed to authenticate with hello key (AADSTS fallback): {:?}", e);
                                    let err_msg = msal_error_to_user_message(&e);
                                    handle_hello_bad_pin_count!(self, account_id, keystore, |msg: &str| {
                                        Ok((AuthResult::Denied(msg.to_string() + " " + &err_msg), AuthCacheAction::None))
                                    });
                                    return Ok((
                                        AuthResult::Denied(
                                            tr("Failed to authenticate with Hello PIN."),
                                        ),
                                        AuthCacheAction::None,
                                    ));
                                }
                            }
                        }
                        Err(e) => {
                            error!("Failed to authenticate with hello key: {:?}", e);
                            let err_msg = msal_error_to_user_message(&e);
                            handle_hello_bad_pin_count!(self, account_id, keystore, |msg: &str| {
                                Ok((AuthResult::Denied(msg.to_string() + " " + &err_msg), AuthCacheAction::None))
                            });
                            return Ok((
                                AuthResult::Denied(
                                    tr("Failed to authenticate with Hello PIN."),
                                ),
                                AuthCacheAction::None,
                            ));
                        }
                    }
                } else { // This Hello key is decoupled
                    // Check for and decrypt any cached tokens
                    let hello_prt_tag = self.fetch_hello_prt_key_tag(account_id);
                    let hello_refresh_token_tag = self.fetch_hello_refresh_token_key_tag(account_id);
                    let in_memory_entry = self.refresh_cache.refresh_token(account_id).await.ok();
                    let refresh_cache_entry = if matches!(
                        &in_memory_entry,
                        Some(RefreshCacheEntry::Prt(_))
                    ) {
                        in_memory_entry
                    } else {
                        let cached_prt = match keystore.get_tagged_hsm_key(&hello_prt_tag) {
                            Ok(Some(hello_prt)) => self
                                .client
                                .lock()
                                .await
                                .unseal_user_prt_with_loaded_ms_hello_key(
                                    &hello_prt,
                                    &$loaded_hello_key,
                                    tpm,
                                    machine_key,
                                )
                                .ok()
                                .and_then(|(prt, prt_expired)| {
                                    unexpired_prt_entry(prt, prt_expired)
                                }),
                            Err(_) | Ok(None) => None,
                        };
                        cached_prt.or_else(|| {
                            sealed_refresh_token_or(
                                keystore,
                                tpm,
                                $loaded_hello_key.storage_key(),
                                &hello_refresh_token_tag,
                                in_memory_entry,
                            )
                        })
                    };
                    if let Some(RefreshCacheEntry::Prt(prt)) = refresh_cache_entry {
                        prt_cache_update = PrtCacheUpdate::Reused;
                        let prt_exchange_result = self
                            .client
                            .lock()
                            .await
                            .exchange_prt_for_access_token(
                                &prt,
                                scopes.clone(),
                                None,
                                client_id,
                                tpm,
                                machine_key,
                                None,
                                None,
                            ).await;
                        // Conditional Access can refuse the Edge Browser app right after
                        // the device join and Intune enrollment (AADSTS530003, "device is
                        // required to be managed"). The other token paths retry with the
                        // default app ID; without that here, the Hello PIN setup on a
                        // first logon is denied and the user has to sign in again.
                        // An SSPR demand or a device-removal error is not retried: it
                        // goes to its own handling below, as in the other token paths.
                        let retry_with_default_app = client_id == Some(EDGE_BROWSER_CLIENT_ID)
                            && match &prt_exchange_result {
                                Err(e) if is_sspr_required(e) => false,
                                Err(MsalError::AcquireTokenFailed(e)) => {
                                    !e.error_codes.contains(&CONSENT_REQUIRED)
                                        && !is_sign_in_frequency_expired(&e.error_codes)
                                        && !is_device_removed_error(&e.error_codes)
                                }
                                Err(MsalError::AADSTSError(e)) => {
                                    !is_sign_in_frequency_expired(&[e.code])
                                        && !is_device_removed_error(&[e.code])
                                }
                                _ => false,
                            };
                        let prt_exchange_result = if retry_with_default_app {
                            info!(
                                error = ?prt_exchange_result.as_ref().err(),
                                "Token acquisition failed with Edge Browser app. \
                                 Retrying with default app ID."
                            );
                            let retry_result = self
                                .client
                                .lock()
                                .await
                                .exchange_prt_for_access_token(
                                    &prt,
                                    scopes,
                                    None,
                                    Some(DEFAULT_APP_ID),
                                    tpm,
                                    machine_key,
                                    None,
                                    None,
                                ).await;
                            match retry_result {
                                // A transport failure on the retry must not turn the Edge
                                // denial into an offline success: keep the original result.
                                Err(MsalError::RequestFailed(_)) => {
                                    warn!(
                                        "Retry with default app ID did not reach Entra. \
                                         Keeping the Edge Browser app result."
                                    );
                                    prt_exchange_result
                                }
                                other => other,
                            }
                        } else {
                            prt_exchange_result
                        };
                        // The MutexGuard from .lock() above is dropped here
                        // (before the match), so we can re-lock inside the
                        // match arms without deadlocking.
                        let mut token = match prt_exchange_result {
                                Ok(token) => token,
                                // If the network goes down during an online exchange auth, we can
                                // downgrade to an offline auth and permit the authentication to proceed.
                                Err(MsalError::RequestFailed(msg)) => {
                                    let url = extract_base_url!(msg);
                                    info!(?url, "Network down detected");
                                    let mut state = self.state.lock().await;
                                    *state =
                                        CacheState::OfflineNextCheck(SystemTime::now() + OFFLINE_NEXT_CHECK);
                                    if $require_hello_totp {
                                        if !check_hello_totp_setup!(self, account_id, keystore) {
                                            return impl_setup_hello_totp_with_storage_key!(
                                                account_id,
                                                $loaded_hello_key.storage_key(),
                                                $cred,
                                                tpm,
                                                cred_handler
                                            );
                                        } else {
                                            *cred_handler = AuthCredHandler::HelloTOTP {
                                                cred: $cred.clone(),
                                                pending_sealed_totp: None,
                                            };
                                            return Ok((AuthResult::Next(AuthRequest::HelloTOTP {
                                                msg: tr("Please enter your Hello TOTP code from your Authenticator:") + " ",
                                            }), AuthCacheAction::None));
                                        }
                                    } else {
                                        return Ok((
                                            AuthResult::Success {
                                                token: old_token.clone(),
                                            },
                                            AuthCacheAction::None,
                                        ));
                                    }
                                }
                                Err(ref e) if is_sspr_required(e) && !is_remote_service => {
                                    sspr_demand_hello_fallback!($loaded_hello_key, $cred, $require_hello_totp)
                                }
                                Err(ref e) if is_sspr_required(e) && is_remote_service => {
                                    return Ok((
                                        AuthResult::Denied(msal_error_to_user_message(e)),
                                        AuthCacheAction::None,
                                    ));
                                }
                                Err(MsalError::AcquireTokenFailed(e)) => {
                                    if is_sign_in_frequency_expired(&e.error_codes) {
                                        keystore.delete_tagged_hsm_key(&hello_prt_tag).map_err(|err| {
                                            error!("Failed to delete expired hello PRT: {:?}", err);
                                            IdpError::Tpm
                                        })?;
                                        self.refresh_cache.remove_prt(account_id).await;
                                        self.bad_pin_counter.reset_bad_pin_count(account_id).await;
                                        request_reauth!($cred.clone());
                                    } else if e.error_codes.contains(&CONSENT_REQUIRED) {
                                        /* Consent has not been granted for the application
                                         * to access the Graph API. Retry without Graph API
                                         * scopes - authentication can still proceed but group
                                         * names will not be resolved. */
                                        warn!("Consent not granted for Graph API access. \
                                               Retrying token exchange without Graph API scopes.");
                                        let retry_result = self
                                            .client
                                            .lock()
                                            .await
                                            .exchange_prt_for_access_token(
                                                &prt,
                                                vec![],
                                                Some(graph_resource.clone()),
                                                None,
                                                tpm,
                                                machine_key,
                                                None,
                                                None,
                                            ).await;
                                        match retry_result {
                                                Ok(token) => token,
                                                Err(MsalError::AcquireTokenFailed(e)) if is_sign_in_frequency_expired(&e.error_codes) => {
                                                    keystore.delete_tagged_hsm_key(&hello_prt_tag).map_err(|err| {
                                                        error!("Failed to delete expired hello PRT: {:?}", err);
                                                        IdpError::Tpm
                                                    })?;
                                                    self.refresh_cache.remove_prt(account_id).await;
                                                    self.bad_pin_counter.reset_bad_pin_count(account_id).await;
                                                    request_reauth!($cred.clone());
                                                }
                                                Err(e) => {
                                                    error!("Failed to exchange PRT (retry): {:?}", e);
                                                    let err_msg = msal_error_to_user_message(&e);
                                                    return Ok((
                                                        AuthResult::Denied(tr("Authentication failed. Please try signing in again.") + " " + &err_msg),
                                                        AuthCacheAction::None,
                                                    ));
                                                }
                                            }
                                    } else {
                                        check_new_device_enrollment_required!(e, self, keystore)
                                    }
                                },
                                Err(e) => {
                                    error!("Failed to exchange PRT for access token: {:?}", e);
                                    // Issue #1051: Access token request for this PRT failed.
                                    // Delete the expired PRT but KEEP the Hello key so the
                                    // user can reuse their existing PIN after re-authenticating.
                                    keystore
                                        .delete_tagged_hsm_key(&hello_prt_tag)
                                        .map_err(|e| {
                                            error!("Failed to delete hello prt: {:?}", e);
                                            IdpError::Tpm
                                        })?;
                                    self.bad_pin_counter.reset_bad_pin_count(account_id).await;
                                    request_reauth!($cred.clone());
                                }
                        };
                        // Both exchanges have released the client lock before renewal.
                        match self
                            .renew_prt_if_cloud_tgt_expiring(account_id, &prt, tpm, machine_key)
                            .await
                        {
                            Some(new_prt) => {
                                token.prt = Some(new_prt);
                                prt_cache_update = PrtCacheUpdate::Fresh;
                            }
                            None => token.prt = Some(prt),
                        }
                        self.bad_pin_counter.reset_bad_pin_count(account_id).await;
                        token
                    } else if let Some(RefreshCacheEntry::RefreshToken(refresh_token)) = refresh_cache_entry {
                        // We have a refresh token, exchange that for an access token
                        let (ip_versions, request_timeout) = {
                            let cfg = self.config.lock().await;
                            (cfg.get_ip_versions(), cfg.get_request_timeout())
                        };
                        let app = match PublicClientApplication::new(
                            BROKER_APP_ID,
                            None,
                            std::time::Duration::from_secs(request_timeout),
                            &ip_versions,
                        ) {
                            Ok(app) => app,
                            Err(e) => {
                                error!("Failed to create PublicClientApplication: {:?}", e);
                                return Ok((
                                    AuthResult::Denied(tr("Authentication service unavailable. Please try again later.")),
                                    AuthCacheAction::None,
                                ));
                            }
                        };
                        match app.acquire_token_by_refresh_token(
                            &refresh_token,
                            graph_refresh_scopes(&graph_scope, self.is_consumer_tenant().await),
                        ).await {
                            Ok(token) => {
                                self.bad_pin_counter.reset_bad_pin_count(account_id).await;
                                token
                            },
                            // If the network goes down during an online exchange auth, we can
                            // downgrade to an offline auth and permit the authentication to proceed.
                            Err(MsalError::RequestFailed(msg)) => {
                                let url = extract_base_url!(msg);
                                info!(?url, "Network down detected");
                                let mut state = self.state.lock().await;
                                *state =
                                    CacheState::OfflineNextCheck(SystemTime::now() + OFFLINE_NEXT_CHECK);
                                if $require_hello_totp {
                                    if !check_hello_totp_setup!(self, account_id, keystore) {
                                        return impl_setup_hello_totp_with_storage_key!(
                                            account_id,
                                            $loaded_hello_key.storage_key(),
                                            $cred,
                                            tpm,
                                            cred_handler
                                        );
                                    } else {
                                        *cred_handler = AuthCredHandler::HelloTOTP {
                                            cred: $cred.clone(),
                                            pending_sealed_totp: None,
                                        };
                                        return Ok((AuthResult::Next(AuthRequest::HelloTOTP {
                                            msg: tr("Please enter your Hello TOTP code from your Authenticator:") + " ",
                                        }), AuthCacheAction::None));
                                    }
                                } else {
                                    return Ok((
                                        AuthResult::Success {
                                            token: old_token.clone(),
                                        },
                                        AuthCacheAction::None,
                                    ));
                                }
                            }
                            Err(ref e) if is_sspr_required(e) && !is_remote_service => {
                                sspr_demand_hello_fallback!($loaded_hello_key, $cred, $require_hello_totp)
                            }
                            Err(ref e) if is_sspr_required(e) && is_remote_service => {
                                return Ok((
                                    AuthResult::Denied(msal_error_to_user_message(e)),
                                    AuthCacheAction::None,
                                ));
                            }
                            Err(e) => {
                                error!("Failed to exchange refresh token for access token: {:?}", e);
                                // Issue #1051: Delete the expired refresh token but KEEP the
                                // Hello key so the user can reuse their existing PIN after
                                // re-authenticating online.
                                keystore
                                    .delete_tagged_hsm_key(&hello_refresh_token_tag)
                                    .map_err(|e| {
                                        error!("Failed to delete hello refresh token: {:?}", e);
                                        IdpError::Tpm
                                    })?;
                                self.bad_pin_counter.reset_bad_pin_count(account_id).await;
                                request_reauth!($cred.clone());
                            }
                        }
                    } else {
                        // Issue #1051: No cached PRT or refresh token found, but the
                        // Hello key is still valid. Keep the key and initiate online
                        // re-authentication so the user can reuse their existing PIN.
                        debug!("No cached PRT/refresh token found; initiating reauth with existing Hello key.");
                        request_reauth!($cred.clone());
                    }
                };

                // Cache the PRT, or the refresh token, to disk for offline auth SSO
                cache_token_with_loaded_hello_key!(
                    self,
                    account_id,
                    token,
                    &$loaded_hello_key,
                    keystore,
                    tpm,
                    machine_key
                );

                if !self.is_intune_enrolled(keystore).await {
                    intune_enroll!(token);
                }

                match self
                    .token_validate(account_id, &token, None, prt_cache_update)
                    .await
                {
                    Ok(AuthResult::Success { token }) => {
                        if $require_hello_totp {
                            if !check_hello_totp_setup!(self, account_id, keystore) {
                                return impl_setup_hello_totp_with_storage_key!(
                                    account_id,
                                    $loaded_hello_key.storage_key(),
                                    $cred,
                                    tpm,
                                    cred_handler
                                );
                            } else {
                                *cred_handler = AuthCredHandler::HelloTOTP {
                                    cred: $cred.clone(),
                                    pending_sealed_totp: None,
                                };
                                return Ok((AuthResult::Next(AuthRequest::HelloTOTP {
                                    msg: tr("Please enter your Hello TOTP code from your Authenticator:") + " ",
                                }), AuthCacheAction::None));
                            }
                        } else {
                            debug!("Returning user token from successful Hello PIN authentication.");
                            Ok((AuthResult::Success { token }, AuthCacheAction::None))
                        }
                    }
                    /* This should never happen. It doesn't make sense to
                     * continue from a Pin auth. */
                    Ok(AuthResult::Next(_)) => {
                        debug!("Invalid additional authentication requested with Hello auth.");
                        Ok((
                            AuthResult::Denied(tr("Unexpected authentication step. Please try signing in again.")),
                            AuthCacheAction::None,
                        ))
                    }
                    Ok(auth_result) => {
                        debug!("Hello auth failed.");
                        Ok((auth_result, AuthCacheAction::None))
                    }
                    Err(e) => {
                        error!("Error encountered during Hello auth: {:?}", e);
                        Err(e)
                    }
                }
            }};
        }
        macro_rules! nested_auth_handle_mfa_resp {
            ($resp:ident, $cred:expr) => {
                nested_auth_handle_mfa_resp!($resp, $cred, None)
            };
            ($resp:ident, $cred:expr, $reauth_hello_pin:expr) => {{
                let password: Option<String> = $cred.into();
                let reauth_hello_pin: Option<Zeroizing<String>> = $reauth_hello_pin;
                auth_handle_mfa_resp!(
                    $resp,
                    // FIDO
                    {
                        let fido_challenge = match $resp.fido_challenge.clone() {
                            Some(challenge) => challenge,
                            None => {
                                debug!("FIDO challenge missing in MFA response");
                                return Ok((
                                    AuthResult::Denied(tr("FIDO authentication not available. Please try a different authentication method.")),
                                    AuthCacheAction::None,
                                ));
                            }
                        };

                        let fido_allow_list = match $resp.fido_allow_list.clone() {
                            Some(list) => list,
                            None => {
                                debug!("FIDO allow list missing in MFA response");
                                return Ok((
                                    AuthResult::Denied(tr("FIDO authentication not available. Please try a different authentication method.")),
                                    AuthCacheAction::None,
                                ));
                            }
                        };
                        *cred_handler = AuthCredHandler::MFA {
                            flow: Box::new($resp),
                            password,
                        package,
                            extra_data: None,
                            reauth_hello_pin: reauth_hello_pin.clone(),
                        };
                        return Ok((
                            AuthResult::Next(AuthRequest::Fido {
                                fido_allow_list,
                                fido_challenge,
                                has_physical_security_key: false,
                                has_cross_device: false,
                            }),
                            // Do not cache the password until MFA succeeds.
                            AuthCacheAction::None,
                        ));
                    },
                    // PROMPT
                    {
                        let msg = $resp.msg.clone();
                        *cred_handler = AuthCredHandler::MFA {
                            flow: Box::new($resp),
                            password,
                        package,
                            extra_data: None,
                            reauth_hello_pin: reauth_hello_pin.clone(),
                        };
                        return Ok((
                            AuthResult::Next(AuthRequest::Input {enrollment: None,
                                msg,
                                echo_on: false,
                            }),
                            // Do not cache the password until MFA succeeds.
                            AuthCacheAction::None,
                        ));
                    },
                    // POLL
                    {
                        let msg = $resp.msg.clone();
                        let polling_interval = $resp.polling_interval.unwrap_or(5000);
                        let show_push_hint = mfa_flow_uses_push_hint(&$resp);
                        *cred_handler = AuthCredHandler::MFA {
                            flow: Box::new($resp),
                            password,
                        package,
                            extra_data: None,
                            reauth_hello_pin: reauth_hello_pin.clone(),
                        };
                        return Ok((
                            AuthResult::Next(AuthRequest::MFAPoll {enrollment: None,
                                msg,
                                // Kanidm pam expects a polling_interval in
                                // seconds, not milliseconds.
                                polling_interval: polling_interval / 1000,
                                show_push_hint,
                            }),
                            // Do not cache the password until MFA succeeds.
                            AuthCacheAction::None,
                        ));
                    }
                )
            }};
        }
        macro_rules! maybe_prompt_setup_pin_after_password_only_success {
            ($enrollment_token:expr, $success_token:expr, $action:expr, $msg:expr) => {{
                let action = $action;
                let hello_enabled = self.config.lock().await.get_enable_hello();
                let hello_key_missing = self.fetch_hello_key(account_id, keystore).is_err();
                if hello_enabled && !no_hello_pin && hello_key_missing {
                    info!($msg);
                    *cred_handler = AuthCredHandler::SetupPin {
                        token: Box::new(Some($enrollment_token)),
                    };
                    Ok((
                        AuthResult::Next(AuthRequest::SetupPin {
                            msg: tr("Set up a PIN\nA Hello PIN is a fast, secure way to sign in to your device, apps, and services."),
                        }),
                        action,
                    ))
                } else {
                    Ok((
                        AuthResult::Success {
                            token: $success_token,
                        },
                        action,
                    ))
                }
            }};
        }
        macro_rules! prt_signin_frequency_check {
            ($cred:ident) => {
                if let Some(prt_result) = self
                    .try_prt_signin_frequency_check(account_id, tpm, machine_key)
                    .await
                {
                    match prt_result {
                        Ok(msal_token) => {
                            // Sign-in frequency satisfied - no MFA needed!
                            info!("Sign-in frequency satisfied for user via PRT - skipping MFA");
                            return match self
                                .token_validate(
                                    account_id,
                                    &msal_token,
                                    None,
                                    PrtCacheUpdate::Reused,
                                )
                                .await
                            {
                                Ok(AuthResult::Success { token }) => {
                                    let action = if self
                                        .config
                                        .lock()
                                        .await
                                        .get_offline_breakglass_enabled()
                                    {
                                        AuthCacheAction::PasswordHashUpdate { $cred }
                                    } else {
                                        AuthCacheAction::None
                                    };
                                    maybe_prompt_setup_pin_after_password_only_success!(
                                        msal_token,
                                        token,
                                        /* Cache the offline password hash for breakglass
                                         * conditions, if enabled. */
                                        action,
                                        "Password-only auth satisfied sign-in frequency without an existing Hello key; requesting PIN setup."
                                    )
                                }
                                Ok(auth_result) => Ok((auth_result, AuthCacheAction::None)),
                                Err(e) => Err(e),
                            };
                        }
                        Err(reason) => {
                            debug!(
                                "PRT sign-in frequency check failed: {} - proceeding with MFA flow",
                                reason
                            );
                            // Fall through to initiate MFA
                        }
                    }
                } else {
                    debug!("No PRT cached - proceeding with MFA flow",);
                    // Fall through to initiate MFA
                }
            };
        }
        macro_rules! reseal_prt_with_existing_hello_key_on_success {
            ($token:expr, $reauth_hello_pin:expr, $success_token:expr, $action:expr) => {{
                // Issue #1051: If this MFA flow was triggered by an expired
                // PRT/refresh token, re-seal the new PRT with the existing
                // Hello key instead of forcing PIN re-enrollment.
                if let Some(ref pin) = $reauth_hello_pin {
                    if let Ok((hello_key, _keytype)) = self.fetch_hello_key(account_id, keystore) {
                        seal_prt_with_existing_hello_key!(
                            self,
                            account_id,
                            $token,
                            &hello_key,
                            pin,
                            keystore,
                            tpm,
                            machine_key
                        );
                        self.bad_pin_counter.reset_bad_pin_count(account_id).await;
                        info!("Re-sealed PRT with existing Hello key after reauth");
                        return Ok((
                            AuthResult::Success {
                                token: $success_token,
                            },
                            $action,
                        ));
                    }
                    warn!(
                        "Existing Hello key not found after reauth; falling through to PIN setup"
                    );
                }
            }};
        }

        macro_rules! finalize_device_auth {
            ($token:ident, $password:ident, $reauth_hello_pin:ident) => {{
                // Check whether the token is a for the special MSA tenant,
                // meaning we need skip device enrollment (it's a personal
                // account).
                let msa_tenant = $token.tenant_id().map_err(|e| {
                    error!("{:?}", e);
                    IdpError::NotFound {
                        what: "tenant_id from token".to_string(),
                        where_: "unix_user_online_auth_step".to_string(),
                    }
                })? == "9188040d-6c67-4c5b-b112-36a304b66dad";
                let token2 = if msa_tenant {
                    $token.clone()
                } else {
                    enroll_and_obtain_enrolled_token!($token, $password.clone())
                };
                match self
                    .token_validate(account_id, &token2, None, PrtCacheUpdate::Fresh)
                    .await
                {
                    Ok(AuthResult::Success { token: token3 }) => {
                        let cache_action = match (
                            self.config.lock().await.get_offline_breakglass_enabled(),
                            $password.as_ref(),
                        ) {
                            (true, Some(cred)) => {
                                AuthCacheAction::PasswordHashUpdate { cred: cred.clone() }
                            }
                            _ => AuthCacheAction::None,
                        };
                        reseal_prt_with_existing_hello_key_on_success!(
                            &token2,
                            $reauth_hello_pin,
                            token3,
                            cache_action
                        );

                        // Skip Hello enrollment if it is disabled by config
                        let hello_enabled = self.config.lock().await.get_enable_hello();
                        if !hello_enabled || no_hello_pin {
                            info!("Skipping Hello enrollment because it is disabled");
                            return Ok((AuthResult::Success { token: token3 }, cache_action));
                        }
                        let hello_key_missing = self.fetch_hello_key(account_id, keystore).is_err();
                        if !hello_key_missing {
                            debug!("Skipping Hello enrollment because Hello is already configured");
                            return Ok((AuthResult::Success { token: token3 }, cache_action));
                        }

                        // Setup Windows Hello
                        *cred_handler = AuthCredHandler::SetupPin {
                            token: Box::new(Some($token)),
                        };
                        return Ok((
                            AuthResult::Next(AuthRequest::SetupPin {
                                msg: tr("Set up a PIN\nA Hello PIN is a fast, secure way to sign in to your device, apps, and services."),
                            }),
                            cache_action,
                        ));
                    }
                    Ok(auth_result) => Ok((auth_result, AuthCacheAction::None)),
                    Err(e) => Err(e),
                }
            }};
        }

        if let AuthCredHandler::EntraBrowser(_) = cred_handler {
            let AuthCredHandler::EntraBrowser(browser) =
                std::mem::replace(cred_handler, AuthCredHandler::None)
            else {
                return Err(IdpError::BadRequest);
            };
            match pam_next_req {
                PamAuthRequest::BrowserSignIn(callback) => {
                    if Instant::now() < browser.expires
                        && greeter_browser::authorization_code(
                            &callback.0,
                            browser.flow.redirect_uri(),
                            browser.flow.state(),
                        )
                        .is_some()
                    {
                        let result = self
                            .client
                            .lock()
                            .await
                            .acquire_token_by_authorization_code_pkce_flow(
                                &browser.flow,
                                &callback.0,
                            )
                            .await;
                        if let Ok(token) = result {
                            if !token.refresh_token.is_empty()
                                && (!browser.force_mfa || token.amr_mfa().unwrap_or(false))
                                && self
                                    .token_matches_account(account_id, &token)
                                    .await
                                    .unwrap_or(false)
                            {
                                let password: Option<String> = None;
                                let reauth_hello_pin = browser.reauth_hello_pin;
                                return finalize_device_auth!(token, password, reauth_hello_pin);
                            }
                        }
                    }
                }
                PamAuthRequest::BrowserUnavailable => (),
                _ => return Err(IdpError::BadRequest),
            };
            let (request, handler) = net_down_check!(
                self.begin_device_auth(browser.force_mfa, false, browser.reauth_hello_pin).await,
                Ok(result) => result,
                Err(_) => return Err(IdpError::BadRequest)
            );
            *cred_handler = handler;
            return Ok((AuthResult::Next(request), AuthCacheAction::None));
        }

        match (&mut *cred_handler, pam_next_req) {
            (AuthCredHandler::SetupPin { token }, PamAuthRequest::SetupPin { pin }) => {
                let token = match token.as_ref().clone() {
                    Some(t) => t,
                    None => {
                        error!("Missing enrollment token for Hello PIN setup.");
                        return Ok((
                            AuthResult::Denied(tr(
                                "PIN setup failed. Please try signing in again.",
                            )),
                            AuthCacheAction::None,
                        ));
                    }
                };
                // Skip Hello enrollment if the token doesn't have the ngcmfa amr
                let amr_ngcmfa = token.amr_ngcmfa().unwrap_or(false);
                let hello_tag = self.fetch_hello_key_tag(account_id, amr_ngcmfa);

                let (hello_key, loaded_hello_key, keytype) = if amr_ngcmfa {
                    net_down_check!(
                        self.client
                            .lock()
                            .await
                            .provision_loaded_ms_hello_key(&token, tpm, machine_key, &pin)
                            .await,
                        Ok((hello_key, loaded_hello_key)) => (hello_key, loaded_hello_key, KeyType::Hello),
                        Err(e) => {
                            return Ok((
                                AuthResult::Next(AuthRequest::SetupPin {
                                    msg: tr_fmt(
                                        "Failed to provision hello key: {error}\n{message}",
                                        &[
                                            ("error", format!("{e:?}")),
                                            (
                                                "message",
                                                tr("Create a PIN to use in place of passwords."),
                                            ),
                                        ],
                                    ),
                                }),
                                AuthCacheAction::None,
                            ));
                        }
                    )
                } else {
                    let hello_key = impl_create_decoupled_hello_key!(
                        self,
                        token,
                        amr_ngcmfa,
                        tpm,
                        machine_key,
                        pin,
                        IdpError::Tpm
                    );
                    let loaded_hello_key =
                        LoadedMsHelloKey::load(&hello_key, &pin, tpm, machine_key).map_err(
                            |e| {
                                error!(?e, "Failed to load new decoupled Hello key");
                                IdpError::Tpm
                            },
                        )?;
                    (hello_key, loaded_hello_key, KeyType::Decoupled)
                };
                keystore
                    .insert_tagged_hsm_key(&hello_tag, &hello_key)
                    .map_err(|e| {
                        error!("Failed to provision hello key: {:?}", e);
                        IdpError::Tpm
                    })?;

                auth_and_validate_hello_key!(
                    loaded_hello_key,
                    keytype,
                    pin,
                    require_hello_totp,
                    true
                )
            }
            (_, PamAuthRequest::Pin { cred }) => {
                let (hello_key, keytype) =
                    self.fetch_hello_key(account_id, keystore)
                        .inspect_err(|_| {
                            error!("Online authentication failed. Hello key missing.");
                        })?;

                // CRITICAL: Validate that we can load the key, otherwise the offline
                // fallback will allow the user to authenticate with a bad PIN here.
                // Token acquisition with the loaded key does not check the PIN and
                // CAN (and probably will) respond with a `RequestFailed` when the
                // Nonce request fails.
                let loaded_hello_key =
                    match LoadedMsHelloKey::load(&hello_key, &cred, tpm, machine_key) {
                        Ok(loaded_hello_key) => loaded_hello_key,
                        Err(e) => {
                            error!(?e, "Failed to load Hello key with PIN");
                            handle_hello_bad_pin_count!(self, account_id, keystore, |msg: &str| {
                                Ok((AuthResult::Denied(msg.to_string()), AuthCacheAction::None))
                            });
                            return Ok((
                                AuthResult::Denied(tr("Failed to authenticate with Hello PIN.")),
                                AuthCacheAction::None,
                            ));
                        }
                    };

                auth_and_validate_hello_key!(
                    loaded_hello_key,
                    keytype,
                    cred,
                    require_hello_totp,
                    false
                )
            }
            // Sign-in frequency optimization: Password-first flow for console logins.
            // This handler validates password via ROPC, then checks PRT for sign-in
            // frequency before potentially skipping MFA.
            (
                AuthCredHandler::PasswordFirst {
                    auth_options,
                    is_domain_joined,
                    ..
                },
                PamAuthRequest::Password { cred },
            ) => {
                debug!("Console password-only mode: trying ROPC before MFA flow");

                // The broker's ROPC method requires device enrollment (cert_key).
                // If the device isn't enrolled, skip ROPC and go directly to MFA flow.
                let ropc_result = if *is_domain_joined {
                    // Step 1: Validate password via ROPC (Resource Owner Password Credentials)
                    Some(
                        self.client
                            .lock()
                            .await
                            .acquire_token_by_username_password(
                                account_id,
                                &cred,
                                vec![],
                                Some(self.graph_token_target().await?.0),
                                None,
                                tpm,
                                machine_key,
                            )
                            .await,
                    )
                } else {
                    debug!("Device not enrolled - skipping ROPC, proceeding to MFA flow");
                    None
                };

                // Track whether ROPC was attempted (device enrolled). If ROPC told us
                // MFA is required and the PRT sign-in frequency check fails, we'll
                // need ForceMFA. If ROPC was skipped (device not enrolled), the
                // enrollment flow may be MFA or password-only per MS policy.
                let mut mfa_confirmed_required = ropc_result.is_some();

                match ropc_result {
                    Some(Ok(token)) => 'password_only: {
                        // ROPC validates the password, but the enrolled-token
                        // request can still require MFA for a different client.
                        debug!("ROPC succeeded - checking enrolled-token requirements");
                        let token2 = enroll_and_obtain_enrolled_token!(
                            token,
                            Some(cred.clone()),
                            {
                                info!("Enrolled-token acquisition requires MFA; continuing with ForceMFA.");
                                // Fall through to the existing fresh MFA flow below.
                                // Do not validate/cache the ROPC token or try another
                                // cached token after this downstream MFA demand.
                                break 'password_only;
                            }
                        );
                        return match self
                            .token_validate(account_id, &token2, None, PrtCacheUpdate::Fresh)
                            .await
                        {
                            Ok(AuthResult::Success { token }) => {
                                let action =
                                    if self.config.lock().await.get_offline_breakglass_enabled() {
                                        AuthCacheAction::PasswordHashUpdate { cred }
                                    } else {
                                        AuthCacheAction::None
                                    };
                                maybe_prompt_setup_pin_after_password_only_success!(
                                    token2,
                                    token,
                                    /* Cache the offline password hash for breakglass
                                     * conditions, if enabled. */
                                    action,
                                    "Password-only auth succeeded without an existing Hello key; requesting PIN setup."
                                )
                            }
                            Ok(auth_result) => Ok((auth_result, AuthCacheAction::None)),
                            Err(e) => Err(e),
                        };
                    }
                    Some(Err(MsalError::AADSTSError(ref aadsts_err)))
                        if [50072, 50074, 50076].contains(&aadsts_err.code) =>
                    {
                        // Password is valid but MFA is required by policy (AADSTS error).
                        // Check if sign-in frequency is satisfied via PRT exchange.
                        debug!(
                            "Password valid but MFA required (AADSTS{}). Checking sign-in frequency via PRT.",
                            aadsts_err.code
                        );

                        prt_signin_frequency_check!(cred)
                    }
                    Some(Err(MsalError::MFARequired)) => {
                        // Password is valid but MFA is required (ConvergedTFA response).
                        // Check if sign-in frequency is satisfied via PRT exchange.
                        debug!(
                            "Password valid but MFA required (ConvergedTFA). Checking sign-in frequency via PRT."
                        );

                        prt_signin_frequency_check!(cred)
                    }
                    Some(Err(MsalError::ChangePassword)) => {
                        return Ok(password_change_required(cred_handler, cred));
                    }
                    Some(Err(MsalError::AADSTSError(ref aadsts_err)))
                        if [50058, 50133].contains(&aadsts_err.code) =>
                    {
                        // Entra won't sign in silently with this password, as when it must be changed:
                        // AADSTS50058 (it issued the PRT, then wants an interactive sign-in) or AADSTS50133 (the
                        // session ended with a password reset or expiry). The interactive flow below shows what it
                        // wants (the change page, or MFA if policy asks), and checks the password again.
                        debug!(
                            "ROPC: interactive sign-in required (AADSTS{}), trying the interactive flow",
                            aadsts_err.code
                        );
                        mfa_confirmed_required = false;
                    }
                    Some(Err(e)) => {
                        // ROPC failed - this could be a bad password or other error
                        debug!("ROPC failed: {:?} - authentication denied", e);
                        return Ok((
                            AuthResult::Denied(msal_error_to_user_message(&e)),
                            AuthCacheAction::None,
                        ));
                    }
                    None => {
                        // Device not enrolled - skip ROPC and start enrollment auth flow.
                        // The enrollment flow may be MFA or password-only depending on MS policy.
                        debug!("Skipping ROPC (device not enrolled) - starting MFA auth flow");
                    }
                }

                // For enrolled devices (ropc_result was Some), MFA has been positively
                // determined as required and the PRT sign-in frequency check didn't
                // satisfy it. We must force interactive MFA to get a session with MFA
                // claims. Without ForceMFA, Azure may return an auth code directly
                // (password-only session) which will fail when exchanging the PRT for
                // a Graph access token.
                //
                // For non-enrolled devices (ropc_result was None), do not force MFA so
                // that the enrollment flow can be MFA or password-only according to
                // Microsoft policy and allow_console_password_only behavior.
                if mfa_confirmed_required {
                    if !auth_options.contains(&AuthOption::ForceMFA) {
                        auth_options.push(AuthOption::ForceMFA);
                    }
                    debug!(
                        "Initiating MFA auth flow with ForceMFA (sign-in frequency not satisfied)"
                    );
                } else {
                    debug!(
                        "Initiating device-enrollment auth flow without ForceMFA (policy may allow password-only)"
                    );
                }

                // We pass `None` for auth_init to force a fresh
                // request_auth_config_internal() call that respects the current
                // auth_options (including ForceMFA when set). The original auth_init
                // from check_user_exists() was fetched without ForceMFA, so reusing
                // it would bypass the amr_values=ngcmfa parameter in the
                // /oauth2/authorize request.
                let mfa_method = self.config.lock().await.get_mfa_method();
                let flow = net_down_check!(
                    self.initiate_mfa_flow_with_fallback(
                            account_id,
                            Some(&cred),
                            auth_options,
                            None,
                            mfa_method.clone()
                        )
                        .await,
                    Ok(flow) => flow,
                    Err(MsalError::MFARequired) => {
                        // Azure told us MFA is required. Add ForceMFA (if not
                        // already set) and retry with a fresh auth config.
                        if !auth_options.contains(&AuthOption::ForceMFA) {
                            auth_options.push(AuthOption::ForceMFA);
                        }
                        net_down_check!(
                            self.initiate_mfa_flow_with_fallback(
                                    account_id,
                                    Some(&cred),
                                    auth_options,
                                    None,
                                    mfa_method
                                )
                                .await,
                            Ok(flow) => flow,
                            Err(MsalError::ChangePassword) => {
                                return Ok(password_change_required(cred_handler, cred));
                            },
                            Err(e) => {
                                error!("MFA flow initiation failed: {:?}", e);
                                return Ok((AuthResult::Denied(msal_error_to_user_message(&e)), AuthCacheAction::None));
                            }
                        )
                    },
                    Err(MsalError::ChangePassword) => {
                        return Ok(password_change_required(cred_handler, cred));
                    },
                    Err(MsalError::PasswordRequired) => {
                        // This shouldn't happen since we already validated the password
                        error!("Unexpected PasswordRequired error after ROPC validation");
                        return Ok((
                            AuthResult::Denied(tr("Authentication failed. Please try again.")),
                            AuthCacheAction::None,
                        ));
                    },
                    Err(e) => {
                        error!("MFA flow initiation failed: {:?}", e);
                        return Ok((AuthResult::Denied(msal_error_to_user_message(&e)), AuthCacheAction::None));
                    }
                );

                nested_auth_handle_mfa_resp!(flow, cred)
            }
            (change_password, PamAuthRequest::Password { cred }) => {
                let mut reauth_hello_pin: Option<Zeroizing<String>> = None;
                if let AuthCredHandler::ReauthPassword {
                    reauth_hello_pin: pin,
                }
                | AuthCredHandler::ReauthChangePassword {
                    reauth_hello_pin: pin,
                    ..
                } = change_password
                {
                    reauth_hello_pin = Some(pin.clone());
                }

                let old_cred = match change_password {
                    AuthCredHandler::ChangePassword { old_cred }
                    | AuthCredHandler::ReauthChangePassword { old_cred, .. } => {
                        Some(old_cred.clone())
                    }
                    _ => None,
                };
                if let Some(old_cred) = old_cred {
                    // If the password change fails, show the provider error and
                    // prompt for another new password while keeping the old password.
                    let _ = net_down_check!(
                        self.client
                            .lock()
                            .await
                            .handle_password_change(account_id, &old_cred, &cred)
                            .await,
                        Ok(_) => {},
                        Err(e) => {
                            error!("Failed to change user password: {:?}", e);
                            *cred_handler = password_change_handler(old_cred.to_string(), reauth_hello_pin.clone());
                            // The provider's own reason (the tenant's password policy, for one), not the generic refusal.
                            let reason = match &e {
                                MsalError::GeneralFailure(msg) => msg.to_string(),
                                _ => msal_error_to_user_message(&e),
                            };
                            return Ok((
                                AuthResult::Next(
                                    AuthRequest::ChangePassword { msg: tr_fmt(
                                        "Failed to change user password: {msg}",
                                        &[("msg", reason)],
                                    )}
                                ),
                                AuthCacheAction::None,
                            ));
                        }
                    );
                }

                let mut opts = vec![];
                // Prohibit Fido over a remote service (since it can't work)
                let remote_services = self
                    .config
                    .lock()
                    .await
                    .get_password_only_remote_services_deny_list();
                // Check if this is a remote service:
                // - Service starts with "remote:" (set by PAM module when PAM_RHOST is set)
                // - Service name contains any entry from remote_services_deny_list
                let is_remote_service = service.starts_with("remote:")
                    || remote_services
                        .iter()
                        .any(|s| !s.is_empty() && service.contains(s));
                let console_password_only =
                    self.config.lock().await.get_allow_console_password_only();
                if !is_remote_service {
                    opts.push(AuthOption::Fido);
                    let cfg = self.config.lock().await;
                    if cfg.get_enable_experimental_passwordless_fido() {
                        opts.push(AuthOption::PasswordlessFido);
                    }
                    if cfg.get_enable_passwordless_security_key() {
                        opts.push(AuthOption::PasswordlessSecurityKey);
                    }
                    if cfg.get_enable_passwordless_qr_bluetooth() {
                        opts.push(AuthOption::PasswordlessQrBluetooth);
                    }
                }
                if is_remote_service || !console_password_only {
                    opts.push(AuthOption::ForceMFA);
                }
                if is_remote_service {
                    opts.push(AuthOption::RemoteSession);
                }
                // Do not use SFA fallback during Hello re-auth because we need
                // an MFA-capable result to preserve/re-seal the existing Hello
                // credentials.
                let sfa_enabled = if reauth_hello_pin.is_some() {
                    debug!("Hello reauth password flow: disabling SFA fallback.");
                    false
                } else {
                    self.config.lock().await.get_enable_sfa_fallback()
                };
                if sfa_enabled {
                    opts.push(AuthOption::NoDAGFallback);
                }
                if self.config.lock().await.get_use_intune_auth_resource() {
                    opts.push(AuthOption::IntuneEnable);
                }

                // Call the appropriate method based on whether mfa_method is configured
                let mfa_method = self.config.lock().await.get_mfa_method();
                let mresp = self
                    .initiate_mfa_flow_with_fallback(
                        account_id,
                        Some(&cred),
                        &opts,
                        None,
                        mfa_method,
                    )
                    .await;

                // We need to wait to handle the response until after we've released
                // the write lock on the client, otherwise we will deadlock.
                let resp = net_down_check!(mresp,
                    Ok(resp) => resp,
                    Err(e) => {
                        if matches!(e, MsalError::ChangePassword) && reauth_hello_pin.is_some() {
                            *cred_handler = password_change_handler(cred, reauth_hello_pin.clone());
                            return Ok((
                                AuthResult::Next(AuthRequest::ChangePassword {
                                    msg: tr("Update your password\nYou need to update your password because this is\nthe first time you are signing in, or because your\npassword has expired."),
                                }),
                                AuthCacheAction::None,
                            ));
                        }
                        // If SFA is disabled, we need to skip the SFA fallback.
                        let mtoken = if sfa_enabled {
                            // If we got an AADSTSError, then we don't want to
                            // perform a fallback, since the authentication
                            // legitimately failed.
                            if let MsalError::AADSTSError(ref e) = e {
                                // If the error is just requesting MFA (since we demanded it
                                // in the previous call), then continue with the SFA fallback.
                                // AADSTS50072: UserStrongAuthEnrollmentRequiredInterrupt
                                // AADSTS50074: UserStrongAuthClientAuthNRequiredInterrupt
                                // AADSTS50076: UserStrongAuthClientAuthNRequired
                                if ![50072, 50074, 50076].contains(&e.code) {
                                    error!(
                                        "Skipping SFA fallback because authentication failed: {:?}",
                                        e
                                    );
                                    return Ok((
                                        AuthResult::Denied(tr_fmt(
                                            "Authentication failed (AADSTS{code})",
                                            &[("code", e.code.to_string())],
                                        )),
                                        AuthCacheAction::None,
                                    ));
                                }
                            }
                            // We can only do a password auth for an enrolled device
                            if self.is_domain_joined(keystore).await {
                                warn!("MFA auth failed, falling back to SFA: {:?}", e);
                                // Again, we need to wait to handle the response until after
                                // we've released the write lock on the client, otherwise we
                                // will deadlock.
                                let res = self
                                    .client
                                    .lock()
                                    .await
                                    .acquire_token_by_username_password(
                                        account_id,
                                        &cred,
                                        vec![],
                                        Some(self.graph_token_target().await?.0),
                                        None,
                                        tpm,
                                        machine_key,
                                    )
                                    .await;
                                net_down_check!(res,
                                    Ok(token) => Ok(token),
                                    Err(e) => {
                                        if let MsalError::ChangePassword = e {
                                            // The user needs to set a new password.
                                            *cred_handler =
                                                AuthCredHandler::ChangePassword { old_cred: cred };
                                            return Ok((
                                                AuthResult::Next(AuthRequest::ChangePassword {
                                                    msg: tr("Update your password\nYou need to update your password because this is\nthe first time you are signing in, or because your\npassword has expired."),
                                                }),
                                                AuthCacheAction::None,
                                            ));
                                        } else {
                                            Err(e)
                                        }
                                    }
                                )
                            } else {
                                error!("Single factor authentication is only permitted on an enrolled host: {:?}", e);
                                return Ok((AuthResult::Denied(msal_error_to_user_message(&e)), AuthCacheAction::None));
                            }
                        } else {
                            error!("{:?}", e);
                            return Ok((AuthResult::Denied(msal_error_to_user_message(&e)), AuthCacheAction::None));
                        };
                        let token = match mtoken {
                            Ok(token) => token,
                            Err(e) => {
                                error!("{:?}", e);
                                return Ok((AuthResult::Denied(msal_error_to_user_message(&e)), AuthCacheAction::None));
                            }
                        };
                        let token2 = enroll_and_obtain_enrolled_token!(token, Some(cred.clone()));
                        return match self
                            .token_validate(account_id, &token2, None, PrtCacheUpdate::Fresh)
                            .await
                        {
                            Ok(AuthResult::Success { token }) => {
                                // STOP! If we just enrolled with an SFA token, then we
                                // need to bail out here and refuse Hello enrollment
                                // (we can't enroll in Hello with an SFA token).
                                return Ok((
                                    AuthResult::Success { token },
                                    AuthCacheAction::PasswordHashUpdate { cred },
                                ));
                            }
                            Ok(auth_result) => Ok((auth_result, AuthCacheAction::None)),
                            Err(e) => Err(e),
                        };
                    }
                );
                nested_auth_handle_mfa_resp!(resp, cred, reauth_hello_pin)
            }
            (
                AuthCredHandler::MFA {
                    ref mut flow,
                    password,
                    ref reauth_hello_pin,
                    ..
                },
                PamAuthRequest::Input { cred },
            ) => {
                let reauth_hello_pin = reauth_hello_pin.clone();
                let token = net_down_check!(
                    self.client
                        .lock()
                        .await
                        .acquire_token_by_mfa_flow(account_id, Some(&cred), None, &mut *flow)
                        .await,
                    Ok(token) => token,
                    Err(e) => {
                        if let MsalError::ChangePassword = e {
                            if let Some(old_cred) = password {
                                // The user needs to set a new password.
                                *cred_handler = password_change_handler(old_cred.to_string(), reauth_hello_pin.clone());
                                return Ok((
                                    AuthResult::Next(AuthRequest::ChangePassword {
                                        msg: tr("Update your password\nYou need to update your password because this is\nthe first time you are signing in, or because your\npassword has expired."),
                                    }),
                                    AuthCacheAction::None,
                                ));
                            } else {
                                error!("{:?}", e);
                                return Ok((AuthResult::Denied(msal_error_to_user_message(&e)), AuthCacheAction::None));
                            }
                        } else {
                            error!("{:?}", e);
                            return Ok((AuthResult::Denied(msal_error_to_user_message(&e)), AuthCacheAction::None));
                        }
                    }
                );
                let token2 = enroll_and_obtain_enrolled_token!(token, password.clone());
                match self
                    .token_validate(account_id, &token2, None, PrtCacheUpdate::Fresh)
                    .await
                {
                    Ok(AuthResult::Success { token: token3 }) => {
                        let cache_action = match (
                            self.config.lock().await.get_offline_breakglass_enabled(),
                            password.as_ref(),
                        ) {
                            (true, Some(cred)) => {
                                AuthCacheAction::PasswordHashUpdate { cred: cred.clone() }
                            }
                            _ => AuthCacheAction::None,
                        };
                        reseal_prt_with_existing_hello_key_on_success!(
                            &token2,
                            reauth_hello_pin,
                            token3,
                            cache_action
                        );

                        // Skip Hello enrollment if it is disabled by config
                        let hello_enabled = self.config.lock().await.get_enable_hello();
                        if !hello_enabled || no_hello_pin {
                            info!("Skipping Hello enrollment because it is disabled");
                            return Ok((AuthResult::Success { token: token3 }, cache_action));
                        }
                        let hello_key_missing = self.fetch_hello_key(account_id, keystore).is_err();
                        if !hello_key_missing {
                            debug!("Skipping Hello enrollment because Hello is already configured");
                            return Ok((AuthResult::Success { token: token3 }, cache_action));
                        }

                        // Setup Windows Hello
                        *cred_handler = AuthCredHandler::SetupPin {
                            token: Box::new(Some(token)),
                        };
                        return Ok((
                            AuthResult::Next(AuthRequest::SetupPin {
                                msg: tr("Set up a PIN\nA Hello PIN is a fast, secure way to sign in to your device, apps, and services."),
                            }),
                            cache_action,
                        ));
                    }
                    Ok(auth_result) => Ok((auth_result, AuthCacheAction::None)),
                    Err(e) => Err(e),
                }
            }
            (
                AuthCredHandler::MFA {
                    ref mut flow,
                    password,
                    ref reauth_hello_pin,
                    ..
                },
                PamAuthRequest::MFAPoll { poll_attempt },
            ) => {
                let reauth_hello_pin = reauth_hello_pin.clone();
                let max_poll_attempts = flow.max_poll_attempts.unwrap_or(180);
                if poll_attempt > max_poll_attempts {
                    error!("MFA polling timed out");
                    return Ok((
                        AuthResult::Denied(tr("Authentication timed out. Please try again.")),
                        AuthCacheAction::None,
                    ));
                }
                let token = net_down_check!(
                    self.client
                        .lock()
                        .await
                        .acquire_token_by_mfa_flow(account_id, None, Some(poll_attempt), &mut *flow)
                        .await,
                    Ok(token) => token,
                    Err(e) => match e {
                        MsalError::ChangePassword => {
                            if let Some(old_cred) = password {
                                // The user needs to set a new password.
                                *cred_handler = password_change_handler(old_cred.to_string(), reauth_hello_pin.clone());
                                return Ok((
                                    AuthResult::Next(AuthRequest::ChangePassword {
                                        msg: tr("Update your password\nYou need to update your password because this is\nthe first time you are signing in, or because your\npassword has expired."),
                                    }),
                                    AuthCacheAction::None,
                                ));
                            } else {
                                error!("{:?}", e);
                                return Ok((AuthResult::Denied(msal_error_to_user_message(&e)), AuthCacheAction::None));
                            }
                        }
                        MsalError::MFAPollContinue => {
                            return Ok((
                                AuthResult::Next(AuthRequest::MFAPollWait),
                                AuthCacheAction::None,
                            ));
                        }
                        MsalError::MFARequired => {
                            error!("MFA required but session lacks MFA claims. \
                                    This may indicate the MFA flow was initiated without ForceMFA.");
                            return Ok((
                                AuthResult::Denied(
                                    tr("Multi-factor authentication required. Please try signing in again."),
                                ),
                                AuthCacheAction::None,
                            ));
                        }
                        e => {
                            error!("{:?}", e);
                            return Ok((AuthResult::Denied(msal_error_to_user_message(&e)), AuthCacheAction::None));
                        }
                    }
                );
                finalize_device_auth!(token, password, reauth_hello_pin)
            }
            (
                AuthCredHandler::MFA {
                    ref reauth_hello_pin,
                    ..
                },
                PamAuthRequest::FidoUnavailable,
            ) => {
                debug!("FIDO hardware unavailable on client, falling back to password");
                *cred_handler = fido_unavailable_handler(reauth_hello_pin.clone());
                Ok((
                    AuthResult::Next(AuthRequest::Password {
                        prompt: None,
                        long_prompt: None,
                    }),
                    AuthCacheAction::None,
                ))
            }
            (
                AuthCredHandler::MFA {
                    ref mut flow,
                    password,
                    ref reauth_hello_pin,
                    ..
                },
                PamAuthRequest::Fido { assertion },
            ) => {
                let reauth_hello_pin = reauth_hello_pin.clone();
                let token = net_down_check!(
                    self.client
                        .lock()
                        .await
                        .acquire_token_by_mfa_flow(account_id, Some(&assertion), None, &mut *flow)
                        .await,
                    Ok(token) => token,
                    Err(e) => {
                        if let MsalError::ChangePassword = e {
                            if let Some(old_cred) = password {
                                // The user needs to set a new password.
                                *cred_handler = password_change_handler(old_cred.to_string(), reauth_hello_pin.clone());
                                return Ok((
                                    AuthResult::Next(AuthRequest::ChangePassword {
                                        msg: tr("Update your password\nYou need to update your password because this is\nthe first time you are signing in, or because your\npassword has expired."),
                                    }),
                                    AuthCacheAction::None,
                                ));
                            } else {
                                error!("{:?}", e);
                                return Ok((AuthResult::Denied(msal_error_to_user_message(&e)), AuthCacheAction::None));
                            }
                        } else {
                            error!("{:?}", e);
                            return Ok((AuthResult::Denied(msal_error_to_user_message(&e)), AuthCacheAction::None));
                        }
                    }
                );
                let token2 = enroll_and_obtain_enrolled_token!(token, password.clone());
                match self
                    .token_validate(account_id, &token2, None, PrtCacheUpdate::Fresh)
                    .await
                {
                    Ok(AuthResult::Success { token: token3 }) => {
                        let cache_action = match (
                            self.config.lock().await.get_offline_breakglass_enabled(),
                            password.as_ref(),
                        ) {
                            (true, Some(cred)) => {
                                AuthCacheAction::PasswordHashUpdate { cred: cred.clone() }
                            }
                            _ => AuthCacheAction::None,
                        };
                        reseal_prt_with_existing_hello_key_on_success!(
                            &token2,
                            reauth_hello_pin,
                            token3,
                            cache_action
                        );

                        // Skip Hello enrollment if it is disabled by config
                        let hello_enabled = self.config.lock().await.get_enable_hello();
                        if !hello_enabled || no_hello_pin {
                            info!("Skipping Hello enrollment because it is disabled");
                            return Ok((AuthResult::Success { token: token3 }, cache_action));
                        }
                        let hello_key_missing = self.fetch_hello_key(account_id, keystore).is_err();
                        if !hello_key_missing {
                            debug!("Skipping Hello enrollment because Hello is already configured");
                            return Ok((AuthResult::Success { token: token3 }, cache_action));
                        }

                        // Setup Windows Hello
                        *cred_handler = AuthCredHandler::SetupPin {
                            token: Box::new(Some(token)),
                        };
                        return Ok((
                            AuthResult::Next(AuthRequest::SetupPin {
                                msg: tr("Set up a PIN\nA Hello PIN is a fast, secure way to sign in to your device, apps, and services."),
                            }),
                            cache_action,
                        ));
                    }
                    Ok(auth_result) => Ok((auth_result, AuthCacheAction::None)),
                    Err(e) => Err(e),
                }
            }
            (
                AuthCredHandler::HelloTOTP {
                    cred: hello_pin,
                    pending_sealed_totp,
                },
                PamAuthRequest::HelloTOTP { cred },
            ) => {
                impl_handle_hello_pin_totp_auth!(
                    self,
                    account_id,
                    keystore,
                    old_token,
                    cred,
                    hello_pin,
                    tpm,
                    machine_key,
                    pending_sealed_totp,
                    |auth_result| { (auth_result, AuthCacheAction::None) }
                )
            }
            _ => {
                error!("Unexpected AuthCredHandler and PamAuthRequest pairing");
                Err(IdpError::NotFound {
                    what: "AuthCredHandler, PamAuthRequest".to_string(),
                    where_: "cred_handler, pam_next_req".to_string(),
                })
            }
        }
    }

    #[instrument(skip(self, account_id, _token, keystore))]
    async fn unix_user_offline_auth_init<D: KeyStoreTxn + Send>(
        &self,
        account_id: &str,
        _token: Option<&UserToken>,
        service: &str,
        no_hello_pin: bool,
        keystore: &mut D,
    ) -> Result<(AuthRequest, AuthCredHandler), IdpError> {
        impl_himmelblau_offline_auth_init!(self, account_id, service, no_hello_pin, keystore, true)
    }

    #[instrument(skip_all)]
    async fn unix_user_offline_auth_step<D: KeyStoreTxn + Send>(
        &self,
        account_id: &str,
        token: &UserToken,
        cred_handler: &mut AuthCredHandler,
        pam_next_req: PamAuthRequest,
        keystore: &mut D,
        tpm: &mut tpm::provider::BoxedDynTpm,
        machine_key: &tpm::structures::StorageKey,
        _online_at_init: bool,
    ) -> Result<AuthResult, IdpError> {
        impl_himmelblau_offline_auth_step!(
            cred_handler,
            pam_next_req,
            self,
            account_id,
            keystore,
            tpm,
            machine_key,
            token,
            load_cached_prt
        )
    }

    #[instrument(skip_all)]
    async fn unix_user_try_unseal<D: KeyStoreTxn + Send>(
        &self,
        account_id: &str,
        cred: &str,
        keystore: &mut D,
        tpm: &mut tpm::provider::BoxedDynTpm,
        machine_key: &tpm::structures::StorageKey,
        online: bool,
    ) -> Result<bool, IdpError> {
        impl_himmelblau_try_unseal!(
            self,
            account_id,
            cred,
            keystore,
            tpm,
            machine_key,
            online,
            load_cached_prt_for_try_unseal
        )
    }

    async fn unix_group_get(
        &self,
        _id: &Id,
        _tpm: &mut tpm::provider::BoxedDynTpm,
    ) -> Result<GroupToken, IdpError> {
        /* AAD doesn't permit group listing (must use cache entries from auth) */
        debug!("Group listing not supported in HimmelblauProvider");
        Err(IdpError::BadRequest)
    }

    async fn get_cachestate(&self, _account_id: Option<&str>) -> CacheState {
        (*self.state.lock().await).clone()
    }
}

impl HimmelblauProvider {
    /// Returns the remaining validity of the cloud Kerberos TGT embedded in
    /// the sealed PRT, or None when the PRT carries no usable TGT or its end
    /// time cannot be read.
    async fn prt_cloud_tgt_remaining(
        &self,
        prt: &SealedData,
        tpm: &mut tpm::provider::BoxedDynTpm,
        machine_key: &tpm::structures::StorageKey,
    ) -> Option<Duration> {
        // Checking expiry requires unsealing the PRT and decrypting its TGT.
        let creds = match self
            .client
            .lock()
            .await
            .fetch_cloud_tgt(prt, tpm, machine_key)
        {
            Ok(creds) => creds,
            Err(e) => {
                debug!(?e, "No usable cloud TGT in PRT");
                return None;
            }
        };
        let serialized = match serde_json::to_value(&*creds) {
            Ok(serialized) => serialized,
            Err(e) => {
                warn!(?e, "Failed to serialize cloud TGT");
                return None;
            }
        };
        let Some(end_secs) = kerberos_credentials_end_secs(&serialized) else {
            warn!("Could not read cloud TGT end time");
            return None;
        };
        let remaining = ticket_remaining_validity(end_secs, SystemTime::now())?;
        debug!(
            remaining_secs = remaining.as_secs(),
            "Cloud TGT validity in PRT"
        );
        Some(remaining)
    }

    /// If the cloud TGT carried by a reused PRT expires within
    /// `TGT_MIN_REMAINING_ON_REUSE`, exchanges the PRT for a new one with a
    /// TGT request. Returns the new PRT only when it carries a TGT with enough
    /// validity left. Returns None when no renewal is needed or possible, in
    /// which case the caller keeps the reused PRT.
    async fn renew_prt_if_cloud_tgt_expiring(
        &self,
        account_id: &str,
        prt: &SealedData,
        tpm: &mut tpm::provider::BoxedDynTpm,
        machine_key: &tpm::structures::StorageKey,
    ) -> Option<SealedData> {
        let remaining = self.prt_cloud_tgt_remaining(prt, tpm, machine_key).await?;
        if cloud_tgt_is_fresh(remaining) {
            return None;
        }
        let renewed = self
            .client
            .lock()
            .await
            .exchange_prt_for_prt(prt, tpm, machine_key, true)
            .await;
        match renewed {
            Ok(new_prt) => match self
                .prt_cloud_tgt_remaining(&new_prt, tpm, machine_key)
                .await
            {
                Some(remaining) if cloud_tgt_is_fresh(remaining) => {
                    info!(
                        "Cloud TGT in cached PRT for {} was expiring; renewed PRT via PRT exchange",
                        account_id
                    );
                    Some(new_prt)
                }
                remaining => {
                    warn!(
                        ?remaining,
                        "PRT exchange for {} returned no fresh cloud TGT; keeping cached PRT",
                        account_id
                    );
                    None
                }
            },
            Err(e) => {
                warn!(
                    ?e,
                    "PRT exchange to renew the cloud TGT for {} failed; keeping cached PRT",
                    account_id
                );
                None
            }
        }
    }

    #[instrument(level = "debug", skip_all)]
    async fn delayed_init(&self) -> Result<(), IdpError> {
        // The purpose of this function is to delay initialization as long as
        // possible. This permits the daemon to start, without requiring we be
        // connected to the internet. This way we can send messages to the user
        // via PAM indicating that the network is down.
        self.init
            .get_or_try_init(|| async {
                // Send the federation provider request, if necessary. If these were
                // cached previously, then a network connection is not necessary at
                // this moment. If they were not cached, and supplied to the graph
                // object, then we require a network connection now.
                let tenant_id = self.graph.tenant_id().await.map_err(|e| {
                    error!("Failed discovering the tenant_id: {}", e);
                    IdpError::BadRequest
                })?;
                let authority_host = self.graph.authority_host().await.map_err(|e| {
                    error!("Failed discovering the authority_host: {}", e);
                    IdpError::BadRequest
                })?;
                let graph_url = self.graph.graph_url().await.map_err(|e| {
                    error!("Failed discovering the graph_url: {}", e);
                    IdpError::BadRequest
                })?;

                // Initialize the idmap range
                let range = self.config.lock().await.get_idmap_range(&self.domain);
                let mut idmap = self.idmap.lock().await;
                idmap
                    .add_gen_domain(&self.domain, &tenant_id, range)
                    .map_err(|e| {
                        error!("Failed adding the idmap domain: {}", e);
                        IdpError::BadRequest
                    })?;
                drop(idmap);

                // Set the authority on the app
                let authority_url = format!("https://{}/{}", authority_host, tenant_id);
                // A client write lock is required here.
                self.client
                    .lock()
                    .await
                    .set_authority(&authority_url)
                    .map_err(|e| {
                        error!("Failed setting the authority_url: {}", e);
                        IdpError::BadRequest
                    })?;

                // Cache the federation provider responses
                let mut cfg = self.config.lock().await;
                cfg.set(&self.domain, "tenant_id", &tenant_id);
                debug!(
                    "Setting domain {} config tenant_id to {}",
                    self.domain, tenant_id
                );
                cfg.set(&self.domain, "authority_host", &authority_host);
                debug!(
                    "Setting domain {} config authority_host to {}",
                    self.domain, authority_host
                );
                cfg.set(&self.domain, "graph_url", &graph_url);
                debug!(
                    "Setting domain {} config graph_url to {}",
                    self.domain, graph_url
                );
                if let Err(e) = cfg.write_server_config() {
                    error!("Failed to write federation provider configuration: {:?}", e);
                }

                Ok(())
            })
            .await?;
        Ok(())
    }

    #[instrument(level = "debug", skip_all)]
    async fn attempt_online(&self, now: SystemTime) -> bool {
        let authority_host = self
            .graph
            .authority_host()
            .await
            .unwrap_or(self.config.lock().await.get_authority_host(&self.domain));
        let request_timeout = self.config.lock().await.get_request_timeout();
        let next_state =
            probe_entra_authority(&format!("https://{}", authority_host), request_timeout, now)
                .await;
        let online = matches!(next_state, CacheState::Online);
        *self.state.lock().await = next_state;
        online
    }

    impl_himmelblau_hello_key_helpers!();

    fn fetch_cert_key_tag(&self) -> String {
        certificate_tag(&self.domain)
    }

    fn fetch_intune_key_tag(&self) -> String {
        format!("{}/intune", self.domain)
    }

    fn fetch_tranport_key_tag(&self) -> String {
        transport_tag(&self.domain)
    }

    #[instrument(level = "debug", skip_all)]
    pub(crate) fn fetch_loadable_transport_key_from_keystore<D: KeyStoreTxn + Send>(
        &self,
        keystore: &mut D,
    ) -> Result<Option<LoadableMsOapxbcRsaKey>, IdpError> {
        let transport_tag = self.fetch_tranport_key_tag();
        let loadable_id_key: Option<LoadableMsOapxbcRsaKey> = keystore
            .get_tagged_hsm_key(&transport_tag)
            .map_err(|ks_err| {
                error!(?ks_err);
                IdpError::KeyStore
            })?;

        Ok(loadable_id_key)
    }

    #[instrument(level = "debug", skip_all)]
    pub(crate) fn fetch_loadable_cert_key_from_keystore<D: KeyStoreTxn + Send>(
        &self,
        keystore: &mut D,
    ) -> Result<Option<LoadableMsDeviceEnrolmentKey>, IdpError> {
        let csr_tag = self.fetch_cert_key_tag();
        let loadable_id_key: Option<LoadableMsDeviceEnrolmentKey> =
            keystore.get_tagged_hsm_key(&csr_tag).map_err(|ks_err| {
                error!(?ks_err);
                IdpError::KeyStore
            })?;

        Ok(loadable_id_key)
    }

    /// Try to check if sign-in frequency is satisfied via PRT exchange.
    /// Returns:
    /// - Some(Ok(token)) if PRT exchange succeeded (sign-in frequency satisfied)
    /// - Some(Err(reason)) if PRT exchange failed (sign-in frequency not satisfied)
    /// - None if no PRT is cached for this user
    #[instrument(level = "debug", skip_all)]
    async fn try_prt_signin_frequency_check(
        &self,
        account_id: &str,
        tpm: &mut tpm::provider::BoxedDynTpm,
        machine_key: &tpm::structures::StorageKey,
    ) -> Option<Result<UnixUserToken, String>> {
        // Check if we have a cached PRT for this user
        let prt = match self.refresh_cache.refresh_token(account_id).await {
            Ok(RefreshCacheEntry::Prt(prt)) => prt,
            Ok(_) => {
                debug!("Cached refresh token is not a PRT");
                return None;
            }
            Err(_) => {
                debug!("No refresh token cached");
                return None;
            }
        };

        // Try PRT exchange to check sign-in frequency
        let (graph_resource, graph_scope) = self.graph_token_target().await.ok()?;
        let group_scope = format!("{graph_resource}/GroupMember.Read.All");
        let (client_id, scopes) = if self.config.lock().await.get_app_id(&self.domain).is_some() {
            (None, vec![group_scope.as_str()])
        } else {
            (Some(EDGE_BROWSER_CLIENT_ID), vec![graph_scope.as_str()])
        };
        let prt_result = self
            .client
            .lock()
            .await
            .exchange_prt_for_access_token(
                &prt,
                scopes.clone(),
                None,
                client_id,
                tpm,
                machine_key,
                None,
                None,
            )
            .await;
        let prt_result = match prt_result {
            Err(MsalError::RequestFailed(msg)) => {
                error!(
                    "PRT exchange failed, retrying after network error: {:?}",
                    msg
                );
                tokio::time::sleep(Duration::from_millis(500)).await;
                self.client
                    .lock()
                    .await
                    .exchange_prt_for_access_token(
                        &prt,
                        scopes,
                        None,
                        client_id,
                        tpm,
                        machine_key,
                        None,
                        None,
                    )
                    .await
            }
            Err(MsalError::AcquireTokenFailed(err_resp)) => {
                if err_resp.error_codes.contains(&CONSENT_REQUIRED) {
                    /* Consent has not been granted for the application
                     * to access the Graph API. Retry without Graph API
                     * scopes - authentication can still proceed but group
                     * names will not be resolved. */
                    warn!(
                        "Consent not granted for Graph API access. \
                       Retrying token exchange without Graph API scopes."
                    );
                    self.client
                        .lock()
                        .await
                        .exchange_prt_for_access_token(
                            &prt,
                            vec![],
                            Some(graph_resource.clone()),
                            None,
                            tpm,
                            machine_key,
                            None,
                            None,
                        )
                        .await
                } else if client_id == Some(EDGE_BROWSER_CLIENT_ID) {
                    /* Authentication failed with Edge Browser client ID.
                     * Fall back to default app ID - group names may not
                     * be resolved but authentication can proceed. */
                    info!(
                        "Token acquisition failed with Edge Browser app ({}). \
                         Retrying with default app ID.",
                        err_resp.error_description
                    );
                    self.client
                        .lock()
                        .await
                        .exchange_prt_for_access_token(
                            &prt,
                            scopes.clone(),
                            None,
                            Some(DEFAULT_APP_ID),
                            tpm,
                            machine_key,
                            None,
                            None,
                        )
                        .await
                } else {
                    Err(MsalError::AcquireTokenFailed(err_resp))
                }
            }
            Err(MsalError::AADSTSError(_)) if client_id == Some(EDGE_BROWSER_CLIENT_ID) => {
                /* AADSTS error with Edge Browser client ID (e.g. CA
                 * policy requiring device compliance). Fall back to
                 * default app ID. */
                info!(
                    "AADSTS error with Edge Browser app. \
                     Retrying with default app ID."
                );
                self.client
                    .lock()
                    .await
                    .exchange_prt_for_access_token(
                        &prt,
                        scopes,
                        None,
                        Some(DEFAULT_APP_ID),
                        tpm,
                        machine_key,
                        None,
                        None,
                    )
                    .await
            }
            result => result,
        };

        match prt_result {
            Ok(mut msal_token) => {
                // PRT exchange succeeded - sign-in frequency is satisfied!
                // Keep using the accepted PRT. SSO access renews cached PRTs on
                // the existing four-hour schedule.
                msal_token.prt = Some(prt);
                Some(Ok(msal_token))
            }
            Err(MsalError::MFARequired) => Some(Err(
                "PRT exchange requires MFA - sign-in frequency expired".to_string(),
            )),
            Err(MsalError::RequestFailed(msg)) => {
                let url = extract_base_url!(msg);
                info!(?url, "Network down detected");
                let mut state = self.state.lock().await;
                *state = CacheState::OfflineNextCheck(SystemTime::now() + OFFLINE_NEXT_CHECK);
                None
            }
            Err(e) => Some(Err(format!("PRT exchange failed: {:?}", e))),
        }
    }

    #[instrument(level = "debug", skip_all)]
    async fn token_validate(
        &self,
        account_id: &str,
        token: &UnixUserToken,
        old_token: Option<&UserToken>,
        prt_cache_update: PrtCacheUpdate,
    ) -> Result<AuthResult, IdpError> {
        // UUID is only used for logging; tolerate tokens where the oid claim is
        // absent or empty (e.g. device-flow tokens that lack the oid claim) by
        // falling back to an explicit "unknown" value rather than the requested
        // account_id, so logs remain accurate about the authenticated user.
        let uuid = token
            .uuid()
            .map(|u| u.to_string())
            .unwrap_or_else(|_| "unknown".to_string());
        match &token.access_token {
            Some(_) => {
                if !self.token_matches_account(account_id, token).await? {
                    let msg = tr_fmt(
                        "Authenticated user {user} does not match requested user",
                        &[("user", uuid.to_string())],
                    );
                    error!("{}", msg);
                    return Ok(AuthResult::Denied(msg));
                }
                info!("Authentication successful for user '{}'", uuid);
                // If an encrypted PRT is present, store it in the mem cache
                if let Some(prt) = &token.prt {
                    match prt_cache_update {
                        PrtCacheUpdate::Fresh => {
                            self.refresh_cache
                                .add(account_id, &RefreshCacheEntry::Prt(prt.clone()))
                                .await;
                        }
                        PrtCacheUpdate::Reused => {
                            self.refresh_cache.add_reused_prt(account_id, prt).await;
                        }
                    }
                }
                // MSA Accounts don't have PRTs, so instead cache the refresh token
                else {
                    self.refresh_cache
                        .add(
                            account_id,
                            &RefreshCacheEntry::RefreshToken(token.refresh_token.clone()),
                        )
                        .await;
                }
                Ok(AuthResult::Success {
                    token: self
                        .user_token_from_unix_user_token(
                            account_id,
                            TokenOrObj::UserToken(Box::new(token.clone())),
                            old_token,
                        )
                        .await?,
                })
            }
            None => {
                info!("Authentication failed for user '{}'", uuid);
                Err(IdpError::NotFound {
                    what: "access_token".to_string(),
                    where_: "token_validate".to_string(),
                })
            }
        }
    }

    #[instrument(level = "debug", skip_all)]
    async fn user_token_from_unix_user_token(
        &self,
        spn: &str,
        value: TokenOrObj,
        old_token: Option<&UserToken>,
    ) -> Result<UserToken, IdpError> {
        let mut groups: Vec<GroupToken>;
        let posix_attrs: HashMap<String, String>;
        let spn = spn.to_lowercase();
        let uuid = match &value {
            TokenOrObj::UserObj((_, value)) => Uuid::parse_str(&value.id).map_err(|e| {
                error!("Failed fetching user uuid: {:?}", e);
                IdpError::BadRequest
            })?,
            TokenOrObj::UserToken(value) => value.uuid().map_err(|e| {
                error!("Failed fetching user uuid: {:?}", e);
                IdpError::BadRequest
            })?,
        };
        let access_token = match &value {
            TokenOrObj::UserObj((token, _)) => Some(token.access_token.clone()),
            TokenOrObj::UserToken(value) => value.access_token.clone(),
        };
        match &access_token {
            Some(access_token) => {
                groups = match self
                    .graph
                    .request_user_groups_by_user_id(access_token, &uuid.to_string())
                    .await
                {
                    Ok(groups) => {
                        let mut gt_groups = vec![];
                        for g in groups {
                            match self.group_token_from_directory_object(g).await {
                                Ok(group) => gt_groups.push(group),
                                Err(e) => {
                                    debug!("Failed fetching group for user {}: {}", uuid, e)
                                }
                            };
                        }
                        gt_groups
                    }
                    Err(_e) => {
                        debug!("Failed fetching user groups for {}", uuid);
                        /* If we failed to fetch the groups, and we have an old
                         * token, preserve the existing cached group memberships.
                         */
                        match old_token {
                            Some(old_token) => old_token.groups.clone(),
                            None => vec![],
                        }
                    }
                };
                posix_attrs = if self.config.lock().await.get_id_attr_map() == IdAttr::Rfc2307 {
                    match self
                        .graph
                        .fetch_user_extension_attributes_by_user_id(
                            access_token,
                            &uuid.to_string(),
                            vec![
                                "uidNumber",
                                "gidNumber",
                                "loginShell",
                                "gecos",
                                "unixHomeDirectory",
                            ],
                        )
                        .await
                    {
                        Ok(posix_attrs) => posix_attrs,
                        Err(e) => {
                            debug!("Failed fetching user posix attributes: {:?}", e);
                            HashMap::new()
                        }
                    }
                } else {
                    HashMap::new()
                };
            }
            None => {
                debug!("Failed fetching user groups for {}", uuid);
                /* If we failed to fetch the groups, and we have an old
                 * token, preserve the existing cached group memberships.
                 */
                groups = match old_token {
                    Some(old_token) => old_token.groups.clone(),
                    None => vec![],
                };
                posix_attrs = HashMap::new();
            }
        };
        let valid = true;
        let user_map = UserMap::new(&self.config.lock().await.get_user_map_file());
        let (uidnumber, gidnumber) = match user_map.get_local_from_upn(&spn) {
            Some(user) => {
                let lookup_user = user.clone();
                let ids =
                    tokio::task::spawn_blocking(move || crate::nss_lookup::user_ids(&lookup_user))
                        .await
                        .map_err(|e| {
                            error!("Mapped-user NSS lookup task failed for {}: {}", user, e);
                            IdpError::BadRequest
                        })?
                        .map_err(|e| {
                            error!("Failed resolving mapped user {} through NSS: {}", user, e);
                            IdpError::BadRequest
                        })?;
                ids.ok_or(IdpError::NotFound {
                    what: user,
                    where_: "local user map".to_string(),
                })?
            }
            None => {
                let idmap_cache = StaticIdCache::new(ID_MAP_CACHE, false).map_err(|e| {
                    error!("Failed reading from the idmap cache: {:?}", e);
                    IdpError::BadRequest
                })?;
                match idmap_cache.get_user_by_name(&spn) {
                    Some(user) => (user.uid, user.gid),
                    None => {
                        let id_attr_map = self.config.lock().await.get_id_attr_map();
                        let uidnumber = match id_attr_map {
                            IdAttr::Uuid => self
                                .idmap
                                .lock()
                                .await
                                .object_id_to_unix_id(
                                    &self.graph.tenant_id().await.map_err(|e| {
                                        error!("{:?}", e);
                                        IdpError::BadRequest
                                    })?,
                                    &AadSid::from_object_id(&uuid).map_err(|e| {
                                        error!("Failed parsing object id: {:?}", e);
                                        IdpError::BadRequest
                                    })?,
                                )
                                .map_err(|e| {
                                    error!("{:?}", e);
                                    IdpError::BadRequest
                                })?,
                            IdAttr::Name => self
                                .idmap
                                .lock()
                                .await
                                .gen_to_unix(
                                    &self.graph.tenant_id().await.map_err(|e| {
                                        error!("{:?}", e);
                                        IdpError::BadRequest
                                    })?,
                                    &spn,
                                )
                                .map_err(|e| {
                                    error!("{:?}", e);
                                    IdpError::BadRequest
                                })?,
                            IdAttr::Rfc2307 => match posix_attrs.get("uidNumber") {
                                Some(uid_number) => {
                                    let uid_number = uid_number.parse::<u32>().map_err(|e| {
                                        error!(
                                            "Invalid uidNumber ('{}') synced from on-prem AD: {:?}",
                                            uid_number, e
                                        );
                                        IdpError::BadRequest
                                    })?;
                                    // Never hand a directory identity the UID of a
                                    // systemd dynamic user (such as himmelblaud
                                    // itself). See GHSA-6gp8-pp9v-gx45.
                                    if is_systemd_dynamic_id(uid_number) {
                                        error!(
                                            "Refusing uidNumber {} for user {}: {}-{} is reserved for systemd dynamic users",
                                            uid_number,
                                            uuid,
                                            SYSTEMD_DYNAMIC_ID_MIN,
                                            SYSTEMD_DYNAMIC_ID_MAX
                                        );
                                        return Err(IdpError::BadRequest);
                                    }
                                    uid_number
                                }
                                None => {
                                    error!(
                                        "User {} has no uidNumber defined in the directory!",
                                        uuid
                                    );
                                    return Err(IdpError::BadRequest);
                                }
                            },
                        };

                        // Utilize the existing primary group if set
                        let gidnumber = if let Some(gid_number) = posix_attrs.get("gidNumber") {
                            let gid_number = gid_number.parse::<u32>().map_err(|e| {
                                error!(
                                    "Invalid gidNumber ('{}') synced from on-prem AD: {:?}",
                                    gid_number, e
                                );
                                IdpError::BadRequest
                            })?;
                            // Never hand a directory identity the GID of a systemd
                            // dynamic user. See GHSA-6gp8-pp9v-gx45.
                            if is_systemd_dynamic_id(gid_number) {
                                error!(
                                    "Refusing gidNumber {} for user {}: {}-{} is reserved for systemd dynamic users",
                                    gid_number,
                                    uuid,
                                    SYSTEMD_DYNAMIC_ID_MIN,
                                    SYSTEMD_DYNAMIC_ID_MAX
                                );
                                return Err(IdpError::BadRequest);
                            }
                            gid_number
                        } else {
                            // Otherwise add a fake primary group
                            groups.push(GroupToken {
                                name: spn.clone(),
                                spn: spn.clone(),
                                uuid,
                                gidnumber: uidnumber,
                            });
                            uidnumber
                        };
                        (uidnumber, gidnumber)
                    }
                }
            }
        };

        let displayname = match posix_attrs.get("gecos") {
            Some(gecos) => gecos.clone(),
            None => match &value {
                TokenOrObj::UserObj((_, value)) => value.displayname.clone(),
                TokenOrObj::UserToken(value) => value.id_token.name.clone(),
            },
            //value.id_token.name.clone(),
        };

        let displayname = flip_displayname_comma(&displayname);

        let shell = match posix_attrs.get("loginShell") {
            Some(login_shell) => login_shell.clone(),
            None => self.config.lock().await.get_shell(Some(&self.domain)),
        };

        if posix_attrs.contains_key("unixHomeDirectory") {
            // TODO: Implement homedir mapping
            warn!(
                "Himmelblau did not map unixHomeDirectory from Azure Entra Connector sync for user {}",
                uuid
            );
        }

        Ok(UserToken {
            name: spn.clone(),
            spn: spn.clone(),
            uuid,
            real_gidnumber: Some(gidnumber),
            gidnumber: uidnumber,
            displayname,
            shell: Some(shell),
            groups,
            tenant_id: Some(
                Uuid::parse_str(&self.graph.tenant_id().await.map_err(|e| {
                    error!("{:?}", e);
                    IdpError::BadRequest
                })?)
                .map_err(|e| {
                    error!("{:?}", e);
                    IdpError::BadRequest
                })?,
            ),
            valid,
        })
    }

    #[instrument(level = "debug", skip_all)]
    async fn group_token_from_directory_object(
        &self,
        value: DirectoryObject,
    ) -> Result<GroupToken> {
        let name = match value.display_name {
            Some(name) => name,
            None => value.id.clone(),
        };
        // Prohibit group names which look like a UPN
        if name.contains("@") {
            // Including the "@" symbol in a group name is discouraged by MS,
            // and permits a potential name collision risk (a user could
            // create a group which collides with a fake primary group).
            // Group names with an "@" will also resolve via NSS, which we
            // NEVER permit (see CVE-2025-49012).
            return Err(anyhow!("Group names cannot contain the '@' symbol."));
        }
        let id =
            Uuid::parse_str(&value.id).map_err(|e| anyhow!("Failed parsing user uuid: {}", e))?;
        let idmap_cache_entry = StaticIdCache::new(ID_MAP_CACHE, false)
            .ok()
            .and_then(|idmap_cache| idmap_cache.get_group_by_name(&id.to_string()));
        let id_attr_map = self.config.lock().await.get_id_attr_map();
        let rfc2307_group_fallback_map = self.config.lock().await.get_rfc2307_group_fallback_map();
        let gidnumber = match idmap_cache_entry {
            Some(group) => group.gid,
            None => match id_attr_map {
                IdAttr::Uuid => self
                    .idmap
                    .lock()
                    .await
                    .object_id_to_unix_id(
                        &self
                            .graph
                            .tenant_id()
                            .await
                            .map_err(|e| anyhow!("{:?}", e))?,
                        &AadSid::from_object_id(&id)
                            .map_err(|e| anyhow!("Failed parsing object id: {:?}", e))?,
                    )
                    .map_err(|e| anyhow!("Failed fetching gid for {}: {:?}", id, e))?,
                IdAttr::Name => self
                    .idmap
                    .lock()
                    .await
                    .gen_to_unix(
                        &self
                            .graph
                            .tenant_id()
                            .await
                            .map_err(|e| anyhow!("{:?}", e))?,
                        &id.to_string(),
                    )
                    .map_err(|e| anyhow!("Failed fetching gid for {}: {:?}", name, e))?,
                IdAttr::Rfc2307 => match value.extension_attrs.get("gidNumber") {
                    Some(gid_number) => {
                        let gid_number = gid_number.parse::<u32>().map_err(|e| {
                            anyhow!(
                                "Invalid gidNumber ('{}') synced from on-prem AD: {:?}",
                                gid_number,
                                e
                            )
                        })?;
                        // Never hand a directory group the GID of a systemd
                        // dynamic user. See GHSA-6gp8-pp9v-gx45.
                        if is_systemd_dynamic_id(gid_number) {
                            return Err(anyhow!(
                                "Refusing gidNumber {} for group {}: {}-{} is reserved for systemd dynamic users",
                                gid_number,
                                name,
                                SYSTEMD_DYNAMIC_ID_MIN,
                                SYSTEMD_DYNAMIC_ID_MAX
                            ));
                        }
                        gid_number
                    }
                    None => match rfc2307_group_fallback_map {
                        Some(IdAttr::Uuid) => self
                            .idmap
                            .lock()
                            .await
                            .object_id_to_unix_id(
                                &self
                                    .graph
                                    .tenant_id()
                                    .await
                                    .map_err(|e| anyhow!("{:?}", e))?,
                                &AadSid::from_object_id(&id)
                                    .map_err(|e| anyhow!("Failed parsing object id: {:?}", e))?,
                            )
                            .map_err(|e| anyhow!("Failed fetching gid for {}: {:?}", id, e))?,
                        Some(IdAttr::Name) => self
                            .idmap
                            .lock()
                            .await
                            .gen_to_unix(
                                &self
                                    .graph
                                    .tenant_id()
                                    .await
                                    .map_err(|e| anyhow!("{:?}", e))?,
                                &name,
                            )
                            .map_err(|e| anyhow!("Failed fetching gid for {}: {:?}", name, e))?,
                        Some(_) | None => {
                            return Err(anyhow!(
                            "Group {} has no gidNumber defined in the directory and no fallback was set!",
                            name
                        ));
                        }
                    },
                },
            },
        };

        Ok(GroupToken {
            name: name.clone(),
            spn: name.to_string(),
            uuid: id,
            gidnumber,
        })
    }

    /// Enroll with a delegated password or imported bulk package without user caches.
    pub(crate) async fn enroll_device_for_provisioning<D: KeyStoreTxn + Send>(
        &self,
        account: &str,
        password: &DeviceEnrollmentSecret,
        package: Option<&::himmelblau::auth::BulkEnrollmentPackage>,
        keystore: &mut D,
        tpm: &mut tpm::provider::BoxedDynTpm,
        machine_key: &tpm::structures::StorageKey,
        ownership: (u32, u32),
    ) -> Result<Uuid, String> {
        let tenant_id = self
            .graph
            .tenant_id()
            .await
            .map_err(|_| "Could not discover the configured Microsoft Entra tenant")?;
        let tenant =
            Uuid::parse_str(&tenant_id).map_err(|_| "Invalid configured Entra tenant ID")?;
        if self.is_consumer_tenant().await
            || tenant_id.eq_ignore_ascii_case("9188040d-6c67-4c5b-b112-36a304b66dad")
            || tenant_id.eq_ignore_ascii_case("9cd80435-793b-4f48-844b-6b3f37d1c1f3")
        {
            return Err(
                "Device enrollment requires a Microsoft Entra work or school tenant".into(),
            );
        }
        let authority = self
            .graph
            .authority_host()
            .await
            .map_err(|_| "Could not discover the configured Microsoft Entra authority")?;
        let graph_url = self
            .graph
            .graph_url()
            .await
            .map_err(|_| "Could not discover the configured Microsoft Graph URL")?;
        let attrs = EnrollAttrs::new(
            self.domain.clone(),
            None,
            None,
            Some(JoinType::Join.into()),
            None,
        )
        .map_err(|_| "Could not prepare Entra device enrollment")?;
        let device_id = if let Some(package) = package {
            if package.metadata().tenant_id != tenant {
                return Err("Bulk package tenant does not match the configured tenant".into());
            }
            let mut client = self.client.lock().await;
            client
                .set_authority(&format!("https://{authority}/{tenant_id}"))
                .map_err(|_| "Could not configure the Microsoft Entra authority")?;
            let (transport, certificate, id) = client
                .enroll_device_with_bulk_package(package, attrs, tpm, machine_key)
                .await
                .map_err(|_| "Bulk device enrollment failed")?;
            keystore
                .insert_tagged_hsm_key(&self.fetch_cert_key_tag(), &certificate)
                .map_err(|_| "Could not store bulk enrollment certificate")?;
            keystore
                .insert_tagged_hsm_key(&self.fetch_tranport_key_tag(), &transport)
                .map_err(|_| "Could not store bulk enrollment transport key")?;
            id
        } else {
            let token = {
                let client = self.client.lock().await;
                client
                    .set_authority(&format!("https://{authority}/{tenant_id}"))
                    .map_err(|_| "Could not configure the Microsoft Entra authority")?;
                client
                    .acquire_token_by_username_password_for_device_enrollment(account, &password.0)
                    .await
                    .map_err(|err| device_enrollment_error(&err))?
            };
            if !token
                .spn()
                .is_ok_and(|spn| spn.to_lowercase() == account.to_lowercase())
                || token
                    .tenant_id()
                    .ok()
                    .and_then(|id| Uuid::parse_str(&id).ok())
                    != Some(tenant)
            {
                return Err(
                "The authenticated identity does not match the requested Entra account and tenant"
                    .into(),
            );
            }
            self.store_entra_device_keys(tpm, &token, keystore, machine_key, attrs)
                .await
                .map_err(|err| device_enrollment_error(&err))?
        };
        let id = Uuid::parse_str(&device_id).map_err(|_| "Entra returned an invalid device ID")?;
        let mut cfg = self.config.lock().await;
        cfg.set(&self.domain, "tenant_id", &tenant_id);
        cfg.set(&self.domain, "authority_host", &authority);
        cfg.set(&self.domain, "graph_url", &graph_url);
        cfg.set(&self.domain, "device_id", &device_id);
        cfg.write_enrollment_config(ownership.0, ownership.1)
            .map_err(|_| "Could not save the generated Entra configuration")?;
        Ok(id)
    }

    #[instrument(level = "debug", skip_all)]
    async fn join_domain<D: KeyStoreTxn + Send>(
        &self,
        tpm: &mut tpm::provider::BoxedDynTpm,
        token: &UnixUserToken,
        keystore: &mut D,
        machine_key: &tpm::structures::StorageKey,
    ) -> Result<(), MsalError> {
        let join_type = self.config.lock().await.get_join_type();
        /* If not already joined, join the domain now. */
        let attrs = EnrollAttrs::new(
            self.domain.clone(),
            None,
            None,
            Some(join_type.into()),
            None,
        )?;
        let device_id = self
            .store_entra_device_keys(tpm, token, keystore, machine_key, attrs.clone())
            .await?;
        let intune_device_id = match self
            .intune_enroll(Some(&device_id), Some(&attrs), tpm, token, machine_key)
            .await
        {
            Ok((intune_key, intune_device_id)) => {
                let intune_tag = self.fetch_intune_key_tag();
                if let Err(e) = keystore.insert_tagged_hsm_key(&intune_tag, &intune_key) {
                    error!(?e, "Failed inserting the intune key into the keystore.");
                    return Err(MsalError::GeneralFailure(format!(
                        "Failed to enroll in Intune: {:?}",
                        e
                    )));
                }
                Some(intune_device_id)
            }
            Err(IdpError::NotFound { .. }) => None,
            Err(e) => {
                error!(
                    ?e,
                    "Failed to enroll in Intune during domain join, will retry later."
                );
                None
            }
        };

        let mut config = self.config.lock().await;
        if let Some(intune_device_id) = intune_device_id {
            config.set(&self.domain, "intune_device_id", &intune_device_id);
        }
        config.set(&self.domain, "device_id", &device_id);
        debug!(
            "Setting domain {} config device_id to {}",
            self.domain, &device_id
        );
        if let Err(e) = config.write_server_config() {
            return Err(MsalError::GeneralFailure(format!(
                "Failed to write domain join configuration: {:?}",
                e
            )));
        }
        Ok(())
    }

    #[instrument(level = "debug", skip_all)]
    async fn store_entra_device_keys<D: KeyStoreTxn + Send>(
        &self,
        tpm: &mut tpm::provider::BoxedDynTpm,
        token: &UnixUserToken,
        keystore: &mut D,
        machine_key: &tpm::structures::StorageKey,
        attrs: EnrollAttrs,
    ) -> Result<String, MsalError> {
        let (transport_key, certificate, device_id) = self
            .client
            .lock()
            .await
            .enroll_device(&token.refresh_token, attrs, tpm, machine_key)
            .await?;
        info!("Joined domain {} with device id {}", self.domain, device_id);
        keystore
            .insert_tagged_hsm_key(&self.fetch_cert_key_tag(), &certificate)
            .map_err(|err| MsalError::TPMFail(format!("Failed to join the domain: {:?}", err)))?;
        keystore
            .insert_tagged_hsm_key(&self.fetch_tranport_key_tag(), &transport_key)
            .map_err(|err| MsalError::TPMFail(format!("Failed to join the domain: {:?}", err)))?;
        Ok(device_id)
    }

    #[instrument(level = "debug", skip_all)]
    async fn intune_enroll(
        &self,
        device_id: Option<&str>,
        attrs: Option<&EnrollAttrs>,
        tpm: &mut tpm::provider::BoxedDynTpm,
        token: &UnixUserToken,
        machine_key: &tpm::structures::StorageKey,
    ) -> Result<(LoadableMsDeviceEnrolmentKey, String), IdpError> {
        // Enrolling the device in Intune
        let apply_policy = self.config.lock().await.get_apply_policy();
        if apply_policy {
            let (_, graph_scope) = self.graph_token_target().await?;
            let graph_scopes = vec![graph_scope.as_str()];
            let graph_token_result = if let Some(prt) = token.prt.as_ref() {
                match self
                    .client
                    .lock()
                    .await
                    .exchange_prt_for_access_token(
                        prt,
                        graph_scopes.clone(),
                        None,
                        Some(DEFAULT_APP_ID),
                        tpm,
                        machine_key,
                        None,
                        None,
                    )
                    .await
                {
                    Ok(mut graph_token) => {
                        graph_token.prt = Some(prt.clone());
                        Ok(graph_token)
                    }
                    Err(e) => {
                        warn!(?e, "Cached Graph PRT exchange failed during Intune enrollment; using refresh-token fallback");
                        self.client
                            .lock()
                            .await
                            .acquire_token_by_refresh_token(
                                &token.refresh_token,
                                graph_scopes,
                                None,
                                Some(DEFAULT_APP_ID),
                                tpm,
                                machine_key,
                            )
                            .await
                    }
                }
            } else {
                self.client
                    .lock()
                    .await
                    .acquire_token_by_refresh_token(
                        &token.refresh_token,
                        graph_scopes,
                        None,
                        Some(DEFAULT_APP_ID),
                        tpm,
                        machine_key,
                    )
                    .await
            };
            let graph_token = match graph_token_result {
                Ok(token) => token,
                Err(MsalError::AcquireTokenFailed(e)) => {
                    if e.error_codes.contains(&DEVICE_AUTH_FAIL) {
                        error!(
                            ?e,
                            "Device auth failed for Intune device enrollment, delaying enrollment."
                        );
                        // TODO: Is NotFound the correct error type here? BadRequest better here?
                        return Err(IdpError::NotFound {
                            what: "refresh_token".to_string(),
                            where_: "intune_enroll".to_string(),
                        });
                    } else {
                        error!(?e, "Acquiring token for Intune device enrollment failed.");
                        return Err(IdpError::BadRequest);
                    }
                }
                Err(e) => {
                    error!(?e, "Acquiring token for Intune device enrollment failed.");
                    return Err(IdpError::BadRequest);
                }
            };
            let access_token = graph_token.access_token.clone().ok_or_else(|| {
                error!("Acquiring token for Intune device enrollment failed: access_token missing");
                IdpError::BadRequest
            })?;
            let endpoints = self
                .graph
                .intune_service_endpoints(&access_token)
                .await
                .map_err(|e| {
                    error!("Failed fetching Intune service endpoints: {:?}", e);
                    IdpError::BadRequest
                })?;
            let intune_scopes = vec!["d4ebce55-015a-49b5-a083-c84d1797ae8c/.default"];
            let intune_token = if let Some(prt) = graph_token.prt.as_ref() {
                match self
                    .client
                    .lock()
                    .await
                    .exchange_prt_for_access_token(
                        prt,
                        intune_scopes.clone(),
                        None,
                        Some(DEFAULT_APP_ID),
                        tpm,
                        machine_key,
                        None,
                        None,
                    )
                    .await
                {
                    Ok(token) => Ok(token),
                    Err(e) => {
                        warn!(?e, "Cached Intune enrollment PRT exchange failed; using refresh-token fallback");
                        self.client
                            .lock()
                            .await
                            .acquire_token_by_refresh_token(
                                &token.refresh_token,
                                intune_scopes,
                                None,
                                Some(DEFAULT_APP_ID),
                                tpm,
                                machine_key,
                            )
                            .await
                    }
                }
            } else {
                self.client
                    .lock()
                    .await
                    .acquire_token_by_refresh_token(
                        &token.refresh_token,
                        intune_scopes,
                        None,
                        Some(DEFAULT_APP_ID),
                        tpm,
                        machine_key,
                    )
                    .await
            };
            match intune_token {
                Ok(token) => {
                    let mut vers = fetch_intune_portal_versions(Some(
                        "https://packages.microsoft.com/ubuntu/22.04/prod/pool/main/i/intune-portal/"
                    )).await.unwrap_or(vec!["1.2511.11".to_string()]);
                    if vers.is_empty() {
                        vers = vec!["1.2511.11".to_string()];
                    }
                    let (ip_versions, request_timeout) = {
                        let cfg = self.config.lock().await;
                        (cfg.get_ip_versions(), cfg.get_request_timeout())
                    };
                    let intune = IntuneForLinux::new(
                        endpoints,
                        Some(&vers[vers.len() - 1]),
                        std::time::Duration::from_secs(request_timeout),
                        &ip_versions,
                    )
                    .map_err(|e| {
                        error!(?e, "Intune device enrollment failed.");
                        IdpError::BadRequest
                    })?;
                    let device_id = match device_id {
                        Some(v) => v.to_string(),
                        None => self
                            .config
                            .lock()
                            .await
                            .get(&self.domain, "device_id")
                            .ok_or({
                                error!("Device ID missing for Intune device enrollment.");
                                IdpError::BadRequest
                            })?,
                    };
                    let attrs = attrs.cloned().unwrap_or(
                        EnrollAttrs::new(self.domain.clone(), None, None, None, None).map_err(
                            |e| {
                                error!("Failed creating enroll attrs: {:?}", e);
                                IdpError::BadRequest
                            },
                        )?,
                    );
                    match intune
                        .enroll(&token, &attrs, &device_id, tpm, machine_key)
                        .await
                    {
                        Ok((_, intune_device_id)) if intune_device_id.contains(['\r', '\n']) => {
                            error!(
                                "Intune enrollment returned a device ID containing a line break."
                            );
                            Err(IdpError::BadRequest)
                        }
                        Ok(enrollment) => Ok(enrollment),
                        Err(e) => {
                            error!(?e, "Intune device enrollment failed.");
                            Err(IdpError::BadRequest)
                        }
                    }
                }
                Err(e) => {
                    error!(?e, "Intune device enrollment failed.");
                    Err(IdpError::BadRequest)
                }
            }
        } else {
            Err(IdpError::NotFound {
                what: "apply_policy".to_string(),
                where_: "intune_enroll".to_string(),
            })
        }
    }

    #[instrument(level = "debug", skip_all)]
    async fn is_domain_joined<D: KeyStoreTxn + Send>(&self, keystore: &mut D) -> bool {
        if self.is_consumer_tenant().await {
            // Pretend we are always joined for MSA accounts
            return true;
        }
        /* If we have access to tpm keys, and the domain device_id is
         * configured, we'll assume we are domain joined. */
        if self
            .config
            .lock()
            .await
            .get(&self.domain, "device_id")
            .is_none()
        {
            return false;
        }
        let transport_key = match self.fetch_loadable_transport_key_from_keystore(keystore) {
            Ok(transport_key) => transport_key,
            Err(_) => return false,
        };
        if transport_key.is_none() {
            return false;
        }
        let cert_key = match self.fetch_loadable_cert_key_from_keystore(keystore) {
            Ok(cert_key) => cert_key,
            Err(_) => return false,
        };
        cert_key.is_some()
    }

    #[instrument(level = "debug", skip_all)]
    async fn is_consumer_tenant(&self) -> bool {
        let tenant_id = self
            .config
            .lock()
            .await
            .get(&self.domain, "tenant_id")
            .unwrap_or("".to_string());
        tenant_id == "9188040d-6c67-4c5b-b112-36a304b66dad"
            || tenant_id == "9cd80435-793b-4f48-844b-6b3f37d1c1f3"
    }

    #[instrument(level = "debug", skip_all)]
    async fn is_intune_enrolled<D: KeyStoreTxn + Send>(&self, keystore: &mut D) -> bool {
        if self.is_consumer_tenant().await {
            // Pretend we are always enrolled for MSA accounts
            return true;
        }
        if self
            .config
            .lock()
            .await
            .get(&self.domain, "intune_device_id")
            .is_none()
        {
            return false;
        }
        let intune_tag = self.fetch_intune_key_tag();
        let intune_key: Option<LoadableMsDeviceEnrolmentKey> =
            match keystore.get_tagged_hsm_key(&intune_tag) {
                Ok(intune_key) => intune_key,
                Err(_) => return false,
            };
        intune_key.is_some()
    }
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unreachable, clippy::unwrap_used)]
mod tests {
    #[test]
    fn graph_token_targets_follow_the_cloud_endpoint() {
        for endpoint in [
            "https://graph.microsoft.com",
            "https://graph.microsoft.us",
            "https://dod-graph.microsoft.us",
            "https://microsoftgraph.chinacloudapi.cn",
        ] {
            for suffix in ["", "/", "//"] {
                let (resource, scope) = super::graph_token_target(&format!("{endpoint}{suffix}"));
                assert_eq!(resource, endpoint);
                assert_eq!(scope, format!("{endpoint}/.default"));
                assert!(super::graph_refresh_scopes(&scope, true).is_empty());
                assert_eq!(super::graph_refresh_scopes(&scope, false), [scope.as_str()]);
            }
        }
    }

    #[test]
    fn sign_in_frequency_expiration_is_narrowly_classified() {
        assert!(super::is_sign_in_frequency_expired(&[70043]));
        assert!(super::is_sign_in_frequency_expired(&[
            70043,
            super::CONSENT_REQUIRED
        ]));
        assert!(!super::is_sign_in_frequency_expired(&[]));
        assert!(!super::is_sign_in_frequency_expired(&[70044]));
        assert!(!super::is_sign_in_frequency_expired(&[70043, 135011]));
    }

    use super::{cloud_tgt_is_fresh, kerberos_credentials_end_secs, ticket_remaining_validity};
    use super::{
        enrollment_error_to_user_message, is_device_removed_error, is_mfa_required_for_enrollment,
        is_mfa_required_for_token, is_sspr_required, is_unavailable_mfa_method_error,
        mfa_flow_uses_push_hint, password_change_required, unexpired_prt_entry, CONSENT_REQUIRED,
        PASSWORD_RESET_REGISTRATION_REQUIRED,
    };
    use crate::idprovider::common::RefreshCacheEntry;
    use crate::idprovider::interface::{AuthCacheAction, AuthCredHandler, AuthRequest, AuthResult};
    use himmelblau::error::{AADSTSError, ErrorResponse, MsalError, DEVICE_AUTH_FAIL};
    use himmelblau::{MFAAuthContinue, MfaMethodInfo};
    use kanidm_hsm_crypto::structures::SealedData;
    use zeroize::Zeroizing;

    #[tokio::test]
    async fn cached_user_refresh_precedes_app_lookup() {
        use super::{try_app_lookup, IdpError, RefreshCache, UserToken, UserTokenState};

        let account = "user@example.com";
        let app = async || {
            Ok(Some(UserToken {
                name: account.into(),
                spn: account.into(),
                uuid: uuid::Uuid::nil(),
                real_gidnumber: None,
                gidnumber: 2000,
                displayname: String::new(),
                shell: None,
                groups: vec![],
                tenant_id: None,
                valid: true,
            }))
        };
        let cache = RefreshCache::new();
        let missing = cache.refresh_token(account).await;
        for cached in [false, true] {
            assert!(matches!(
                try_app_lookup(cached, &missing, app()).await,
                Ok(Some(UserTokenState::LookupOnly(_)))
            ));
        }
        let failed = async { Err(IdpError::BadRequest) };
        assert!(matches!(
            try_app_lookup(false, &missing, failed).await,
            Err(IdpError::BadRequest)
        ));

        let prt = SealedData::SoftV1 {
            data: Zeroizing::new(vec![1]),
            tag: [1; 16],
            iv: [1; 16],
        };
        for entry in [
            RefreshCacheEntry::RefreshToken("refresh".into()),
            RefreshCacheEntry::Prt(prt),
        ] {
            cache.add(account, &entry).await;
            let refresh = cache.refresh_token(account).await;
            let selected = try_app_lookup(true, &refresh, app()).await.unwrap();
            assert!(selected.is_none());
            assert!(matches!(
                try_app_lookup(false, &refresh, app()).await,
                Ok(Some(UserTokenState::LookupOnly(_)))
            ));
            let failed = async { Err(IdpError::BadRequest) };
            let fallback = try_app_lookup(false, &refresh, failed).await.unwrap();
            assert!(fallback.is_none());
        }
    }

    #[tokio::test]
    async fn entra_authority_response_marks_online_without_following_redirects() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        for status in ["302 Found", "404 Not Found", "503 Service Unavailable"] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = [0; 4096];
                let received = socket.read(&mut request).await.unwrap();
                assert!(received > 0, "client closed before sending a request");
                // Following the redirect would fail like the blocked host in #1733.
                let response = format!(
                    "HTTP/1.1 {status}\r\nLocation: http://127.0.0.1:0/blocked\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                socket.write_all(response.as_bytes()).await.unwrap();
            });
            let state = super::probe_entra_authority(
                &format!("http://{address}/"),
                5,
                std::time::SystemTime::now(),
            )
            .await;
            assert!(matches!(state, super::CacheState::Online), "{status}");
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn entra_authority_connection_failure_keeps_offline_retry() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let now = std::time::SystemTime::now();
        let state = super::probe_entra_authority(&format!("http://{address}/"), 5, now).await;
        match state {
            super::CacheState::OfflineNextCheck(deadline) => {
                assert_eq!(deadline, now + super::OFFLINE_NEXT_CHECK);
            }
            _ => panic!("connection failure should schedule an offline retry"),
        }
    }

    fn should_use_sspr_hello_fallback(e: &MsalError, is_remote_service: bool) -> bool {
        is_sspr_required(e) && !is_remote_service
    }

    #[test]
    fn kerberos_credentials_end_secs_reads_serialized_end_time() -> Result<(), serde_json::Error> {
        use std::time::{Duration, SystemTime};

        let end = SystemTime::UNIX_EPOCH + Duration::from_secs(1_764_700_000);
        let serialized = serde_json::json!({
            "kdc_reply": { "end_time": serde_json::to_value(end)? }
        });
        assert_eq!(
            kerberos_credentials_end_secs(&serialized),
            Some(1_764_700_000)
        );
        assert_eq!(
            kerberos_credentials_end_secs(&serde_json::json!({ "kdc_reply": {} })),
            None
        );
        Ok(())
    }

    #[test]
    fn cloud_tgt_is_fresh_at_two_hours() {
        use std::time::Duration;

        assert!(!cloud_tgt_is_fresh(Duration::ZERO));
        assert!(!cloud_tgt_is_fresh(Duration::from_secs(2 * 60 * 60 - 1)));
        assert!(cloud_tgt_is_fresh(Duration::from_secs(2 * 60 * 60)));
    }

    #[test]
    fn ticket_remaining_validity_is_zero_once_expired() {
        use std::time::{Duration, SystemTime};

        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
        assert_eq!(
            ticket_remaining_validity(4_600, now),
            Some(Duration::from_secs(3_600))
        );
        assert_eq!(ticket_remaining_validity(500, now), Some(Duration::ZERO));
    }

    #[test]
    fn sspr_hello_fallback_is_local_only() {
        let error = MsalError::AcquireTokenFailed(ErrorResponse {
            error: "invalid_grant".to_string(),
            error_description: "SSPR registration required".to_string(),
            suberror: None,
            error_codes: vec![PASSWORD_RESET_REGISTRATION_REQUIRED],
        });

        assert!(should_use_sspr_hello_fallback(&error, false));
        assert!(!should_use_sspr_hello_fallback(&error, true));
        assert!(!should_use_sspr_hello_fallback(
            &MsalError::RequestFailed("network down".to_string()),
            false
        ));
    }

    #[test]
    fn unavailable_mfa_method_error_requires_exact_requested_method() {
        assert!(is_unavailable_mfa_method_error(
            "Requested MFA method 'FidoKey' not available. Available methods: PhoneAppOTP",
            "FidoKey"
        ));

        assert!(!is_unavailable_mfa_method_error(
            "Requested MFA method 'PhoneAppOTP' not available. Available methods: FidoKey",
            "FidoKey"
        ));
        assert!(!is_unavailable_mfa_method_error(
            "Stored MFA method 'FidoKey' is not available. Available methods: PhoneAppOTP",
            "FidoKey"
        ));
    }

    fn mfa_flow_with_method(method_id: &str) -> MFAAuthContinue {
        MFAAuthContinue {
            mfa_methods: vec![method_id.to_string()],
            mfa_method_details: vec![MfaMethodInfo {
                auth_method_id: method_id.to_string(),
                display: method_id.to_string(),
                is_default: true,
            }],
            ..Default::default()
        }
    }

    #[test]
    fn passwordless_mfa_response_dispatches_by_default_method() {
        for method in ["AccessPass", "FidoKey", "PhoneAppNotification"] {
            let mut flow = mfa_flow_with_method(method);
            flow.msg = "Enter Temporary Access Pass".to_string();
            flow.polling_interval = Some(7000);
            if method == "FidoKey" {
                flow.fido_challenge = Some("challenge".to_string());
                flow.fido_allow_list = Some(vec!["credential".to_string()]);
                flow.has_physical_security_key = true;
                flow.has_cross_device_passkey = true;
            }
            let (request, handler) = super::passwordless_mfa_response(flow).unwrap();
            match (method, request) {
                (
                    "AccessPass",
                    AuthRequest::Input {
                        enrollment,
                        msg,
                        echo_on,
                    },
                ) => {
                    assert!(enrollment.is_none());
                    assert_eq!(msg, "Enter Temporary Access Pass");
                    assert!(!echo_on);
                }
                (
                    "FidoKey",
                    AuthRequest::Fido {
                        fido_challenge,
                        fido_allow_list,
                        has_physical_security_key,
                        has_cross_device,
                    },
                ) => {
                    assert_eq!(fido_challenge, "challenge");
                    assert_eq!(fido_allow_list, vec!["credential".to_string()]);
                    assert!(has_physical_security_key);
                    assert!(has_cross_device);
                }
                (
                    "PhoneAppNotification",
                    AuthRequest::MFAPoll {
                        enrollment,
                        msg,
                        polling_interval,
                        show_push_hint,
                    },
                ) => {
                    assert!(enrollment.is_none());
                    assert_eq!(msg, "Enter Temporary Access Pass");
                    assert_eq!(polling_interval, 7);
                    assert!(show_push_hint);
                }
                _ => panic!("incorrect passwordless response for {method}"),
            }
            match handler {
                AuthCredHandler::MFA {
                    flow,
                    password,
                    extra_data,
                    reauth_hello_pin,
                } => {
                    assert_eq!(
                        flow.get_default_mfa_method_details()
                            .unwrap()
                            .auth_method_id,
                        method
                    );
                    assert!(password.is_none());
                    assert!(extra_data.is_none());
                    assert!(reauth_hello_pin.is_none());
                }
                _ => panic!("passwordless response must retain its MFA handler"),
            }
        }
    }

    #[test]
    fn reauth_mfa_dispatches_and_retains_pin() {
        for method in [
            "AccessPass",
            "PhoneAppOTP",
            "PhoneAppNotification",
            "FidoKey",
        ] {
            let mut flow = mfa_flow_with_method(method);
            flow.msg = "enter code".to_string();
            if method == "FidoKey" {
                flow.fido_challenge = Some("challenge".to_string());
                flow.fido_allow_list = Some(vec!["credential".to_string()]);
            }
            let (request, handler) =
                super::reauth_mfa_response(flow, Zeroizing::new("123456".to_string())).unwrap();
            match method {
                "AccessPass" | "PhoneAppOTP" => {
                    assert!(matches!(request, AuthRequest::Input { .. }))
                }
                "PhoneAppNotification" => assert!(matches!(request, AuthRequest::MFAPoll { .. })),
                "FidoKey" => assert!(matches!(request, AuthRequest::Fido { .. })),
                _ => unreachable!(),
            }
            match handler {
                AuthCredHandler::MFA {
                    reauth_hello_pin: Some(pin),
                    ..
                } => assert_eq!(pin.as_str(), "123456"),
                _ => panic!("reauthentication PIN not retained"),
            }
        }
    }

    #[test]
    fn password_change_retains_hello_pin_when_reauthenticating() {
        let handler = super::password_change_handler(
            "old-password".to_string(),
            Some(Zeroizing::new("123456".to_string())),
        );
        match handler {
            AuthCredHandler::ReauthChangePassword {
                old_cred,
                reauth_hello_pin,
            } => {
                assert_eq!(old_cred, "old-password");
                assert_eq!(reauth_hello_pin.as_str(), "123456");
            }
            _ => panic!("reauthentication PIN not retained"),
        }
        assert!(matches!(
            super::password_change_handler("old".to_string(), None),
            AuthCredHandler::ChangePassword { .. }
        ));
    }

    #[test]
    fn fido_unavailable_keeps_reauth_pin_for_password_fallback() {
        let handler = super::fido_unavailable_handler(Some(Zeroizing::new("123456".to_string())));
        match handler {
            AuthCredHandler::ReauthPassword { reauth_hello_pin } => {
                assert_eq!(reauth_hello_pin.as_str(), "123456")
            }
            _ => panic!("reauthentication PIN not retained"),
        }
        assert!(matches!(
            super::fido_unavailable_handler(None),
            AuthCredHandler::None
        ));
    }

    #[test]
    fn passwordless_mfa_response_rejects_incomplete_fido() {
        for missing_challenge in [true, false] {
            let mut flow = mfa_flow_with_method("FidoKey");
            if missing_challenge {
                flow.fido_allow_list = Some(vec!["credential".to_string()]);
            } else {
                flow.fido_challenge = Some("challenge".to_string());
            }
            assert!(matches!(
                super::passwordless_mfa_response(flow),
                Err(super::IdpError::BadRequest)
            ));
        }
    }

    #[test]
    fn mfa_flow_uses_push_hint_only_for_push_methods() {
        assert!(mfa_flow_uses_push_hint(&mfa_flow_with_method(
            "PhoneAppNotification"
        )));
        assert!(mfa_flow_uses_push_hint(&mfa_flow_with_method(
            "CompanionAppsNotification"
        )));
        assert!(!mfa_flow_uses_push_hint(&mfa_flow_with_method(
            "PhoneAppOTP"
        )));
        assert!(!mfa_flow_uses_push_hint(&mfa_flow_with_method("OneWaySMS")));
        assert!(!mfa_flow_uses_push_hint(&MFAAuthContinue::default()));
    }

    #[test]
    fn enrollment_device_cap_uses_a_safe_specific_message() {
        let response = r#"{"code":"invalid_request","subcode":"error_directory_quota_exceeded","message":"User 'private-id' is not eligible to enroll a device of type 'Linux'. Reason 'DeviceCapReached'."}"#;
        let result = enrollment_error_to_user_message(&MsalError::GeneralFailure(response.into()));
        assert_eq!(result, crate::i18n::tr("Your account has reached the Microsoft Entra device registration limit. Contact your administrator."));
        assert!(!result.contains("private-id"));
    }

    #[test]
    fn other_enrollment_errors_keep_the_generic_message() {
        let generic = crate::i18n::tr("Failed to join domain. Please contact your administrator.");
        for error in [
            MsalError::GeneralFailure("Reason 'DeviceCapNotReached'".into()),
            MsalError::GeneralFailure("unrelated DeviceCapReached detail".into()),
            MsalError::RequestFailed("Reason 'DeviceCapReached'".into()),
            MsalError::TPMFail("hardware error".into()),
        ] {
            assert_eq!(enrollment_error_to_user_message(&error), generic);
        }
    }

    #[test]
    fn enrollment_mfa_classifier_matches_strong_auth_demands() {
        for code in [50072, 50074, 50076] {
            assert!(is_mfa_required_for_enrollment(
                &MsalError::AcquireTokenFailed(ErrorResponse {
                    error: "invalid_grant".to_string(),
                    error_description: format!("AADSTS{code}: MFA required"),
                    suberror: None,
                    error_codes: vec![code],
                })
            ));
            assert!(is_mfa_required_for_enrollment(&MsalError::AADSTSError(
                AADSTSError::new(code, None)
            )));
        }

        assert!(is_mfa_required_for_enrollment(&MsalError::MFARequired));
    }

    #[test]
    fn enrollment_mfa_classifier_ignores_unrelated_errors() {
        assert!(!is_mfa_required_for_enrollment(
            &MsalError::AcquireTokenFailed(ErrorResponse {
                error: "invalid_grant".to_string(),
                error_description: "device auth failed".to_string(),
                suberror: None,
                error_codes: vec![DEVICE_AUTH_FAIL],
            })
        ));
        assert!(!is_mfa_required_for_enrollment(
            &MsalError::AcquireTokenFailed(ErrorResponse {
                error: "invalid_grant".to_string(),
                error_description: "consent required".to_string(),
                suberror: None,
                error_codes: vec![CONSENT_REQUIRED],
            })
        ));
        assert!(!is_mfa_required_for_enrollment(&MsalError::RequestFailed(
            "network down".to_string()
        )));
    }

    fn token_mfa_demands() -> Vec<MsalError> {
        let mut demands = vec![MsalError::MFARequired];
        for code in [50072, 50074, 50076] {
            demands.push(MsalError::AADSTSError(AADSTSError::new(code, None)));
            demands.push(MsalError::AcquireTokenFailed(ErrorResponse {
                error: "invalid_grant".to_string(),
                error_description: "MFA required".to_string(),
                suberror: None,
                error_codes: vec![code],
            }));
        }
        demands
    }

    #[test]
    fn token_mfa_demand_escapes_password_only_before_success() {
        for demand in token_mfa_demands() {
            let mut reached_success = false;
            let escaped = 'password_only: {
                let _: Result<(), MsalError> = on_token_mfa_required!(Err(demand), {
                    break 'password_only true;
                });
                reached_success = true;
                false
            };
            assert!(escaped);
            assert!(!reached_success);
        }
    }

    #[test]
    fn token_mfa_callback_preserves_success_and_unrelated_errors() {
        let token = on_token_mfa_required!(Ok::<_, MsalError>("token"), {
            panic!("Successful token must not trigger MFA");
        });
        assert!(matches!(token, Ok("token")));

        let mut errors = vec![
            MsalError::RequestFailed("network down".to_string()),
            MsalError::ChangePassword,
            MsalError::AADSTSError(AADSTSError::new(50126, None)),
            MsalError::AADSTSError(AADSTSError::new(53003, None)),
        ];
        for codes in [
            vec![],
            vec![50126],
            vec![53003],
            vec![DEVICE_AUTH_FAIL],
            vec![CONSENT_REQUIRED],
            vec![50076, DEVICE_AUTH_FAIL],
            vec![50076, 53003],
        ] {
            errors.push(MsalError::AcquireTokenFailed(ErrorResponse {
                error: "invalid_grant".to_string(),
                error_description: "authentication failed".to_string(),
                suberror: None,
                error_codes: codes,
            }));
        }
        for error in errors {
            let expected = format!("{error:?}");
            let result: Result<(), MsalError> = on_token_mfa_required!(Err(error), {
                panic!("Unrelated failure must not trigger MFA");
            });
            assert_eq!(format!("{:?}", result.unwrap_err()), expected);
        }
    }

    #[test]
    fn token_mfa_demand_after_transition_remains_an_error() {
        let mut transitions = 0;
        'password_only: {
            let _: Result<(), MsalError> = on_token_mfa_required!(Err(MsalError::MFARequired), {
                transitions += 1;
                break 'password_only;
            });
            panic!("Password-only authentication must not complete");
        }

        // MFA completion uses the default, empty callback. The same demand on
        // its refresh (or a retry) must reach denial rather than restart MFA.
        for demand in token_mfa_demands() {
            let expected = format!("{demand:?}");
            let result: Result<(), MsalError> = on_token_mfa_required!(Err(demand), {});
            let error = result.unwrap_err();
            assert!(is_mfa_required_for_token(&error));
            assert_eq!(format!("{error:?}"), expected);
        }
        assert_eq!(transitions, 1);
    }

    #[test]
    fn client_request_loop_matches_structured_entra_errors() {
        for code in [50196, 135010, 50034] {
            let error = MsalError::AcquireTokenFailed(ErrorResponse {
                error: "invalid_grant".to_string(),
                error_description: String::new(),
                suberror: None,
                error_codes: vec![code],
            });
            assert_eq!(super::is_client_request_loop(&error), code == 50196);
            assert_eq!(
                super::is_client_request_loop(&MsalError::AADSTSError(AADSTSError::new(
                    code, None
                ))),
                code == 50196
            );
        }
        assert!(!super::is_client_request_loop(&MsalError::RequestFailed(
            "network down".to_string()
        )));
    }

    #[test]
    fn device_removed_classifier_matches_device_removal_codes() {
        assert!(is_device_removed_error(&[135011]));
        assert!(is_device_removed_error(&[DEVICE_AUTH_FAIL]));
        assert!(is_device_removed_error(&[50034, DEVICE_AUTH_FAIL]));
    }

    #[test]
    fn device_removed_classifier_ignores_ordinary_auth_failures() {
        assert!(!is_device_removed_error(&[]));
        assert!(!is_device_removed_error(&[CONSENT_REQUIRED]));
        assert!(!is_device_removed_error(&[
            PASSWORD_RESET_REGISTRATION_REQUIRED
        ]));
    }

    #[test]
    fn cached_prt_selection_skips_expired_prt() {
        let prt = SealedData::SoftV1 {
            data: Zeroizing::new(vec![1]),
            tag: [1; 16],
            iv: [1; 16],
        };
        assert!(matches!(
            unexpired_prt_entry(prt.clone(), false),
            Some(RefreshCacheEntry::Prt(_))
        ));
        assert!(unexpired_prt_entry(prt, true).is_none());
    }

    #[test]
    fn password_change_required_sets_change_password_handler() {
        let mut cred_handler = AuthCredHandler::None;

        let (result, action) = password_change_required(&mut cred_handler, "old-password".into());

        match cred_handler {
            AuthCredHandler::ChangePassword { old_cred } => {
                assert_eq!(old_cred, "old-password");
            }
            other => panic!("unexpected credential handler: {other:?}"),
        }

        match result {
            AuthResult::Next(AuthRequest::ChangePassword { msg }) => {
                assert!(msg.contains("Update your password"));
                assert!(msg.contains("password has expired"));
            }
            _ => panic!("expected password change request"),
        }

        match action {
            AuthCacheAction::None => {}
            AuthCacheAction::PasswordHashUpdate { .. } => {
                panic!("password change prompt must not update auth cache")
            }
        }
    }
}
