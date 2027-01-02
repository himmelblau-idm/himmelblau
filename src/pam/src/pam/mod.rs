/*
   MIT License

   Copyright (c) 2015 TOZNY
   Copyright (c) 2020 William Brown <william@blackhats.net.au>
   Copyright (c) 2024 David Mulder <dmulder@samba.org>

   Permission is hereby granted, free of charge, to any person obtaining a copy
   of this software and associated documentation files (the "Software"), to deal
   in the Software without restriction, including without limitation the rights
   to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
   copies of the Software, and to permit persons to whom the Software is
   furnished to do so, subject to the following conditions:

   The above copyright notice and this permission notice shall be included in all
   copies or substantial portions of the Software.

   THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
   IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
   FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
   AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
   LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
   OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
   SOFTWARE.
*/
//! Interface to the pluggable authentication module framework (PAM).
//!
//! The goal of this library is to provide a type-safe API that can be used to
//! interact with PAM.  The library is incomplete - currently it supports
//! a subset of functions for use in a pam authentication module.  A pam module
//! is a shared library that is invoked to authenticate a user, or to perform
//! other functions.
//!
//! For general information on writing pam modules, see
//! [The Linux-PAM Module Writers' Guide][module-guide]
//!
//! [module-guide]: http://www.linux-pam.org/Linux-PAM-html/Linux-PAM_MWG.html
//!
//! A typical authentication module will define an external function called
//! `pam_sm_authenticate()`, which will use functions in this library to
//! interrogate the program that requested authentication for more information,
//! and to render a result.  For a working example that uses this library, see
//! [toznyauth-pam][].
//!
//! [toznyauth-pam]: https://github.com/tozny/toznyauth-pam
//!
//! Note that constants that are normally read from pam header files are
//! hard-coded in the `constants` module.  The values there are taken from
//! a Linux system.  That means that it might take some work to get this library
//! to work on other platforms.

pub mod constants;
pub mod conv;
pub mod items;
#[doc(hidden)]
pub mod macros;
pub mod module;

use std::convert::TryFrom;
use std::ffi::{CStr, CString};
use std::io;

use himmelblau::error::MsalError;
use himmelblau::{AuthOption, PublicClientApplication};
use himmelblau_unix_common::auth_handle_mfa_resp;
use himmelblau_unix_common::client_sync::{should_skip_daemon_call, DaemonClientBlocking};
use himmelblau_unix_common::config::{split_username, HimmelblauConfig};
use himmelblau_unix_common::constants::BROKER_APP_ID;
use himmelblau_unix_common::constants::DEFAULT_CONFIG_PATH;
use himmelblau_unix_common::hello_pin_complexity::is_simple_pin;
use himmelblau_unix_common::i18n::{self, tr, tr_fmt};
use himmelblau_unix_common::idprovider::openidconnect::{
    mfa_from_oidc_device, OidcApplication, OidcTokenResponseExt,
};
use himmelblau_unix_common::unix_proto::{ClientRequest, ClientResponse};
use himmelblau_unix_common::user_map::UserMap;
use std::thread::sleep;

use crate::pam::constants::*;
use crate::pam::conv::PamConv;
use crate::pam::items::{PamAuthTok, PamUser};
use crate::pam::module::{PamHandle, PamHooks};
use crate::pam_hooks;
use constants::PamResultCode;

use tracing::instrument;
use tracing::{debug, error};
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::fmt;
use tracing_subscriber::prelude::*;

use std::thread;
use std::time::Duration;

use himmelblau_unix_common::auth::{
    authenticate_with_client, fido_auth, wait_for_daemon_client, MessagePrinter,
};
use himmelblau_unix_common::config::is_local_account;
use himmelblau_unix_common::pam::Options;
use std::sync::{Arc, Mutex};
use tokio::runtime::Runtime;

pub fn get_cfg() -> Result<HimmelblauConfig, PamResultCode> {
    HimmelblauConfig::new(Some(DEFAULT_CONFIG_PATH)).map_err(|_| PamResultCode::PAM_SERVICE_ERR)
}

/// Checks if the given host string represents a loopback address.
///
/// Handles various loopback representations:
/// - "localhost" (case-insensitive)
/// - IPv4 loopback: "127.0.0.1" and the entire 127.0.0.0/8 range
/// - IPv6 loopback: "::1"
/// - IPv6 with brackets: "[::1]"
/// - IPv6 with zone identifiers: "::1%lo", "::1%eth0", "[::1%lo]"
fn is_loopback_address(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }

    // Check for "localhost" (case-insensitive)
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }

    // Remove brackets if present (for IPv6 bracket notation)
    let host = host.trim_start_matches('[').trim_end_matches(']');

    // Remove zone identifier if present (e.g., "::1%lo" -> "::1")
    let host = match host.find('%') {
        Some(idx) => &host[..idx],
        None => host,
    };

    // Try to parse as an IP address
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ipv4)) => ipv4.is_loopback(),
        Ok(std::net::IpAddr::V6(ipv6)) => ipv6.is_loopback(),
        Err(_) => false,
    }
}

fn install_subscriber(debug: bool) {
    let fmt_layer = fmt::layer().with_target(false);

    let filter_layer = if debug {
        LevelFilter::DEBUG
    } else {
        LevelFilter::ERROR
    };

    let _ = tracing_subscriber::registry()
        .with(filter_layer)
        .with(fmt_layer)
        .try_init();
}

pub struct PamKanidm;

pam_hooks!(PamKanidm);

pub struct PamConvMessagePrinter {
    conv: Arc<Mutex<PamConv>>,
    seat: Option<String>,
}

impl PamConvMessagePrinter {
    pub fn new(conv: Arc<Mutex<PamConv>>) -> Self {
        Self { conv, seat: None }
    }
}

impl MessagePrinter for PamConvMessagePrinter {
    fn gdm_seat(&self) -> Option<&str> {
        self.seat.as_deref()
    }

    fn supports_gdm_browser(&self) -> bool {
        true
    }

    fn print_text(&self, msg: &str) {
        if let Ok(conv) = self.conv.lock() {
            if let Err(e) = conv.send(PAM_TEXT_INFO, msg) {
                error!(?e, "Message prompt failed");
            }
        }
    }

    fn print_error(&self, msg: &str) {
        if let Ok(conv) = self.conv.lock() {
            if let Err(e) = conv.send(PAM_ERROR_MSG, msg) {
                error!(?e, "Message prompt failed");
            }
        }
    }

    fn prompt_echo_on(&self, prompt: &str) -> Option<String> {
        self.conv.lock().ok().and_then(|conv| {
            conv.send(PAM_PROMPT_ECHO_ON, prompt)
                .map_err(|e| error!("PAM conversation failed: {:?}", e))
                .ok()
                .flatten()
        })
    }

    fn prompt_echo_off(&self, prompt: &str) -> Option<String> {
        self.conv.lock().ok().and_then(|conv| {
            conv.send(PAM_PROMPT_ECHO_OFF, prompt)
                .map_err(|e| error!("PAM conversation failed: {:?}", e))
                .ok()
                .flatten()
        })
    }
}

pub struct KeyringCaptureMessagePrinter {
    inner: Arc<dyn MessagePrinter>,
    captured: Arc<Mutex<Option<String>>>,
}

impl KeyringCaptureMessagePrinter {
    pub fn new(inner: Arc<dyn MessagePrinter>, captured: Arc<Mutex<Option<String>>>) -> Self {
        Self { inner, captured }
    }
}

impl MessagePrinter for KeyringCaptureMessagePrinter {
    fn gdm_seat(&self) -> Option<&str> {
        self.inner.gdm_seat()
    }

    fn supports_gdm_browser(&self) -> bool {
        self.inner.supports_gdm_browser()
    }

    fn print_text(&self, msg: &str) {
        self.inner.print_text(msg);
    }

    fn print_error(&self, msg: &str) {
        self.inner.print_error(msg);
    }

    fn prompt_echo_on(&self, prompt: &str) -> Option<String> {
        self.inner.prompt_echo_on(prompt)
    }

    fn prompt_echo_off(&self, prompt: &str) -> Option<String> {
        self.inner.prompt_echo_off(prompt)
    }

    fn prompt_keyring_secret(&self, prompt: &str) -> Option<String> {
        let result = self.inner.prompt_keyring_secret(prompt);
        if let Some(ref secret) = result {
            if let Ok(mut captured) = self.captured.lock() {
                *captured = Some(secret.clone());
            }
        }
        result
    }
}

/// Whether `service` is listed in `canonicalize_user_services`. Entries are
/// matched as substrings, like the other PAM service lists in himmelblau.conf.
fn service_canonicalizes_user(services: &[String], service: &str) -> bool {
    services
        .iter()
        .any(|entry| !entry.is_empty() && service.contains(entry.as_str()))
}

/// Initial size of the buffer passed to getpwnam_r(), and the size beyond which
/// it is no longer doubled when the entry does not fit (ERANGE).
const PASSWD_BUFFER_SIZE: usize = 16 * 1024;
const PASSWD_BUFFER_MAX_SIZE: usize = 1024 * 1024;

/// Look up `name` in the system name service, returning the account name and
/// UID of the entry, `Ok(None)` if there is no such entry, or the error that
/// prevented the lookup.
fn nss_user_by_name(name: &str) -> io::Result<Option<(String, libc::uid_t)>> {
    let c_name =
        CString::new(name).map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
    let mut buffer = vec![0_u8; PASSWD_BUFFER_SIZE];

    loop {
        let mut pwd = std::mem::MaybeUninit::<libc::passwd>::uninit();
        let mut result = std::ptr::null_mut();
        let rc = unsafe {
            libc::getpwnam_r(
                c_name.as_ptr(),
                pwd.as_mut_ptr(),
                buffer.as_mut_ptr().cast::<libc::c_char>(),
                buffer.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE && buffer.len() < PASSWD_BUFFER_MAX_SIZE {
            buffer.resize(buffer.len() * 2, 0);
            continue;
        }
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        if result.is_null() {
            return Ok(None);
        }

        let pwd = unsafe { pwd.assume_init() };
        if pwd.pw_name.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "passwd entry without a name",
            ));
        }
        let pw_name = unsafe { CStr::from_ptr(pwd.pw_name) }
            .to_str()
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        return Ok(Some((pw_name.to_string(), pwd.pw_uid)));
    }
}

/// Return the canonical account name to store in PAM_USER for `login_name`, or
/// `None` to leave PAM_USER unchanged. The canonical name is the one the name
/// service returns for `login_name`. It is only used when the name service
/// maps it back to itself and to the same UID, so that an alias can never be
/// replaced by the name of a different account. Lookup failures are logged and
/// leave PAM_USER unchanged.
fn canonical_user_name(
    login_name: &str,
    lookup: impl Fn(&str) -> io::Result<Option<(String, libc::uid_t)>>,
) -> Option<String> {
    let (canonical, uid) = match lookup(login_name) {
        Ok(Some(entry)) => entry,
        Ok(None) => {
            debug!(
                %login_name,
                "No name service entry for the authenticated user, PAM_USER left unchanged"
            );
            return None;
        }
        Err(err) => {
            error!(
                ?err,
                %login_name,
                "Failed to look up the authenticated user, PAM_USER left unchanged"
            );
            return None;
        }
    };
    if canonical == login_name {
        return None;
    }

    match lookup(&canonical) {
        Ok(Some((name, canonical_uid))) if name == canonical && canonical_uid == uid => {
            Some(canonical)
        }
        Ok(resolved) => {
            error!(
                %login_name,
                %canonical,
                ?resolved,
                "Canonical account name does not resolve to the same account, PAM_USER left unchanged"
            );
            None
        }
        Err(err) => {
            error!(
                ?err,
                %login_name,
                %canonical,
                "Failed to look up the canonical account name, PAM_USER left unchanged"
            );
            None
        }
    }
}

/// Return the canonical account name for `login_name`, as `canonical_user_name`
/// does, but only when mapping it to a UPN selects `authenticated_account_id`.
/// NSS proves that both names have the same UID, not that the later PAM
/// phases, which map PAM_USER again, select the account that authenticated.
/// The local name keeps its spelling; only the mapped UPNs are compared.
fn canonical_user_name_for_account(
    login_name: &str,
    authenticated_account_id: &str,
    lookup: impl Fn(&str) -> io::Result<Option<(String, libc::uid_t)>>,
    map_name: impl Fn(&str) -> Option<String>,
) -> Option<String> {
    let canonical = canonical_user_name(login_name, lookup)?;
    match map_name(&canonical) {
        // ASCII case equivalence is accepted by Entra, generic OIDC and native
        // Okta. Do not fold Unix names or assume Unicode equivalence for Okta.
        Some(account_id) if account_id.eq_ignore_ascii_case(authenticated_account_id) => {
            Some(canonical)
        }
        _ => {
            error!(
                %login_name,
                %canonical,
                "Canonical account name does not map to the authenticated account, PAM_USER left unchanged"
            );
            None
        }
    }
}

/// Replace PAM_USER with the canonical account name, so that applications that
/// read it back after authentication, such as GDM, see the account name rather
/// than the alias entered at the login prompt.
fn canonicalize_pam_user(
    pamh: &PamHandle,
    login_name: &str,
    account_id: &str,
    cfg: &HimmelblauConfig,
    user_map: &UserMap,
) {
    if let Some(canonical) =
        canonical_user_name_for_account(login_name, account_id, nss_user_by_name, |name| {
            user_map
                .get_upn_from_local(name)
                .or_else(|| cfg.map_name_to_upn(name))
        })
    {
        match pamh.set_item_str::<PamUser>(&canonical) {
            Ok(()) => debug!(%login_name, %canonical, "Set PAM_USER to the canonical account name"),
            Err(err) => error!(?err, %login_name, %canonical, "Failed to set PAM_USER"),
        }
    }
}

// When our profile is first, pam-auth-update selects pam_unix's non-initial
// password rule. It requires an existing token, even when we ignore the user.
fn local_password_result(
    flags: PamFlag,
    prepare: bool,
    collect: impl FnOnce() -> Result<(), PamResultCode>,
) -> PamResultCode {
    if prepare && flags & PAM_UPDATE_AUTHTOK != 0 && flags & PAM_PRELIM_CHECK == 0 {
        if let Err(err) = collect() {
            return err;
        }
    }
    PamResultCode::PAM_IGNORE
}

/// The daemon's answer for a user it does not know, which is what a local
/// /etc/passwd account without a user map entry is.
fn unknown_user_code(opts: &Options) -> PamResultCode {
    if opts.ignore_unknown_user {
        PamResultCode::PAM_IGNORE
    } else {
        PamResultCode::PAM_USER_UNKNOWN
    }
}

impl PamHooks for PamKanidm {
    #[instrument(skip(pamh, args, _flags))]
    fn acct_mgmt(pamh: &PamHandle, args: Vec<&CStr>, _flags: PamFlag) -> PamResultCode {
        if should_skip_daemon_call() {
            return PamResultCode::PAM_IGNORE;
        }
        let opts = match Options::try_from(&args) {
            Ok(o) => o,
            Err(_) => return PamResultCode::PAM_SERVICE_ERR,
        };

        install_subscriber(opts.debug);

        let tty = pamh.get_tty();
        let rhost = pamh.get_rhost();

        debug!(?args, ?opts, ?tty, ?rhost, "acct_mgmt");

        let account_id = match pamh.get_user(None) {
            Ok(aid) => aid,
            Err(e) => {
                error!(err = ?e, "get_user");
                return PamResultCode::PAM_SERVICE_ERR;
            }
        };

        let cfg = match get_cfg() {
            Ok(cfg) => cfg,
            Err(e) => return e,
        };
        let user_map = UserMap::new(&cfg.get_user_map_file());
        let account_id = match user_map.get_upn_from_local(&account_id) {
            Some(account_id) => account_id,
            None if is_local_account(&account_id) => return unknown_user_code(&opts),
            None => match cfg.map_nonlocal_name_to_upn(&account_id) {
                Some(upn) => upn,
                None => return PamResultCode::PAM_IGNORE,
            },
        };
        let req = ClientRequest::PamAccountAllowed(account_id);
        // PamResultCode::PAM_IGNORE

        let mut daemon_client = match DaemonClientBlocking::new(cfg.get_socket_path().as_str()) {
            Ok(dc) => dc,
            Err(e) => {
                debug!(err = ?e, "himmelblaud not available, ignoring");
                return PamResultCode::PAM_IGNORE;
            }
        };

        match daemon_client.call_and_wait(&req, cfg.get_unix_sock_timeout()) {
            Ok(r) => match r {
                ClientResponse::PamStatus(Some(true)) => {
                    debug!("PamResultCode::PAM_SUCCESS");
                    PamResultCode::PAM_SUCCESS
                }
                ClientResponse::PamStatus(Some(false)) => {
                    debug!("PamResultCode::PAM_AUTH_ERR");
                    PamResultCode::PAM_AUTH_ERR
                }
                ClientResponse::PamStatus(None) => {
                    if opts.ignore_unknown_user {
                        debug!("PamResultCode::PAM_IGNORE");
                        PamResultCode::PAM_IGNORE
                    } else {
                        debug!("PamResultCode::PAM_USER_UNKNOWN");
                        PamResultCode::PAM_USER_UNKNOWN
                    }
                }
                _ => {
                    // unexpected response.
                    error!(err = ?r, "PAM_IGNORE, unexpected resolver response");
                    PamResultCode::PAM_IGNORE
                }
            },
            Err(e) => {
                error!(err = ?e, "PamResultCode::PAM_IGNORE");
                PamResultCode::PAM_IGNORE
            }
        }
    }

    #[instrument(skip(pamh, args, _flags))]
    fn sm_authenticate(pamh: &PamHandle, args: Vec<&CStr>, _flags: PamFlag) -> PamResultCode {
        i18n::init();
        if should_skip_daemon_call() {
            return PamResultCode::PAM_IGNORE;
        }
        let opts = match Options::try_from(&args) {
            Ok(o) => o,
            Err(_) => return PamResultCode::PAM_SERVICE_ERR,
        };

        install_subscriber(opts.debug);

        // Gather all PAM context for service detection
        let pam_service = pamh.get_service();
        let pam_tty = pamh.get_tty();
        let pam_rhost = pamh.get_rhost();

        debug!(
            ?args,
            ?opts,
            ?pam_service,
            ?pam_tty,
            ?pam_rhost,
            "sm_authenticate PAM context"
        );

        // canonicalize_user_services is matched against PAM_SERVICE only, never
        // against the TTY fallback or the "remote:" prefix used below.
        let pam_service_name = pam_service.as_ref().ok().and_then(|svc| svc.clone());

        // Use PAM_SERVICE as the primary service identifier (most reliable).
        // This is the service name passed by the application to pam_start().
        let service = match pam_service {
            Ok(Some(svc)) => svc,
            _ => match pam_tty {
                // Fall back to TTY if service is not available
                Ok(Some(tty)) => tty,
                _ => "unknown".to_string(),
            },
        };

        // Check if this is a remote connection based on PAM_RHOST.
        // If rhost is set to a non-localhost value, treat as remote.
        let is_remote = match &pam_rhost {
            Ok(Some(rhost)) => !rhost.is_empty() && !is_loopback_address(rhost),
            _ => false,
        };

        // For remote connections, prefix the service with "remote:" to signal
        // to the daemon that this is a remote auth attempt.
        let service = if is_remote {
            format!("remote:{}", service)
        } else {
            service
        };

        let account_id = match pamh.get_user(None) {
            Ok(aid) => aid,
            Err(e) => {
                error!(err = ?e, "get_user");
                return PamResultCode::PAM_SERVICE_ERR;
            }
        };
        // The name as entered, before it is mapped to a UPN for the daemon.
        let login_name = account_id.clone();

        let cfg = match get_cfg() {
            Ok(cfg) => cfg,
            Err(e) => return e,
        };
        let canonicalize_user = pam_service_name.as_deref().is_some_and(|svc| {
            service_canonicalizes_user(&cfg.get_canonicalize_user_services(), svc)
        });
        let user_map = UserMap::new(&cfg.get_user_map_file());
        let account_id = match user_map.get_upn_from_local(&account_id) {
            Some(account_id) => account_id,
            None if is_local_account(&account_id) => return unknown_user_code(&opts),
            None => match cfg.map_nonlocal_name_to_upn(&account_id) {
                Some(upn) => upn,
                None => return PamResultCode::PAM_IGNORE,
            },
        };

        let authtok = match pamh.get_authtok() {
            Ok(Some(v)) => Some(v),
            Ok(None) => {
                if opts.try_unseal {
                    debug!("try_unseal: no authtok available, returning PAM_IGNORE");
                    return PamResultCode::PAM_IGNORE;
                }
                if opts.use_first_pass {
                    debug!("Don't have an authtok, returning PAM_AUTH_ERR");
                    return PamResultCode::PAM_AUTH_ERR;
                }
                None
            }
            Err(e) => {
                if opts.try_unseal {
                    debug!(err = ?e, "try_unseal: get_authtok failed, returning PAM_IGNORE");
                    return PamResultCode::PAM_IGNORE;
                }
                error!(err = ?e, "get_authtok");
                return e;
            }
        };

        // try_unseal: send a single fire-and-forget message to the daemon
        // and return PAM_IGNORE immediately. The unseal request is sent
        // asynchronously. This never waits for an answer, so callers like
        // polkit or short-lived helpers are unaffected.
        if opts.try_unseal {
            if let Some(authtok) = authtok {
                match DaemonClientBlocking::new(cfg.get_socket_path().as_str()) {
                    Ok(mut dc) => {
                        let req = ClientRequest::PamTryUnseal(account_id, authtok);
                        if let Err(e) = dc.call_and_forget(&req) {
                            debug!(err = ?e, "try_unseal: failed to send request");
                        }
                    }
                    Err(e) => {
                        debug!(err = ?e, "try_unseal: daemon not available");
                    }
                }
            }
            return PamResultCode::PAM_IGNORE;
        }

        let conv = match pamh.get_item::<PamConv>() {
            Ok(conv) => Arc::new(Mutex::new(conv.clone())),
            Err(err) => {
                error!(?err, "pam_conv");
                return err;
            }
        };

        let set_authtok = opts.set_authtok;
        let keyring_secret = Arc::new(Mutex::new(authtok.clone()));
        let base_printer: Arc<dyn MessagePrinter> = Arc::new(PamConvMessagePrinter {
            conv,
            seat: if service == "gdm-password" {
                pamh.gdm_seat()
            } else {
                None
            },
        });
        let daemon_client =
            match wait_for_daemon_client(cfg.get_socket_path().as_str(), &base_printer) {
                Ok(client) => client,
                Err(code) => return code,
            };
        let msg_printer: Arc<dyn MessagePrinter> = if set_authtok {
            Arc::new(KeyringCaptureMessagePrinter::new(
                base_printer.clone(),
                keyring_secret.clone(),
            ))
        } else {
            base_printer
        };

        // Authentication consumes cfg. Preserve the same mapping configuration for
        // the optional post-success identity check, not a freshly reloaded config.
        let canonicalize_cfg = canonicalize_user.then(|| cfg.clone());
        let result = authenticate_with_client(
            daemon_client,
            authtok,
            cfg,
            &account_id,
            &service,
            opts,
            msg_printer,
        );

        if set_authtok && result == PamResultCode::PAM_SUCCESS {
            if let Ok(Some(secret)) = keyring_secret.lock().map(|s| s.clone()) {
                if let Err(err) = pamh.set_item_str::<PamAuthTok>(&secret) {
                    error!(?err, "Failed to set PAM_AUTHTOK for keyring");
                } else {
                    debug!("Set PAM_AUTHTOK for keyring unlock");
                }
            } else {
                debug!("No keyring secret captured; PAM_AUTHTOK not set");
            }
        }

        if result == PamResultCode::PAM_SUCCESS {
            if let Some(cfg) = canonicalize_cfg {
                canonicalize_pam_user(pamh, &login_name, &account_id, &cfg, &user_map);
            }
        }

        result
    }

    #[instrument(skip(pamh, args, flags))]
    fn sm_chauthtok(pamh: &PamHandle, args: Vec<&CStr>, flags: PamFlag) -> PamResultCode {
        i18n::init();
        if should_skip_daemon_call() {
            return PamResultCode::PAM_IGNORE;
        }
        let opts = match Options::try_from(&args) {
            Ok(o) => o,
            Err(_) => return PamResultCode::PAM_SERVICE_ERR,
        };

        install_subscriber(opts.debug);

        debug!(?args, ?opts, "sm_chauthtok");

        let account_id = match pamh.get_user(None) {
            Ok(aid) => aid,
            Err(e) => {
                error!(err = ?e, "get_user");
                return PamResultCode::PAM_SERVICE_ERR;
            }
        };

        let cfg = match get_cfg() {
            Ok(cfg) => cfg,
            Err(e) => return e,
        };
        // An unmapped local user skips the daemon, but pam_unix may still
        // need the password token when this profile is first in the stack.
        let local_result = || {
            local_password_result(flags, opts.prepare_local_authtok, || {
                pamh.prepare_local_authtok()
            })
        };
        let user_map = UserMap::new(&cfg.get_user_map_file());
        let account_id = match user_map.get_upn_from_local(&account_id) {
            Some(account_id) => account_id,
            None if is_local_account(&account_id) => return local_result(),
            None => match cfg.map_nonlocal_name_to_upn(&account_id) {
                Some(upn) => upn,
                None => return PamResultCode::PAM_IGNORE,
            },
        };

        // Local user (no UPN): not a Himmelblau/Entra account. Return PAM_IGNORE
        // for BOTH PAM_PRELIM_CHECK and PAM_UPDATE_AUTHTOK so that pam_unix runs
        // in both phases. Previously PAM_PRELIM_CHECK returned PAM_SUCCESS
        // unconditionally, which with [success=end ...] skipped pam_unix's prelim
        // check and left it unable to handle the UPDATE_AUTHTOK phase.
        let (_, domain) = match split_username(&account_id) {
            Some(resp) => resp,
            None => return local_result(),
        };

        if flags & PAM_PRELIM_CHECK != 0 {
            return PamResultCode::PAM_SUCCESS;
        }

        if flags & PAM_UPDATE_AUTHTOK == 0 {
            // If this isn't a PAM_PRELIM_CHECK, and not a PAM_UPDATE_AUTHTOK,
            // what is it?
            return PamResultCode::PAM_SERVICE_ERR;
        }

        // Probe before prompting so an unavailable daemon leaves the PAM stack
        // free to try other modules. Drop the probe before any user interaction.
        match DaemonClientBlocking::new(cfg.get_socket_path().as_str()) {
            Ok(probe) => drop(probe),
            Err(e) => {
                debug!(err = ?e, "himmelblaud not available, ignoring");
                return PamResultCode::PAM_IGNORE;
            }
        }

        let conv = match pamh.get_item::<PamConv>() {
            Ok(conv) => conv,
            Err(err) => {
                error!(?err, "pam_conv");
                return err;
            }
        };
        match conv.send(
            PAM_TEXT_INFO,
            &tr("This command changes your local Hello PIN, NOT your Entra Id password."),
        ) {
            Ok(_) => {}
            Err(err) => {
                if opts.debug {
                    println!("Message prompt failed");
                }
                return err;
            }
        }

        let mut pin;
        loop {
            pin = match conv.send(PAM_PROMPT_ECHO_OFF, &(tr("New PIN:") + " ")) {
                Ok(password) => match password {
                    Some(cred) => {
                        if cred.len() < cfg.get_hello_pin_min_length() {
                            match conv.send(
                                PAM_TEXT_INFO,
                                &tr_fmt(
                                    "Chosen pin is too short! {length} chars required.",
                                    &[("length", cfg.get_hello_pin_min_length().to_string())],
                                ),
                            ) {
                                Ok(_) => {}
                                Err(err) => {
                                    if opts.debug {
                                        println!("Message prompt failed");
                                    }
                                    return err;
                                }
                            }
                            continue;
                        } else if is_simple_pin(&cred) {
                            match conv
                                .send(PAM_TEXT_INFO, &tr("PIN must not use repeating or predictable sequences. Avoid patterns like '111111', '123456', or '135791'."))
                            {
                                Ok(_) => {}
                                Err(err) => {
                                    if opts.debug {
                                        println!("Message prompt failed");
                                    }
                                    return err;
                                }
                            }
                            thread::sleep(Duration::from_secs(2));
                            continue;
                        }
                        cred
                    }
                    None => {
                        debug!("no pin");
                        return PamResultCode::PAM_CRED_INSUFFICIENT;
                    }
                },
                Err(err) => {
                    debug!("unable to get pin");
                    return err;
                }
            };

            let confirm = match conv.send(PAM_PROMPT_ECHO_OFF, &(tr("Confirm PIN:") + " ")) {
                Ok(password) => match password {
                    Some(cred) => cred,
                    None => {
                        debug!("no confirmation pin");
                        return PamResultCode::PAM_CRED_INSUFFICIENT;
                    }
                },
                Err(err) => {
                    debug!("unable to get confirmation pin");
                    return err;
                }
            };

            if pin == confirm {
                break;
            } else {
                match conv.send(PAM_TEXT_INFO, &tr("Inputs did not match. Try again.")) {
                    Ok(_) => {}
                    Err(err) => {
                        if opts.debug {
                            println!("Message prompt failed");
                        }
                        return err;
                    }
                }
            }
        }

        let rt = match Runtime::new() {
            Ok(rt) => rt,
            Err(e) => {
                error!("{:?}", e);
                return PamResultCode::PAM_AUTH_ERR;
            }
        };

        let tenant_id = match cfg.get_tenant_id(domain) {
            Some(tenant_id) => tenant_id,
            None => "common".to_string(),
        };
        let authority = format!("https://{}/{}", cfg.get_authority_host(domain), tenant_id);
        let ip_versions = cfg.get_ip_versions();
        let request_timeout = cfg.get_request_timeout();
        let app = match PublicClientApplication::new(
            BROKER_APP_ID,
            Some(&authority),
            Duration::from_secs(request_timeout),
            &ip_versions,
        ) {
            Ok(app) => app,
            Err(e) => {
                error!(err = ?e, "PublicClientApplication");
                return PamResultCode::PAM_AUTH_ERR;
            }
        };

        let oidc_client = cfg.get_oidc_issuer_url().is_some();
        let token = if !oidc_client {
            let mut auth_options = vec![AuthOption::Fido];
            if cfg.get_enable_passwordless() {
                auth_options.push(AuthOption::Passwordless);
            }
            let auth_init = match rt.block_on(async {
                app.check_user_exists(&account_id, None, &auth_options)
                    .await
            }) {
                Ok(auth_init) => auth_init,
                Err(e) => {
                    error!("{:?}", e);
                    return PamResultCode::PAM_AUTH_ERR;
                }
            };

            let password = if !auth_init.passwordless() {
                match conv.send(PAM_PROMPT_ECHO_OFF, &(tr("Entra Id Password:") + " ")) {
                    Ok(password) => match password {
                        Some(cred) => Some(cred),
                        None => {
                            debug!("no password");
                            return PamResultCode::PAM_CRED_INSUFFICIENT;
                        }
                    },
                    Err(err) => {
                        debug!("unable to get password");
                        return err;
                    }
                }
            } else {
                None
            };

            // Initiate MFA flow. If the server signals that a password is
            // required (PasswordRequired), prompt for the Entra Id password
            // and retry once — this happens when check_user_exists() reported
            // the account as passwordless but the MFA flow itself demands a
            // password (e.g. policy change or conditional access).
            let mut mfa_req = match rt.block_on(async {
                app.initiate_acquire_token_by_mfa_flow(
                    &account_id,
                    password.as_deref(),
                    vec![],
                    None,
                    &auth_options,
                    Some(auth_init),
                    cfg.get_mfa_method().as_deref(),
                )
                .await
            }) {
                Ok(mfa) => mfa,
                Err(MsalError::PasswordRequired) => {
                    // Server requires a password even though check_user_exists
                    // didn't indicate it. Prompt and retry without auth_init so
                    // the library starts a fresh MFA flow with the password.
                    let retry_password =
                        match conv.send(PAM_PROMPT_ECHO_OFF, &(tr("Entra Id Password:") + " ")) {
                            Ok(Some(cred)) => cred,
                            Ok(None) => {
                                debug!("no password provided");
                                return PamResultCode::PAM_CRED_INSUFFICIENT;
                            }
                            Err(err) => {
                                debug!("unable to get password");
                                return err;
                            }
                        };
                    match rt.block_on(async {
                        app.initiate_acquire_token_by_mfa_flow(
                            &account_id,
                            Some(retry_password.as_str()),
                            vec![],
                            None,
                            &auth_options,
                            None,
                            cfg.get_mfa_method().as_deref(),
                        )
                        .await
                    }) {
                        Ok(mfa) => mfa,
                        Err(e) => {
                            error!("{:?}", e);
                            return PamResultCode::PAM_AUTH_ERR;
                        }
                    }
                }
                Err(e) => {
                    error!("{:?}", e);
                    return PamResultCode::PAM_AUTH_ERR;
                }
            };

            auth_handle_mfa_resp!(
                mfa_req,
                // FIDO
                {
                    let conv = Arc::new(Mutex::new(conv.clone()));
                    let fido_challenge = match mfa_req.fido_challenge {
                        Some(ref fido_challenge) => fido_challenge.clone(),
                        None => {
                            debug!("no Fido challenge");
                            return PamResultCode::PAM_CRED_INSUFFICIENT;
                        }
                    };

                    let fido_allow_list = match mfa_req.fido_allow_list {
                        Some(ref fido_allow_list) => fido_allow_list.clone(),
                        None => {
                            debug!("no Fido allow list");
                            return PamResultCode::PAM_CRED_INSUFFICIENT;
                        }
                    };

                    let msg_printer = Arc::new(PamConvMessagePrinter::new(conv));
                    let authority_host = match cfg.get_authority_host_for_account(&account_id) {
                        Some(host) => host,
                        None => return PamResultCode::PAM_AUTH_ERR,
                    };
                    let fido_timeout_ms = cfg.get_fido_timeout().saturating_mul(1000);
                    let fido_prompt = cfg.get_fido_prompt();
                    let fido_presence_prompt = cfg.get_fido_presence_prompt();
                    let assertion = match fido_auth(
                        msg_printer.clone(),
                        fido_challenge,
                        fido_allow_list,
                        &authority_host,
                        fido_timeout_ms,
                        &fido_prompt,
                        &fido_presence_prompt,
                    ) {
                        Ok(assertion) => assertion,
                        Err(e) => {
                            msg_printer.print_text(&tr_fmt(
                                "{code}: {message}\nIf you are now prompted for a password from pam_unix, please disregard the prompt, go back and try again.",
                                &[
                                    ("code", format!("{:?}", e)),
                                    ("message", tr("Entra Id Fido authentication failed.")),
                                ],
                            ));
                            thread::sleep(Duration::from_secs(2));
                            // Abort the auth attempt, and don't continue executing the stack
                            return PamResultCode::PAM_ABORT;
                        }
                    };
                    match rt.block_on(async {
                        app.acquire_token_by_mfa_flow(
                            &account_id,
                            Some(&assertion),
                            None,
                            &mut mfa_req,
                        )
                        .await
                    }) {
                        Ok(token) => token,
                        Err(e) => {
                            error!("MFA FAIL: {:?}", e);
                            return PamResultCode::PAM_AUTH_ERR;
                        }
                    }
                },
                // PROMPT
                {
                    let input = match conv.send(
                        PAM_PROMPT_ECHO_OFF,
                        &i18n::translate_external_message(&mfa_req.msg),
                    ) {
                        Ok(password) => match password {
                            Some(cred) => cred,
                            None => {
                                debug!("no password");
                                return PamResultCode::PAM_CRED_INSUFFICIENT;
                            }
                        },
                        Err(err) => {
                            debug!("unable to get password");
                            return err;
                        }
                    };
                    match rt.block_on(async {
                        app.acquire_token_by_mfa_flow(&account_id, Some(&input), None, &mut mfa_req)
                            .await
                    }) {
                        Ok(token) => token,
                        Err(e) => {
                            error!("MFA FAIL: {:?}", e);
                            return PamResultCode::PAM_AUTH_ERR;
                        }
                    }
                },
                // POLL
                {
                    match conv.send(
                        PAM_TEXT_INFO,
                        &i18n::translate_external_message(&mfa_req.msg),
                    ) {
                        Ok(_) => {}
                        Err(err) => {
                            if opts.debug {
                                println!("Message prompt failed");
                            }
                            return err;
                        }
                    }
                    let mut poll_attempt = 1;
                    let polling_interval = mfa_req.polling_interval.unwrap_or(5000);
                    loop {
                        match rt.block_on(async {
                            app.acquire_token_by_mfa_flow(
                                &account_id,
                                None,
                                Some(poll_attempt),
                                &mut mfa_req,
                            )
                            .await
                        }) {
                            Ok(token) => break token,
                            Err(e) => match e {
                                MsalError::MFAPollContinue => {
                                    poll_attempt += 1;
                                    sleep(Duration::from_millis(polling_interval.into()));
                                    continue;
                                }
                                e => {
                                    error!("MFA FAIL: {:?}", e);
                                    return PamResultCode::PAM_AUTH_ERR;
                                }
                            },
                        }
                    }
                }
            )
        } else {
            let client = match rt.block_on(async { OidcApplication::with_init(&cfg, domain).await })
            {
                Ok(client) => client,
                Err(e) => {
                    error!(err = ?e, "OidcApplication::with_init");
                    return PamResultCode::PAM_AUTH_ERR;
                }
            };

            let flow = match rt.block_on(async { client.initiate_device_flow().await }) {
                Ok(token) => token,
                Err(e) => {
                    error!(err = ?e, "acquire_token_by_refresh_token_token_fetch");
                    return PamResultCode::PAM_AUTH_ERR;
                }
            };
            let (mfa_req, _) = match mfa_from_oidc_device(&flow.clone()) {
                Ok(mfa_req) => mfa_req,
                Err(e) => {
                    error!(err = ?e, "mfa_from_oidc_device");
                    return PamResultCode::PAM_AUTH_ERR;
                }
            };

            match conv.send(
                PAM_TEXT_INFO,
                &i18n::translate_external_message(&mfa_req.msg),
            ) {
                Ok(_) => {}
                Err(err) => {
                    if opts.debug {
                        println!("Message prompt failed");
                    }
                    return err;
                }
            }
            let polling_interval = mfa_req.polling_interval.unwrap_or(5000);
            loop {
                match rt.block_on(async { client.acquire_token_by_device_flow(&flow).await }) {
                    Ok(token) => {
                        let token = match token.into_unix_user_token() {
                            Ok(token) => token,
                            Err(e) => {
                                error!(err = ?e, "into_unix_user_token");
                                return PamResultCode::PAM_AUTH_ERR;
                            }
                        };
                        break token;
                    }
                    Err(e) => match e {
                        MsalError::MFAPollContinue => {
                            sleep(Duration::from_millis(polling_interval.into()));
                            continue;
                        }
                        e => {
                            error!("MFA FAIL: {:?}", e);
                            return PamResultCode::PAM_AUTH_ERR;
                        }
                    },
                }
            }
        };

        let req = ClientRequest::PamChangeAuthToken(
            account_id,
            match token.access_token.clone() {
                Some(access_token) => access_token,
                None => {
                    error!("Failed fetching access token for pin change");
                    return PamResultCode::PAM_AUTH_ERR;
                }
            },
            token.refresh_token.clone(),
            pin,
        );

        // PIN entry and token acquisition can outlast the daemon's first-request
        // deadline. Connect only when the request is ready to send.
        let mut daemon_client = match DaemonClientBlocking::new(cfg.get_socket_path().as_str()) {
            Ok(dc) => dc,
            Err(e) => {
                error!(err = ?e, "himmelblaud unavailable after PIN change prompts");
                return PamResultCode::PAM_AUTH_ERR;
            }
        };

        match daemon_client.call_and_wait(&req, cfg.get_unix_sock_timeout()) {
            Ok(ClientResponse::Ok) => {
                debug!("PamResultCode::PAM_SUCCESS");
                PamResultCode::PAM_SUCCESS
            }
            other => {
                debug!(err = ?other, "PamResultCode::PAM_AUTH_ERR");
                PamResultCode::PAM_AUTH_ERR
            }
        }
    }

    #[instrument(skip(_pamh, args, _flags))]
    fn sm_close_session(_pamh: &PamHandle, args: Vec<&CStr>, _flags: PamFlag) -> PamResultCode {
        if should_skip_daemon_call() {
            return PamResultCode::PAM_IGNORE;
        }
        let opts = match Options::try_from(&args) {
            Ok(o) => o,
            Err(_) => return PamResultCode::PAM_SERVICE_ERR,
        };

        install_subscriber(opts.debug);

        debug!(?args, ?opts, "sm_close_session");

        PamResultCode::PAM_SUCCESS
    }

    #[instrument(skip(pamh, args, _flags))]
    fn sm_open_session(pamh: &PamHandle, args: Vec<&CStr>, _flags: PamFlag) -> PamResultCode {
        if should_skip_daemon_call() {
            return PamResultCode::PAM_IGNORE;
        }
        let opts = match Options::try_from(&args) {
            Ok(o) => o,
            Err(_) => return PamResultCode::PAM_SERVICE_ERR,
        };

        install_subscriber(opts.debug);

        debug!(?args, ?opts, "sm_open_session");

        let account_id = match pamh.get_user(None) {
            Ok(aid) => aid,
            Err(err) => {
                error!(?err, "get_user");
                return PamResultCode::PAM_SERVICE_ERR;
            }
        };

        let cfg = match get_cfg() {
            Ok(cfg) => cfg,
            Err(e) => return e,
        };
        let user_map = UserMap::new(&cfg.get_user_map_file());
        let account_id = match user_map.get_upn_from_local(&account_id) {
            Some(account_id) => account_id,
            None if is_local_account(&account_id) => return PamResultCode::PAM_IGNORE,
            None => match cfg.map_nonlocal_name_to_upn(&account_id) {
                Some(upn) => upn,
                None => return PamResultCode::PAM_IGNORE,
            },
        };

        let req = ClientRequest::PamAccountBeginSession(account_id);

        let mut daemon_client = match DaemonClientBlocking::new(cfg.get_socket_path().as_str()) {
            Ok(dc) => dc,
            Err(e) => {
                debug!(err = ?e, "himmelblaud not available, ignoring");
                return PamResultCode::PAM_IGNORE;
            }
        };

        match daemon_client.call_and_wait(&req, cfg.get_unix_sock_timeout()) {
            Ok(ClientResponse::Ok) => {
                // println!("PAM_SUCCESS");
                PamResultCode::PAM_SUCCESS
            }
            other => {
                debug!(err = ?other, "PAM_IGNORE");
                PamResultCode::PAM_IGNORE
            }
        }
    }

    #[instrument(skip(_pamh, args, _flags))]
    fn sm_setcred(_pamh: &PamHandle, args: Vec<&CStr>, _flags: PamFlag) -> PamResultCode {
        if should_skip_daemon_call() {
            return PamResultCode::PAM_IGNORE;
        }
        let opts = match Options::try_from(&args) {
            Ok(o) => o,
            Err(_) => return PamResultCode::PAM_SERVICE_ERR,
        };

        install_subscriber(opts.debug);

        debug!(?args, ?opts, "sm_setcred");

        PamResultCode::PAM_SUCCESS
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn local_password_handoff_only_collects_on_opted_in_update() {
        let fail = || Err(PamResultCode::PAM_CONV_ERR);
        assert_eq!(
            local_password_result(PAM_PRELIM_CHECK, true, fail),
            PamResultCode::PAM_IGNORE
        );
        assert_eq!(
            local_password_result(PAM_UPDATE_AUTHTOK, false, fail),
            PamResultCode::PAM_IGNORE
        );
        assert_eq!(
            local_password_result(PAM_UPDATE_AUTHTOK, true, fail),
            PamResultCode::PAM_CONV_ERR
        );
        assert_eq!(
            local_password_result(PAM_UPDATE_AUTHTOK, true, || Ok(())),
            PamResultCode::PAM_IGNORE
        );
    }

    struct TestPrinter(Option<String>);

    impl MessagePrinter for TestPrinter {
        fn print_text(&self, _: &str) {}
        fn print_error(&self, _: &str) {}
        fn prompt_echo_on(&self, _: &str) -> Option<String> {
            None
        }
        fn prompt_echo_off(&self, _: &str) -> Option<String> {
            self.0.clone()
        }
    }

    #[test]
    fn keyring_capture_does_not_depend_on_prompt_language() {
        for prompt in ["Code NIP : ", "Passwort: ", "PIN: ", "Password: "] {
            let captured = Arc::new(Mutex::new(None));
            let printer = KeyringCaptureMessagePrinter::new(
                Arc::new(TestPrinter(Some("test-secret".into()))),
                captured.clone(),
            );
            assert_eq!(
                printer.prompt_keyring_secret(prompt).as_deref(),
                Some("test-secret")
            );
            assert_eq!(captured.lock().unwrap().as_deref(), Some("test-secret"));
        }
    }

    #[test]
    fn ordinary_hidden_input_does_not_overwrite_keyring_secret() {
        let captured = Arc::new(Mutex::new(None));
        let printer = KeyringCaptureMessagePrinter::new(
            Arc::new(TestPrinter(Some("other-response".into()))),
            captured.clone(),
        );
        for prompt in [
            "Password: ",
            "Confirm PIN: ",
            "PIN bestätigen: ",
            "TOTP Code: ",
        ] {
            assert_eq!(
                printer.prompt_echo_off(prompt).as_deref(),
                Some("other-response")
            );
            assert_eq!(*captured.lock().unwrap(), None);
        }

        *captured.lock().unwrap() = Some("original-secret".into());
        assert_eq!(
            printer.prompt_echo_off("Code: ").as_deref(),
            Some("other-response")
        );
        assert_eq!(captured.lock().unwrap().as_deref(), Some("original-secret"));
    }

    #[test]
    fn cancelled_keyring_prompt_preserves_existing_secret() {
        let captured = Arc::new(Mutex::new(None));
        let printer =
            KeyringCaptureMessagePrinter::new(Arc::new(TestPrinter(None)), captured.clone());
        assert_eq!(printer.prompt_keyring_secret("Passwort: "), None);
        assert_eq!(*captured.lock().unwrap(), None);

        *captured.lock().unwrap() = Some("original-secret".into());
        assert_eq!(printer.prompt_keyring_secret("Code NIP : "), None);
        assert_eq!(captured.lock().unwrap().as_deref(), Some("original-secret"));
    }

    #[test]
    fn test_is_loopback_address_empty() {
        assert!(!is_loopback_address(""));
    }

    #[test]
    fn test_is_loopback_address_localhost() {
        assert!(is_loopback_address("localhost"));
        assert!(is_loopback_address("LOCALHOST"));
        assert!(is_loopback_address("LocalHost"));
    }

    #[test]
    fn test_is_loopback_address_ipv4() {
        assert!(is_loopback_address("127.0.0.1"));
        assert!(is_loopback_address("127.0.0.2"));
        assert!(is_loopback_address("127.255.255.255"));
        assert!(!is_loopback_address("192.168.1.1"));
        assert!(!is_loopback_address("10.0.0.1"));
    }

    #[test]
    fn test_is_loopback_address_ipv6() {
        assert!(is_loopback_address("::1"));
        assert!(!is_loopback_address("::2"));
        assert!(!is_loopback_address("fe80::1"));
        assert!(!is_loopback_address("2001:db8::1"));
    }

    #[test]
    fn test_is_loopback_address_ipv6_brackets() {
        assert!(is_loopback_address("[::1]"));
        assert!(!is_loopback_address("[::2]"));
        assert!(!is_loopback_address("[fe80::1]"));
    }

    #[test]
    fn test_is_loopback_address_ipv6_zone_identifier() {
        assert!(is_loopback_address("::1%lo"));
        assert!(is_loopback_address("::1%eth0"));
        assert!(is_loopback_address("[::1%lo]"));
        assert!(!is_loopback_address("fe80::1%eth0"));
    }

    #[test]
    fn test_is_loopback_address_non_ip() {
        assert!(!is_loopback_address("example.com"));
        assert!(!is_loopback_address("remotehost"));
        assert!(!is_loopback_address("192.168.1.invalid"));
    }

    #[test]
    fn test_service_canonicalizes_user() {
        let services = vec!["gdm-password".to_string()];
        assert!(service_canonicalizes_user(&services, "gdm-password"));
        assert!(!service_canonicalizes_user(&services, "sshd"));
        assert!(!service_canonicalizes_user(&services, "login"));

        // Entries are matched as substrings.
        let services = vec!["gdm".to_string()];
        assert!(service_canonicalizes_user(&services, "gdm-password"));
        assert!(service_canonicalizes_user(&services, "gdm-autologin"));

        // An empty list, or an empty entry, matches nothing.
        assert!(!service_canonicalizes_user(&[], "gdm-password"));
        assert!(!service_canonicalizes_user(
            &["".to_string()],
            "gdm-password"
        ));
    }

    /// A name service holding the given (lookup key, account name, UID) entries.
    fn fake_nss(
        entries: &[(&'static str, &'static str, libc::uid_t)],
    ) -> impl Fn(&str) -> io::Result<Option<(String, libc::uid_t)>> {
        let entries = entries.to_vec();
        move |name| {
            Ok(entries
                .iter()
                .find(|(key, _, _)| *key == name)
                .map(|(_, pw_name, uid)| (pw_name.to_string(), *uid)))
        }
    }

    #[test]
    fn test_nss_user_by_name() {
        // root exists on every system, so this exercises the real getpwnam_r().
        assert_eq!(
            nss_user_by_name("root").unwrap(),
            Some(("root".to_string(), 0))
        );
        // A name containing NUL cannot be passed to getpwnam_r().
        assert!(nss_user_by_name("ro\0ot").is_err());
    }

    #[test]
    fn test_canonical_user_name_lookup_errors() {
        // A failure of the first lookup leaves PAM_USER unchanged.
        let failing = |_: &str| -> io::Result<Option<(String, libc::uid_t)>> {
            Err(io::Error::from_raw_os_error(libc::EIO))
        };
        assert_eq!(canonical_user_name("alice@example.com", failing), None);

        // So does a failure of the lookup of the canonical name.
        let second_fails = |name: &str| -> io::Result<Option<(String, libc::uid_t)>> {
            if name == "alice@example.com" {
                Ok(Some(("alice".to_string(), 1000)))
            } else {
                Err(io::Error::from_raw_os_error(libc::EIO))
            }
        };
        assert_eq!(canonical_user_name("alice@example.com", second_fails), None);
    }

    #[test]
    fn test_canonical_user_name_replaces_alias() {
        let nss = fake_nss(&[
            ("alice@example.com", "alice", 1000),
            ("Alice", "alice", 1000),
            ("alice", "alice", 1000),
        ]);
        assert_eq!(
            canonical_user_name("alice@example.com", &nss),
            Some("alice".to_string())
        );
        assert_eq!(
            canonical_user_name("Alice", &nss),
            Some("alice".to_string())
        );
    }

    #[test]
    fn test_canonical_user_name_keeps_canonical_name() {
        let nss = fake_nss(&[("alice", "alice", 1000)]);
        assert_eq!(canonical_user_name("alice", &nss), None);
    }

    #[test]
    fn test_canonical_user_name_unknown_user() {
        let nss = fake_nss(&[]);
        assert_eq!(canonical_user_name("alice@example.com", &nss), None);
    }

    #[test]
    fn test_canonical_user_name_rejects_another_account() {
        // The canonical name of the entered alias resolves to a different
        // account, for instance a local user with the same name.
        let nss = fake_nss(&[
            ("alice@example.com", "alice", 1000),
            ("alice", "alice", 2000),
        ]);
        assert_eq!(canonical_user_name("alice@example.com", &nss), None);
    }

    #[test]
    fn test_canonical_user_name_rejects_unresolvable_name() {
        let nss = fake_nss(&[("alice@example.com", "alice", 1000)]);
        assert_eq!(canonical_user_name("alice@example.com", &nss), None);
    }

    #[test]
    fn test_canonical_user_name_rejects_unstable_name() {
        // The name service does not map the canonical name back to itself.
        let nss = fake_nss(&[
            ("alice@example.com", "alice", 1000),
            ("alice", "alice@example.com", 1000),
        ]);
        assert_eq!(canonical_user_name("alice@example.com", &nss), None);
    }

    #[test]
    fn test_canonical_user_name_rejects_same_uid_different_pam_account() {
        // Another NSS provider can consider these aliases of one Unix user,
        // while PAM's case-sensitive user_map selects two different accounts.
        let nss = fake_nss(&[("Alice", "alice", 1000), ("alice", "alice", 1000)]);
        assert_eq!(
            canonical_user_name("Alice", &nss),
            Some("alice".to_string())
        );
        let map_name = |name: &str| match name {
            "Alice" => Some("alice@example.com".to_string()),
            "alice" => Some("bob@example.com".to_string()),
            _ => None,
        };
        let authenticated = map_name("Alice").unwrap();
        assert_eq!(
            canonical_user_name_for_account("Alice", &authenticated, &nss, map_name),
            None
        );
    }

    #[test]
    fn test_canonical_user_name_requires_pam_mapping() {
        let nss = fake_nss(&[
            ("alice@example.com", "alice", 1000),
            ("alice", "alice", 1000),
        ]);
        assert_eq!(
            canonical_user_name_for_account("alice@example.com", "alice@example.com", nss, |_| {
                None
            }),
            None
        );
    }

    #[test]
    fn test_canonical_user_name_preserves_local_name_case() {
        let nss = fake_nss(&[
            ("alice@example.com", "Alice", 1000),
            ("Alice", "Alice", 1000),
        ]);
        let map_name = |name: &str| match name {
            "Alice" => Some("alice@example.com".to_string()),
            "alice" => Some("bob@example.com".to_string()),
            _ => None,
        };
        assert_eq!(
            canonical_user_name_for_account(
                "alice@example.com",
                "alice@example.com",
                nss,
                map_name,
            ),
            Some("Alice".to_string())
        );
    }

    #[test]
    fn test_canonical_user_name_checks_nss_before_mapping() {
        let nss = fake_nss(&[
            ("alice@example.com", "alice", 1000),
            ("alice", "alice", 2000),
        ]);
        assert_eq!(
            canonical_user_name_for_account("alice@example.com", "alice@example.com", nss, |_| {
                panic!("A failed NSS guard must not run a name-mapping script");
            }),
            None
        );
    }

    #[test]
    fn test_canonical_user_name_accepts_case_only_upn_alias() {
        let nss = fake_nss(&[
            ("ALICE@example.com", "alice", 1000),
            ("alice", "alice", 1000),
        ]);
        assert_eq!(
            canonical_user_name_for_account("ALICE@example.com", "ALICE@example.com", nss, |_| {
                Some("alice@example.com".to_string())
            }),
            Some("alice".to_string())
        );
    }

    #[test]
    fn test_unknown_user_code_follows_ignore_unknown_user() {
        let mut opts = Options::default();
        assert_eq!(unknown_user_code(&opts), PamResultCode::PAM_USER_UNKNOWN);
        opts.ignore_unknown_user = true;
        assert_eq!(unknown_user_code(&opts), PamResultCode::PAM_IGNORE);
    }

    #[test]
    fn test_canonical_user_name_does_not_assume_unicode_case_equivalence() {
        let nss = fake_nss(&[
            ("Älice@example.com", "alice", 1000),
            ("alice", "alice", 1000),
        ]);
        assert_eq!(
            canonical_user_name_for_account(
                "Älice@example.com",
                "Älice@example.com",
                nss,
                |_| Some("älice@example.com".to_string()),
            ),
            None
        );
    }
}
