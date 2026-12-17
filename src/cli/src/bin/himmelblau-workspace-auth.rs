// SPDX-License-Identifier: GPL-3.0-or-later

//! A private JSON-lines presentation adapter for the Flatpak workspace.
//! Authentication and account authorization stay in Himmelblau's existing daemon.

use clap::Parser;
use himmelblau_unix_common::auth::{
    authenticate, BrowserAuthResult, BrowserCallback, BrowserChallenge, MessagePrinter,
};
use himmelblau_unix_common::client_sync::DaemonClientBlocking;
use himmelblau_unix_common::config::HimmelblauConfig;
use himmelblau_unix_common::pam::{Options, PamResultCode};
use himmelblau_unix_common::unix_proto::{ClientRequest, ClientResponse};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use zeroize::{Zeroize, Zeroizing};

const MAX_REPLY_BYTES: usize = 32 * 1024;

#[derive(Parser)]
#[command(about = "Authenticate the owner of a private Himmelblau browser workspace")]
struct Arguments {
    #[arg(long)]
    config: String,
    #[arg(long)]
    account: String,
    #[arg(long)]
    force_reauth: bool,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    value: Option<String>,
    callback: Option<String>,
    unavailable: Option<bool>,
    cancel: Option<bool>,
}

impl Drop for Reply {
    fn drop(&mut self) {
        self.value.zeroize();
        self.callback.zeroize();
    }
}

fn read_reply(input: &mut dyn BufRead) -> io::Result<Reply> {
    let mut bytes = Zeroizing::new(Vec::new());
    let length = input
        .take((MAX_REPLY_BYTES + 1) as u64)
        .read_until(b'\n', &mut bytes)?;
    if length == 0 || length > MAX_REPLY_BYTES || bytes.last() != Some(&b'\n') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Missing or oversized UI reply",
        ));
    }
    let reply: Reply = serde_json::from_slice(&bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Invalid UI reply"))?;
    let fields = usize::from(reply.value.is_some())
        + usize::from(reply.callback.is_some())
        + usize::from(reply.unavailable.is_some())
        + usize::from(reply.cancel.is_some());
    if fields != 1 || reply.cancel == Some(false) || reply.unavailable == Some(false) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Ambiguous UI reply",
        ));
    }
    Ok(reply)
}

fn write_event(output: &mut dyn Write, event: &Value) -> io::Result<()> {
    serde_json::to_writer(&mut *output, event)?;
    output.write_all(b"\n")?;
    output.flush()
}

struct Conversation {
    input: Box<dyn BufRead + Send>,
    output: Box<dyn Write + Send>,
}

struct WorkspacePrinter {
    conversation: Mutex<Conversation>,
    cancelled: AtomicBool,
    pin_verified: AtomicBool,
    opened_device_urls: Mutex<HashSet<String>>,
}

impl WorkspacePrinter {
    fn new(input: Box<dyn BufRead + Send>, output: Box<dyn Write + Send>) -> Self {
        Self {
            conversation: Mutex::new(Conversation { input, output }),
            cancelled: AtomicBool::new(false),
            pin_verified: AtomicBool::new(false),
            opened_device_urls: Mutex::new(HashSet::new()),
        }
    }

    fn emit(&self, event: Value) {
        let result = self
            .conversation
            .lock()
            .map_err(|_| io::Error::other("UI conversation unavailable"))
            .and_then(|mut conversation| write_event(conversation.output.as_mut(), &event));
        if result.is_err() {
            self.cancelled.store(true, Ordering::SeqCst);
        }
    }

    fn ask(&self, event: Value) -> Option<Reply> {
        if self.cancelled.load(Ordering::SeqCst) {
            return None;
        }
        let result = self
            .conversation
            .lock()
            .map_err(|_| io::Error::other("UI conversation unavailable"))
            .and_then(|mut conversation| {
                write_event(conversation.output.as_mut(), &event)?;
                read_reply(conversation.input.as_mut())
            });
        match result {
            Ok(reply) if reply.cancel != Some(true) => Some(reply),
            Ok(_) | Err(_) => {
                self.cancelled.store(true, Ordering::SeqCst);
                None
            }
        }
    }

    fn prompt(&self, prompt: &str, secret: bool) -> Option<String> {
        let mut reply = self.ask(json!({
            "type": "prompt", "prompt": prompt, "secret": secret,
        }))?;
        let value = reply.value.take();
        if value.is_none() {
            self.cancelled.store(true, Ordering::SeqCst);
        }
        value
    }

    fn message(&self, text: &str) {
        // MFA messages may contain device codes. They are UI output, never diagnostics.
        self.emit(json!({"type": "message", "text": text, "sensitive": true}));
        for url in device_authorization_urls(text) {
            let first = self
                .opened_device_urls
                .lock()
                .is_ok_and(|mut urls| urls.insert(url.clone()));
            if first {
                // The supervisor opens this in the bundled browser. This helper never
                // invokes xdg-open, a host browser, or a desktop URL portal.
                self.emit(json!({"type": "browser_url", "url": url}));
            }
        }
    }
}

/// The existing device-flow protocol presents its verification URI in the MFA
/// message. Recognize only Microsoft's HTTPS device-login endpoints; do not turn
/// arbitrary URLs or federated error text into browser-launch instructions.
fn device_authorization_urls(message: &str) -> Vec<String> {
    message
        .split_whitespace()
        .filter_map(|word| {
            let candidate = word.trim_matches(|c: char| "<>()[]{}\"'.,;".contains(c));
            let url = reqwest::Url::parse(candidate).ok()?;
            let host = url.host_str()?;
            let path = url.path().trim_end_matches('/');
            let allowed = matches!(
                (host, path),
                ("microsoft.com" | "www.microsoft.com", "/devicelogin")
                    | ("login.microsoft.com", "/device")
                    | (
                        "login.microsoftonline.com"
                            | "login.microsoftonline.us"
                            | "login.chinacloudapi.cn",
                        "/common/oauth2/deviceauth" | "/common/oauth2/v2.0/deviceauth"
                    )
            );
            (allowed
                && url.scheme() == "https"
                && url.username().is_empty()
                && url.password().is_none()
                && url.port().is_none()
                && url.fragment().is_none())
            .then(|| url.to_string())
        })
        .collect()
}

impl MessagePrinter for WorkspacePrinter {
    fn supports_workspace_browser(&self) -> bool {
        true
    }

    fn present_browser(&self, challenge: BrowserChallenge) -> BrowserAuthResult {
        // A later MFA/enrollment challenge can fall back to a new device code
        // at the same verification URI. Deduplicate only within one challenge.
        if let Ok(mut urls) = self.opened_device_urls.lock() {
            urls.clear();
        }
        let Some(mut reply) = self.ask(json!({
            "type": "browser",
            "authorize_url": challenge.authorize_url,
            "redirect_uri": challenge.redirect_uri,
        })) else {
            return BrowserAuthResult::Cancelled;
        };
        if let Some(callback) = reply.callback.take() {
            BrowserAuthResult::Callback(BrowserCallback(callback))
        } else if reply.unavailable == Some(true) {
            BrowserAuthResult::Unavailable
        } else {
            self.cancelled.store(true, Ordering::SeqCst);
            BrowserAuthResult::Cancelled
        }
    }

    fn authentication_complete(&self, result: &PamResultCode, pin_verified: bool) {
        self.pin_verified.store(
            result == &PamResultCode::PAM_SUCCESS && pin_verified,
            Ordering::SeqCst,
        );
    }

    fn print_text(&self, msg: &str) {
        self.message(msg);
    }

    fn print_sensitive(&self, msg: &str) {
        self.message(msg);
    }

    fn print_error(&self, msg: &str) {
        self.message(msg);
    }

    fn print_auth_failure(&self, _code: PamResultCode, msg: &str) {
        self.message(msg);
    }

    fn retry_after_denial(&self, msg: &str) -> bool {
        self.message(msg);
        false // The Python controller offers an explicit new attempt.
    }

    fn prompt_echo_on(&self, prompt: &str) -> Option<String> {
        self.prompt(prompt, false)
    }

    fn prompt_echo_off(&self, prompt: &str) -> Option<String> {
        self.prompt(prompt, true)
    }
}

#[derive(Default, Serialize)]
struct Outcome {
    authenticated: bool,
    authorized: bool,
    pin_verified: bool,
}

impl Outcome {
    fn unlocked(&self) -> bool {
        self.authenticated && self.authorized && self.pin_verified
    }
}

fn run(arguments: Arguments, printer: &Arc<WorkspacePrinter>) -> Outcome {
    if std::env::var("HIMMELBLAU_WORKSPACE_MODE").as_deref() != Ok("1") {
        printer.message("Private workspace authentication is not enabled.");
        return Outcome::default();
    }
    let cfg = match HimmelblauConfig::new(Some(&arguments.config)) {
        Ok(cfg) => cfg,
        Err(_) => {
            printer.message("The private Himmelblau configuration could not be loaded.");
            return Outcome::default();
        }
    };
    let account = arguments.account.trim().to_lowercase();
    if account.is_empty()
        || account.chars().any(char::is_whitespace)
        || cfg.get_pam_allow_groups() != vec![account.clone()]
    {
        printer.message("The workspace must allow exactly the configured account.");
        return Outcome::default();
    }
    let authenticate_once = |force_reauth| {
        authenticate(
            None,
            cfg.clone(),
            &account,
            "workspace-browser",
            Options {
                force_reauth,
                ..Default::default()
            },
            printer.clone(),
        ) == PamResultCode::PAM_SUCCESS
    };
    let mut authenticated = authenticate_once(arguments.force_reauth);
    if authenticated
        && arguments.force_reauth
        && !printer.pin_verified.load(Ordering::SeqCst)
        && !printer.cancelled.load(Ordering::SeqCst)
    {
        printer.message("Sign-in succeeded. Enter your workspace PIN to finish unlocking.");
        authenticated = authenticate_once(false);
    }
    authenticated &= !printer.cancelled.load(Ordering::SeqCst);
    let authorized = authenticated
        && DaemonClientBlocking::new(&cfg.get_socket_path())
            .ok()
            .and_then(|mut client| {
                client
                    .call_and_wait(
                        &ClientRequest::PamAccountAllowed(account.clone()),
                        cfg.get_unix_sock_timeout(),
                    )
                    .ok()
            })
            .is_some_and(|reply| matches!(reply, ClientResponse::PamStatus(Some(true))));
    let pin_verified = authenticated && printer.pin_verified.load(Ordering::SeqCst);
    if authenticated && !authorized {
        printer.message("This account is not authorized to open the workspace.");
    } else if authenticated && !pin_verified {
        printer.message(
            "A verified Hello PIN or completed PIN setup is required to open the workspace.",
        );
    }
    Outcome {
        authenticated,
        authorized,
        pin_verified,
    }
}

fn main() -> ExitCode {
    let arguments = Arguments::parse();
    let printer = Arc::new(WorkspacePrinter::new(
        Box::new(BufReader::new(io::stdin())),
        Box::new(io::stdout()),
    ));
    let outcome = run(arguments, &printer);
    printer.emit(json!({
        "type": "complete",
        "authenticated": outcome.authenticated,
        "authorized": outcome.authorized,
        "pin_verified": outcome.pin_verified,
    }));
    if outcome.unlocked() && !printer.cancelled.load(Ordering::SeqCst) {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    struct SharedOutput(Arc<Mutex<Vec<u8>>>);

    impl Write for SharedOutput {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn replies_reject_ambiguity_oversize_and_truncation() {
        for bytes in [
            b"{\"value\":\"pin\",\"cancel\":true}\n".to_vec(),
            b"{\"cancel\":false}\n".to_vec(),
            b"{\"callback\":\"uri\"}".to_vec(),
            vec![b'x'; MAX_REPLY_BYTES + 1],
        ] {
            assert!(read_reply(&mut Cursor::new(bytes)).is_err());
        }
        assert_eq!(
            read_reply(&mut Cursor::new(b"{\"cancel\":true}\n"))
                .unwrap()
                .cancel,
            Some(true)
        );
    }

    #[test]
    fn cancelled_browser_does_not_select_device_code_fallback() {
        let printer = WorkspacePrinter::new(
            Box::new(Cursor::new(b"{\"cancel\":true}\n")),
            Box::new(io::sink()),
        );
        let (challenge, _) = BrowserChallenge::new(
            "https://login.microsoftonline.com/authorize".into(),
            "https://login.microsoftonline.com/applebroker/msauth".into(),
        );
        assert!(matches!(
            printer.present_browser(challenge),
            BrowserAuthResult::Cancelled
        ));
        assert!(printer.cancelled.load(Ordering::SeqCst));
    }

    #[test]
    fn new_browser_challenge_reopens_a_reused_device_login_uri() {
        let output = Arc::new(Mutex::new(Vec::new()));
        let printer = WorkspacePrinter::new(
            Box::new(Cursor::new(b"{\"unavailable\":true}\n")),
            Box::new(SharedOutput(output.clone())),
        );
        let first = "Visit https://microsoft.com/devicelogin and enter FIRST.";
        printer.message(first);
        printer.message(first);
        let (challenge, _) = BrowserChallenge::new(
            "https://login.microsoftonline.com/authorize".into(),
            "https://login.microsoftonline.com/applebroker/msauth".into(),
        );
        assert!(matches!(
            printer.present_browser(challenge),
            BrowserAuthResult::Unavailable
        ));
        printer.message("Visit https://microsoft.com/devicelogin and enter SECOND.");
        let output = output.lock().unwrap();
        let events: Vec<Value> = output
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice(line).unwrap())
            .collect();
        let browser_urls: Vec<&Value> = events
            .iter()
            .filter(|event| event["type"] == "browser_url")
            .collect();
        assert_eq!(browser_urls.len(), 2);
        assert_eq!(browser_urls[0]["url"], browser_urls[1]["url"]);
        assert_eq!(events[3]["type"], "browser");
        assert_eq!(events[5]["type"], "browser_url");
    }

    #[test]
    fn authorization_and_pin_proof_are_both_required() {
        assert!(!Outcome {
            authenticated: true,
            authorized: false,
            pin_verified: true
        }
        .unlocked());
        assert!(!Outcome {
            authenticated: true,
            authorized: true,
            pin_verified: false
        }
        .unlocked());
        assert!(Outcome {
            authenticated: true,
            authorized: true,
            pin_verified: true
        }
        .unlocked());
    }

    #[test]
    fn only_expected_https_device_login_urls_are_opened() {
        assert_eq!(
            device_authorization_urls("Visit https://microsoft.com/devicelogin and enter ABCD."),
            vec!["https://microsoft.com/devicelogin"]
        );
        for text in [
            "https://microsoft.com.evil.test/devicelogin",
            "https://microsoft.com@evil.test/devicelogin",
            "http://microsoft.com/devicelogin",
            "https://microsoft.com:444/devicelogin",
            "https://example.test/device",
        ] {
            assert!(device_authorization_urls(text).is_empty());
        }
    }
}
