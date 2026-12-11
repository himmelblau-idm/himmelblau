// SPDX-License-Identifier: MPL-2.0

use serde::{Deserialize, Serialize};
use std::fmt;
use std::time::{Duration, Instant};
use url::Url;
use zeroize::Zeroize;

#[cfg(target_os = "linux")]
pub mod transport;

pub const CHROMIUM_EXECUTABLES: &[&str] = &[
    "/usr/bin/chromium",
    "/usr/bin/google-chrome-stable",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium-freeworld",
    // Fedora's /usr/bin/chromium-browser name is also used by Ubuntu's Snap launcher.
    "/usr/lib64/chromium-browser/chromium-browser",
];

pub const TIMEOUT: Duration = Duration::from_secs(300);
pub const WIDTH: u16 = 800;
pub const HEIGHT: u16 = 560;

#[derive(Deserialize, Serialize)]
pub struct Challenge {
    pub authorize_url: String,
    pub redirect_uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_ms: Option<u64>,
}

impl Challenge {
    pub fn new(authorize_url: String, redirect_uri: String) -> (Self, Instant) {
        let expires = Instant::now() + TIMEOUT;
        #[cfg(target_os = "linux")]
        let expires_ms = monotonic_time()
            .ok()
            .map(|now| (now + TIMEOUT).as_millis() as u64);
        #[cfg(not(target_os = "linux"))]
        let expires_ms = None;
        let challenge = Self {
            authorize_url,
            redirect_uri,
            expires_ms,
        };
        (challenge, expires)
    }

    #[cfg(target_os = "linux")]
    pub fn start_budget_if_missing(&mut self) -> std::io::Result<()> {
        if self.expires_ms.is_none() {
            self.expires_ms = Some((monotonic_time()? + TIMEOUT).as_millis() as u64);
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub fn time_left(&self) -> std::io::Result<Duration> {
        match self.expires_ms {
            Some(expires) => Ok(Duration::from_millis(expires).saturating_sub(monotonic_time()?)),
            None => Ok(TIMEOUT),
        }
    }
}

#[cfg(target_os = "linux")]
fn monotonic_time() -> std::io::Result<Duration> {
    let mut value = std::mem::MaybeUninit::<libc::timespec>::uninit();
    // SAFETY: clock_gettime writes a timespec to the provided pointer on success.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, value.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: clock_gettime succeeded and initialized the value.
    let value = unsafe { value.assume_init() };
    Ok(Duration::new(value.tv_sec as u64, value.tv_nsec as u32))
}

impl fmt::Debug for Challenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Browser challenge [redacted]")
    }
}

#[derive(Deserialize, Serialize)]
pub struct Callback(pub String);

impl fmt::Debug for Callback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Browser callback [redacted]")
    }
}

impl Drop for Callback {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

pub fn parse_url(uri: &str) -> Option<Url> {
    Url::parse(uri).ok()
}

pub fn redirect_endpoint(uri: &str) -> Option<Url> {
    let url = Url::parse(uri).ok()?;
    let loopback = matches!(url.host_str(), Some("127.0.0.1" | "[::1]" | "localhost"));
    ((url.scheme() == "https" || (url.scheme() == "http" && loopback))
        && url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none())
    .then_some(url)
}

pub fn is_callback(candidate: &Url, endpoint: &Url) -> bool {
    let mut base = candidate.clone();
    base.set_query(None);
    base.fragment().is_none() && &base == endpoint
}

pub fn authorization_code(callback: &str, endpoint: &str, expected_state: &str) -> Option<String> {
    if callback.len() > 16 * 1024 {
        return None;
    }
    let endpoint = redirect_endpoint(endpoint)?;
    let callback = Url::parse(callback).ok()?;
    if !is_callback(&callback, &endpoint) {
        return None;
    }
    let (mut state, mut code) = (None, None);
    for (name, value) in callback.query_pairs() {
        match name.as_ref() {
            "state" if state.is_none() => state = Some(value),
            "code" if code.is_none() && !value.is_empty() => code = Some(value),
            "state" | "code" | "error" => return None,
            _ => {}
        }
    }
    (state.as_deref() == Some(expected_state)).then_some(code?.into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn an_expired_presentation_budget_is_not_restarted_in_pam() {
        let challenge = Challenge {
            authorize_url: "https://example.test/authorize".into(),
            redirect_uri: "http://localhost:8765/callback".into(),
            expires_ms: Some(0),
        };
        let wire = serde_json::to_vec(&challenge).unwrap();
        let mut expired: Challenge = serde_json::from_slice(&wire).unwrap();
        expired.start_budget_if_missing().unwrap();
        assert!(expired.time_left().unwrap().is_zero());

        let mut legacy: Challenge = serde_json::from_str(
            r#"{"authorize_url":"https://example.test/authorize","redirect_uri":"http://localhost:8765/callback"}"#,
        )
        .unwrap();
        legacy.start_budget_if_missing().unwrap();
        assert!(legacy.time_left().unwrap() > Duration::from_secs(290));
    }

    #[test]
    fn requires_exact_callback_and_single_code_and_state() {
        let endpoint = "https://broker.example/auth";
        assert_eq!(
            authorization_code(
                "https://broker.example/auth?code=123&state=ok",
                endpoint,
                "ok"
            ),
            Some("123".to_string())
        );
        for suffix in [
            "x?code=123&state=ok",
            "?code=123&state=wrong",
            "?code=123&state=ok&state=ok",
            "?code=123&code=456&state=ok",
            "?code=123&state=ok#error",
            "?error=access_denied&code=123&state=ok",
        ] {
            assert!(authorization_code(&format!("{endpoint}{suffix}"), endpoint, "ok").is_none());
        }
    }
}
