// SPDX-License-Identifier: MPL-2.0

use serde::{Deserialize, Serialize};
use std::fmt;
use std::time::Duration;
use url::Url;
use zeroize::Zeroize;

#[cfg(target_os = "linux")]
pub mod transport;

pub const CHROMIUM_EXECUTABLES: &[&str] = &[
    "/usr/bin/chromium",
    "/usr/bin/google-chrome-stable",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium-freeworld",
];

pub const TIMEOUT: Duration = Duration::from_secs(300);
pub const WIDTH: u16 = 800;
pub const HEIGHT: u16 = 560;

#[derive(Deserialize, Serialize)]
pub struct Challenge {
    pub authorize_url: String,
    pub redirect_uri: String,
}

impl fmt::Debug for Challenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Browser challenge [redacted]")
    }
}

#[derive(Deserialize, Serialize)]
pub struct DeviceCode {
    pub verification_uri: String,
    pub user_code: String,
}

impl DeviceCode {
    pub fn validate(&self) -> bool {
        https_url(&self.verification_uri).is_some()
            && !self.user_code.is_empty()
            && self.user_code.len() <= 128
            && self.user_code.bytes().all(|byte| byte.is_ascii_graphic())
    }
}

impl fmt::Debug for DeviceCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Device code sign-in [redacted]")
    }
}

impl Drop for DeviceCode {
    fn drop(&mut self) {
        self.verification_uri.zeroize();
        self.user_code.zeroize();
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

pub fn https_url(uri: &str) -> Option<Url> {
    let url = parse_url(uri)?;
    (url.scheme() == "https"
        && url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none())
    .then_some(url)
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

    #[test]
    fn device_code_requires_a_plain_https_location_and_printable_code() {
        let mut code = DeviceCode {
            verification_uri: "https://login.example.test/device".to_string(),
            user_code: "ABCD-EFGH".to_string(),
        };
        assert!(code.validate());
        code.user_code = "ABCD\nEFGH".to_string();
        assert!(!code.validate());
        code.user_code = "ABCD-EFGH".to_string();
        code.verification_uri = "http://login.example.test/device".to_string();
        assert!(!code.validate());
        code.verification_uri = "https://idp:password@login.example.test/device".to_string();
        assert!(!code.validate());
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
