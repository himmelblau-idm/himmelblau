// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, you can obtain one at https://mozilla.org/MPL/2.0/.

use crate::unix_proto::BrowserUrl;
use reqwest::Url;
use std::io::{BufRead, BufReader, Read};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

pub(crate) const REDIRECT_URI: &str = "https://login.microsoftonline.com/applebroker/msauth";
pub(crate) const TIMEOUT: Duration = Duration::from_secs(180);
const MAX_REDIRECT: usize = 8192;

pub(crate) fn local_su(service: &str) -> bool {
    matches!(service, "su" | "su-l")
}

pub(crate) fn matches_redirect(response: &str, expected_state: &str) -> bool {
    if response.len() > MAX_REDIRECT {
        return false;
    }
    let Ok(url) = Url::parse(response) else {
        return false;
    };
    let mut endpoint = url.clone();
    endpoint.set_query(None);
    if endpoint.as_str() != REDIRECT_URI {
        return false;
    }
    let mut states = url.query_pairs().filter(|(key, _)| key == "state");
    let mut codes = url.query_pairs().filter(|(key, _)| key == "code");
    states
        .next()
        .is_some_and(|(_, state)| state == expected_state)
        && states.next().is_none()
        && codes.next().is_some_and(|(_, code)| !code.is_empty())
        && codes.next().is_none()
}

pub(crate) struct Browser(Child);

impl Browser {
    pub(crate) fn launch(service: &str, url: BrowserUrl) -> Option<Self> {
        // The real UID is the invoking user of the setuid su process.
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        if !local_su(service)
            || uid == 0
            || unsafe { libc::geteuid() } != 0
            || (std::env::var_os("DISPLAY").is_none()
                && std::env::var_os("WAYLAND_DISPLAY").is_none())
        {
            return None;
        }

        let mut command = Command::new("/usr/bin/python3");
        command
            .args(["-I", "-c", include_str!("browser_auth.py")])
            .arg(url.0)
            .arg(REDIRECT_URI)
            .arg(TIMEOUT.as_secs().to_string())
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        for name in [
            "DISPLAY",
            "WAYLAND_DISPLAY",
            "XAUTHORITY",
            "XDG_RUNTIME_DIR",
            "LANG",
        ] {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }

        // Clear supplementary groups while the child still has root privileges.
        unsafe {
            command.pre_exec(move || {
                if libc::setgroups(0, std::ptr::null()) != 0
                    || libc::setgid(gid) != 0
                    || libc::setuid(uid) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = Self(command.spawn().ok()?);
        let fd = child.0.stdout.as_ref()?.as_raw_fd();
        // A browser subprocess can outlive its parent. Never wait for its pipe to close.
        if unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) } == -1 {
            return None;
        }
        Some(child)
    }

    /// None means the browser is still open. A finished browser may have no callback.
    pub(crate) fn poll(&mut self) -> Option<Option<BrowserUrl>> {
        let Ok(status) = self.0.try_wait() else {
            return Some(None);
        };
        if !status?.success() {
            return Some(None);
        }
        let Some(stdout) = self.0.stdout.take() else {
            return Some(None);
        };
        let mut response = String::new();
        let read = BufReader::new(stdout.take((MAX_REDIRECT + 1) as u64)).read_line(&mut response);
        Some(
            (read.is_ok() && response.len() <= MAX_REDIRECT && response.ends_with('\n'))
                .then(|| BrowserUrl(response.trim_end_matches('\n').to_owned())),
        )
    }
}

impl Drop for Browser {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_the_expected_callback_and_state() {
        assert!(matches_redirect(
            &format!("{REDIRECT_URI}?state=abc&code=123"),
            "abc"
        ));
        for suffix in [
            "?state=other&code=123",
            "?state=abc&state=other&code=123",
            "?state=abc&code=123&code=456",
            "?state=abc&code=",
            "?state=abc&error=access_denied",
            "?state=abc&code=123#fragment",
            "/other?state=abc&code=123",
        ] {
            assert!(!matches_redirect(&format!("{REDIRECT_URI}{suffix}"), "abc"));
        }
    }
}
