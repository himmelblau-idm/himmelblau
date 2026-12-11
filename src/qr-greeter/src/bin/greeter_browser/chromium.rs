// SPDX-License-Identifier: MPL-2.0

use greeter_browser::transport::BrowserPage;
use greeter_browser::{
    https_url, is_callback, redirect_endpoint, Callback, CHROMIUM_EXECUTABLES, HEIGHT, WIDTH,
};
use nix::unistd::pipe2;
use serde_json::{json, Value};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

pub struct Browser {
    child: Child,
    devtools: DevTools,
}

impl Browser {
    pub fn launch(home: &Path) -> io::Result<Self> {
        let executable = CHROMIUM_EXECUTABLES
            .iter()
            .map(PathBuf::from)
            .find(|p| p.is_file())
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "Chromium executable"))?;
        let (commands_read, commands_write) = pipe2(nix::fcntl::OFlag::O_CLOEXEC)?;
        let (events_read, events_write) = pipe2(nix::fcntl::OFlag::O_CLOEXEC)?;
        let commands_read = reserved_fd(&commands_read)?;
        let events_write = reserved_fd(&events_write)?;
        let mut command = Command::new(executable);
        command
            .args([
                "--app=about:blank",
                "--kiosk",
                "--incognito",
                "--no-first-run",
                "--no-default-browser-check",
                "--noerrdialogs",
                "--disable-background-networking",
                "--disable-component-update",
                "--disable-sync",
                "--disable-extensions",
                "--disable-gpu",
                "--password-store=basic",
                "--ozone-platform=x11",
                "--remote-debugging-pipe",
                "--window-position=0,0",
            ])
            .arg(format!("--window-size={WIDTH},{HEIGHT}"))
            .arg(format!(
                "--user-data-dir={}",
                home.join("chromium").display()
            ))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // SAFETY: The descriptors are owned until spawn completes, and pre_exec
        // calls only async-signal-safe functions. The sources are above 4.
        unsafe {
            command.pre_exec(move || {
                if libc::dup2(commands_read.as_raw_fd(), 3) < 0
                    || libc::dup2(events_write.as_raw_fd(), 4) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command.spawn()?;
        Ok(Self {
            child,
            devtools: DevTools {
                input: BufReader::new(File::from(events_read)),
                output: File::from(commands_write),
                next_id: 0,
            },
        })
    }

    pub fn wait_for_callback(
        &mut self,
        page: BrowserPage,
        mut origin: impl FnMut(String),
    ) -> io::Result<Callback> {
        let (url, endpoint) = match &page {
            BrowserPage::Authorization(start) => (
                &start.authorize_url,
                Some(redirect_endpoint(&start.redirect_uri).ok_or_else(protocol_error)?),
            ),
            BrowserPage::DeviceCode(code) => (&code.verification_uri, None),
        };
        https_url(url)
            .filter(|url| endpoint.is_none() || url.fragment().is_none())
            .ok_or_else(protocol_error)?;
        let targets = self.devtools.call(None, "Target.getTargets", json!({}))?;
        let target = targets["targetInfos"]
            .as_array()
            .and_then(|entries| entries.iter().find(|entry| entry["type"] == "page"))
            .and_then(|target| target["targetId"].as_str())
            .ok_or_else(protocol_error)?;
        let attached = self.devtools.call(
            None,
            "Target.attachToTarget",
            json!({ "targetId": target, "flatten": true }),
        )?;
        let session = attached["sessionId"].as_str().ok_or_else(protocol_error)?;
        let tree = self
            .devtools
            .call(Some(session), "Page.getFrameTree", json!({}))?;
        let top_frame = tree["frameTree"]["frame"]["id"]
            .as_str()
            .ok_or_else(protocol_error)?;
        self.devtools
            .call(Some(session), "Page.enable", json!({}))?;
        self.devtools
            .call(Some(session), "Inspector.enable", json!({}))?;
        self.devtools.call(
            None,
            "Browser.setDownloadBehavior",
            json!({ "behavior": "deny" }),
        )?;
        self.devtools.call(
            Some(session),
            "Fetch.enable",
            json!({
                "patterns": [
                    { "urlPattern": "*", "resourceType": "Document" },
                    { "urlPattern": "file:*" }
                ]
            }),
        )?;
        // Page.navigate replies after navigation starts, which can require an
        // answer to Fetch.requestPaused first.
        self.devtools
            .send(Some(session), "Page.navigate", json!({ "url": url }))?;

        loop {
            let event = self.devtools.receive()?;
            if event["method"] == "Inspector.detached"
                || event["method"] == "Inspector.targetCrashed"
                || event["method"] == "Target.detachedFromTarget"
            {
                return Err(protocol_error());
            }
            if event["sessionId"] == session && event["method"] == "Page.frameNavigated" {
                let frame = &event["params"]["frame"];
                if frame["id"] == top_frame {
                    if let Some(url) = frame["url"].as_str().and_then(greeter_browser::parse_url) {
                        if url.scheme() == "https" {
                            origin(url.origin().ascii_serialization());
                        }
                    }
                }
            }
            if event["method"] != "Fetch.requestPaused" || event["sessionId"] != session {
                continue;
            }
            let params = &event["params"];
            let id = params["requestId"].as_str().ok_or_else(protocol_error)?;
            let raw_url = params["request"]["url"]
                .as_str()
                .ok_or_else(protocol_error)?;
            let parsed = greeter_browser::parse_url(raw_url);
            let is_redirect = parsed
                .as_ref()
                .zip(endpoint.as_ref())
                .is_some_and(|(url, endpoint)| is_callback(url, endpoint));
            if is_redirect && params["frameId"] == top_frame {
                // The worker terminates Chromium with the callback still paused.
                return Ok(Callback(raw_url.to_string()));
            }
            if !is_redirect && parsed.is_some_and(|url| url.scheme() == "https") {
                self.devtools.send(
                    Some(session),
                    "Fetch.continueRequest",
                    json!({ "requestId": id }),
                )?;
            } else {
                self.devtools.send(
                    Some(session),
                    "Fetch.failRequest",
                    json!({ "requestId": id, "errorReason": "BlockedByClient" }),
                )?;
            }
        }
    }
}

impl Drop for Browser {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn protocol_error() -> io::Error {
    io::Error::other("Chromium sign-in protocol")
}

fn reserved_fd(fd: &OwnedFd) -> io::Result<OwnedFd> {
    let fd = nix::fcntl::fcntl(fd.as_raw_fd(), nix::fcntl::FcntlArg::F_DUPFD_CLOEXEC(20))?;
    // SAFETY: F_DUPFD_CLOEXEC returns a new owned descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

struct DevTools {
    input: BufReader<File>,
    output: File,
    next_id: u32,
}

impl DevTools {
    fn send(&mut self, session: Option<&str>, method: &str, params: Value) -> io::Result<u32> {
        self.next_id += 1;
        let mut message = json!({ "id": self.next_id, "method": method, "params": params });
        if let Some(session) = session {
            message["sessionId"] = json!(session);
        }
        serde_json::to_writer(&mut self.output, &message)?;
        self.output.write_all(&[0])?;
        Ok(self.next_id)
    }

    fn receive(&mut self) -> io::Result<Value> {
        let mut bytes = Vec::new();
        self.input
            .by_ref()
            .take(1024 * 1024)
            .read_until(0, &mut bytes)?;
        if bytes.pop() != Some(0) {
            return Err(protocol_error());
        }
        Ok(serde_json::from_slice(&bytes)?)
    }

    fn call(&mut self, session: Option<&str>, method: &str, params: Value) -> io::Result<Value> {
        let id = self.send(session, method, params)?;
        loop {
            let mut response = self.receive()?;
            if response["id"] == id {
                if response.get("error").is_some() {
                    return Err(protocol_error());
                }
                return Ok(response["result"].take());
            }
        }
    }
}
