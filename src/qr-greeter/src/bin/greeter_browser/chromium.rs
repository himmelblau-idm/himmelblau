// SPDX-License-Identifier: MPL-2.0

use crate::xlib::{Window, XConnection};
use greeter_browser::{
    is_callback, redirect_endpoint, Callback, Challenge, CHROMIUM_EXECUTABLES, HEIGHT, WIDTH,
};
use nix::unistd::pipe2;
use serde_json::{json, Value};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const START_PAGE_TITLE: &str = "Himmelblau greeter browser";
const START_PAGE: &str = "about:blank";

pub struct Browser {
    child: Child,
    devtools: DevTools,
}

pub enum BrowserEvent {
    Navigating,
    Origin(String),
    FirstPaint(Window),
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
                "--no-startup-window",
                "--kiosk",
                "--no-first-run",
                "--no-default-browser-check",
                "--noerrdialogs",
                "--disable-background-networking",
                "--disable-component-update",
                "--disable-sync",
                "--disable-extensions",
                "--disable-back-forward-cache",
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
        start: Challenge,
        mut report: impl FnMut(BrowserEvent) -> io::Result<()>,
    ) -> io::Result<Callback> {
        let endpoint = redirect_endpoint(&start.redirect_uri).ok_or_else(protocol_error)?;
        let authorize = redirect_endpoint_without_query(&start.authorize_url)?;
        let created = self.devtools.call(
            None,
            "Target.createTarget",
            json!({ "url": START_PAGE, "newWindow": true }),
        )?;
        let target = created["targetId"].as_str().ok_or_else(protocol_error)?;
        let browser_window = self.devtools.call(
            None,
            "Browser.getWindowForTarget",
            json!({ "targetId": target }),
        )?;
        let window_id = browser_window["windowId"]
            .as_i64()
            .ok_or_else(protocol_error)?;
        self.devtools.call(
            None,
            "Browser.setWindowBounds",
            json!({ "windowId": window_id, "bounds": { "windowState": "fullscreen" } }),
        )?;
        let attached = self.devtools.call(
            None,
            "Target.attachToTarget",
            json!({ "targetId": target, "flatten": true }),
        )?;
        let session = attached["sessionId"].as_str().ok_or_else(protocol_error)?;
        self.devtools
            .call(Some(session), "Page.bringToFront", json!({}))?;
        let title = self.devtools.call(
            Some(session),
            "Runtime.evaluate",
            json!({
                "expression": format!("location.href === 'about:blank' && (document.title = '{START_PAGE_TITLE}')"),
                "returnByValue": true
            }),
        )?;
        if title["result"]["value"] != START_PAGE_TITLE {
            return Err(protocol_error());
        }
        let capture_window = wait_for_window()?;
        let tree = self
            .devtools
            .call(Some(session), "Page.getFrameTree", json!({}))?;
        let top_frame = tree["frameTree"]["frame"]["id"]
            .as_str()
            .ok_or_else(protocol_error)?;
        self.devtools
            .call(Some(session), "Page.enable", json!({}))?;
        self.devtools
            .call(Some(session), "Network.enable", json!({}))?;
        self.devtools.call(
            Some(session),
            "Page.setLifecycleEventsEnabled",
            json!({ "enabled": true }),
        )?;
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
                    { "urlPattern": "http:*" },
                    { "urlPattern": "file:*" }
                ]
            }),
        )?;
        self.devtools.call(
            None,
            "Target.setDiscoverTargets",
            json!({ "discover": true, "filter": [{ "type": "page" }] }),
        )?;
        // Pause secondary pages before their renderer runs. Discovery also
        // reports page targets that Chromium creates without auto-attaching.
        self.devtools.call(
            None,
            "Target.setAutoAttach",
            json!({
                "autoAttach": true,
                "waitForDebuggerOnStart": true,
                "flatten": true,
                "filter": [{ "type": "page" }]
            }),
        )?;
        let targets = self.devtools.call(None, "Target.getTargets", json!({}))?;
        let pages = targets["targetInfos"]
            .as_array()
            .ok_or_else(protocol_error)?;
        if pages
            .iter()
            .any(|page| page["type"] == "page" && page["targetId"] != target)
        {
            return Err(io::Error::other("Chromium opened another page"));
        }
        // Page.navigate replies after navigation starts, which can require an
        // answer to Fetch.requestPaused first.
        let navigate =
            self.devtools
                .send(Some(session), "Page.navigate", json!({ "url": authorize }))?;

        let mut loader = None;
        let mut painted = false;
        let mut navigating = true;
        loop {
            let event = self.devtools.receive()?;
            let params = &event["params"];
            let this_session = event["sessionId"] == session;
            if event["id"] == navigate
                && (event.get("error").is_some()
                    || event["result"]["errorText"].is_string()
                    || event["result"]["isDownload"] == true)
            {
                return Err(io::Error::other("The browser navigation did not start"));
            }
            match event["method"].as_str() {
                Some("Inspector.detached" | "Inspector.targetCrashed") if this_session => {
                    return Err(protocol_error());
                }
                Some("Target.detachedFromTarget") if params["sessionId"] == session => {
                    return Err(protocol_error());
                }
                Some("Target.targetDestroyed" | "Target.targetCrashed")
                    if params["targetId"] == target =>
                {
                    return Err(protocol_error());
                }
                Some("Network.responseReceived")
                    if this_session
                        && params["frameId"] == top_frame
                        && params["type"] == "Document"
                        && matches!(params["response"]["status"].as_u64(), Some(204 | 205)) =>
                {
                    return Err(io::Error::other(
                        "The browser navigation returned no document",
                    ));
                }
                Some("Target.attachedToTarget" | "Target.targetCreated") => {
                    let page = &params["targetInfo"];
                    if page["type"] == "page" && page["targetId"] != target {
                        let id = page["targetId"].as_str().ok_or_else(protocol_error)?;
                        self.devtools.send(
                            None,
                            "Target.closeTarget",
                            json!({ "targetId": id }),
                        )?;
                    } else if params["waitingForDebugger"] == true && page["targetId"] == target {
                        let attached = params["sessionId"].as_str().ok_or_else(protocol_error)?;
                        self.devtools.send(
                            Some(attached),
                            "Runtime.runIfWaitingForDebugger",
                            json!({}),
                        )?;
                    }
                }
                _ => (),
            }
            if this_session
                && event["method"] == "Page.frameStartedNavigating"
                && params["frameId"] == top_frame
                && !matches!(
                    params["navigationType"].as_str(),
                    Some("sameDocument" | "historySameDocument")
                )
                && !navigating
            {
                report(BrowserEvent::Navigating)?;
                navigating = true;
                loader = None;
                painted = false;
            }
            if this_session && event["method"] == "Page.frameNavigated" {
                let frame = &event["params"]["frame"];
                if frame["id"] == top_frame {
                    if frame["unreachableUrl"]
                        .as_str()
                        .is_some_and(|url| !url.is_empty())
                    {
                        return Err(io::Error::other("The sign-in page could not be reached"));
                    }
                    let url = frame["url"].as_str().and_then(greeter_browser::parse_url);
                    if let Some(url) = url.filter(|url| url.scheme() == "https") {
                        let next_loader = frame["loaderId"].as_str().ok_or_else(protocol_error)?;
                        if loader.as_deref() == Some(next_loader) {
                            continue;
                        }
                        if !navigating {
                            return Err(io::Error::other("Unexpected browser navigation"));
                        }
                        navigating = false;
                        painted = false;
                        loader = Some(next_loader.to_owned());
                        report(BrowserEvent::Origin(url.origin().ascii_serialization()))?;
                    } else if frame["url"] != START_PAGE || loader.is_some() {
                        return Err(io::Error::other("Chromium left the sign-in page"));
                    }
                }
            }
            if !painted
                && this_session
                && event["method"] == "Page.lifecycleEvent"
                && params["frameId"] == top_frame
                && loader.as_deref().is_some_and(|id| params["loaderId"] == id)
                && params["name"] == "firstContentfulPaint"
            {
                painted = true;
                report(BrowserEvent::FirstPaint(capture_window))?;
            }
            if event["method"] != "Fetch.requestPaused" || !this_session {
                continue;
            }
            let id = params["requestId"].as_str().ok_or_else(protocol_error)?;
            let raw_url = params["request"]["url"]
                .as_str()
                .ok_or_else(protocol_error)?;
            let parsed = greeter_browser::parse_url(raw_url);
            let is_redirect = parsed
                .as_ref()
                .is_some_and(|url| is_callback(url, &endpoint));
            if is_redirect && params["frameId"] == top_frame {
                // The worker terminates Chromium with the callback still paused.
                return Ok(Callback(raw_url.to_string()));
            }
            if !is_redirect && parsed.is_some_and(|url| url.scheme() == "https") {
                if params["frameId"] == top_frame
                    && params["resourceType"] == "Document"
                    && !navigating
                {
                    // Pause capture before Chromium can paint a different document.
                    report(BrowserEvent::Navigating)?;
                    navigating = true;
                    loader = None;
                    painted = false;
                }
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

fn wait_for_window() -> io::Result<Window> {
    // Identify the X11 surface while it still displays the local startup page.
    // DevTools target IDs do not identify a window on the private X server.
    let display = XConnection::open()?;
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(window) = display.find_window(START_PAGE_TITLE)? {
            return Ok(window);
        }
        if Instant::now() >= deadline {
            return Err(io::Error::other("Chromium sign-in window unavailable"));
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn redirect_endpoint_without_query(uri: &str) -> io::Result<&str> {
    let mut parsed = greeter_browser::parse_url(uri).ok_or_else(protocol_error)?;
    parsed.set_query(None);
    if parsed.scheme() == "https" && redirect_endpoint(parsed.as_str()).is_some() {
        Ok(uri)
    } else {
        Err(protocol_error())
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
