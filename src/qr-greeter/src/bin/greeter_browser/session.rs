// SPDX-License-Identifier: MPL-2.0

use crate::{chromium::Browser, display::Display};
use greeter_browser::transport::{
    peer_uid, read_message, receive_greeter, send_message, BrowserPage, BrowserResult, Start,
};
use greeter_browser::TIMEOUT;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::mpsc::{self, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub fn run() -> io::Result<()> {
    // Require a transient systemd UID per session. A static account returned
    // by NSS must never cause two browser instances to share an identity.
    // SAFETY: geteuid takes no arguments and has no preconditions.
    if !(61184..=65519).contains(&unsafe { libc::geteuid() }) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "browser did not receive a per-session UID",
        ));
    }

    // SAFETY: systemd passes the connected control socket on stdin. Duplicate
    // it with close-on-exec so Chromium and its children cannot inherit it.
    let control = unsafe { libc::fcntl(0, libc::F_DUPFD_CLOEXEC, 5) };
    if control < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful fcntl returned a new, owned descriptor.
    let mut control = UnixStream::from(unsafe { OwnedFd::from_raw_fd(control) });
    if peer_uid(&control)? != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "PAM socket peer",
        ));
    }
    control.set_read_timeout(Some(Duration::from_secs(20)))?;
    control.set_write_timeout(Some(Duration::from_secs(2)))?;
    let mut greeter = receive_greeter(&control)?;
    let start: Start = read_message(&mut control)?;
    if start.greeter_uid == 0 || peer_uid(&greeter)? != start.greeter_uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "GDM socket peer",
        ));
    }
    let callback = drive(&control, &mut greeter, start);
    // EOF also closes the Shell modal if either process exits unexpectedly.
    let _ = greeter.shutdown(std::net::Shutdown::Both);
    drop(greeter);
    send_message(
        &mut control,
        &callback.unwrap_or(BrowserResult::Unavailable),
    )
}

fn drive(
    control: &UnixStream,
    greeter: &mut UnixStream,
    start: Start,
) -> io::Result<BrowserResult> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| io::Error::other("private browser home is missing"))?;
    let mut display = Display::open()?;
    let mut browser = Browser::launch(&home)?;
    greeter.set_write_timeout(Some(Duration::from_secs(2)))?;
    let can_switch = match &start.challenge {
        BrowserPage::Authorization(_) => true,
        BrowserPage::DeviceCode(code) => {
            if !code.validate() {
                return Ok(BrowserResult::Unavailable);
            }
            let length = (code.user_code.len() as u32) | (1 << 30);
            greeter.write_all(&length.to_be_bytes())?;
            greeter.write_all(code.user_code.as_bytes())?;
            false
        }
    };
    let (callback_tx, callback_rx) = mpsc::channel();
    let origin_update = Arc::new(Mutex::new(None));
    let latest_origin = Arc::clone(&origin_update);
    thread::spawn(move || {
        let result = browser.wait_for_callback(start.challenge, |origin| {
            if let Ok(mut update) = latest_origin.lock() {
                *update = Some(origin);
            }
        });
        drop(browser);
        let _ = callback_tx.send(result);
    });

    let mut input = greeter.try_clone()?;
    let (input_tx, input_rx) = mpsc::sync_channel(128);
    thread::spawn(move || {
        let mut message = [0; 8];
        while input.read_exact(&mut message).is_ok() {
            if input_tx.send(message).is_err() {
                break;
            }
        }
    });
    let frame_interval = Duration::from_millis(67);
    let mut next_frame = Instant::now();
    let expires = next_frame + TIMEOUT;
    let mut previous = Vec::new();
    loop {
        match callback_rx.try_recv() {
            Ok(result) => return result.map(BrowserResult::Callback),
            Err(TryRecvError::Disconnected) => return Ok(BrowserResult::Unavailable),
            Err(TryRecvError::Empty) => (),
        }
        let origin = origin_update
            .lock()
            .ok()
            .and_then(|mut update| update.take());
        if let Some(origin) = origin {
            let bytes = origin.as_bytes();
            if bytes.len() <= 512 {
                let length = (bytes.len() as u32) | (1 << 31);
                greeter.write_all(&length.to_be_bytes())?;
                greeter.write_all(bytes)?;
            }
        }
        let now = Instant::now();
        if now >= expires || closed(control)? {
            return Ok(BrowserResult::Unavailable);
        }
        if now >= next_frame {
            let frame = display.pixels()?;
            if frame != previous {
                greeter.write_all(&(frame.len() as u32).to_be_bytes())?;
                greeter.write_all(&frame)?;
                previous = frame;
            }
            next_frame = now + frame_interval;
        }
        match input_rx.recv_timeout(next_frame.saturating_duration_since(Instant::now())) {
            Ok([3, 0, 0, 0, 0, 0, 0, 0]) if can_switch => return Ok(BrowserResult::DeviceCode),
            Ok(message) => display.input(message)?,
            Err(mpsc::RecvTimeoutError::Timeout) => (),
            Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(BrowserResult::Unavailable),
        }
    }
}

fn closed(stream: &UnixStream) -> io::Result<bool> {
    let mut poll = libc::pollfd {
        fd: stream.as_raw_fd(),
        events: libc::POLLRDHUP,
        revents: 0,
    };
    // SAFETY: the pointer covers one initialized pollfd and remains valid for the call.
    let ret = unsafe { libc::poll(&mut poll, 1, 0) };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(poll.revents != 0)
}
