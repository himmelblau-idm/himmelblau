// SPDX-License-Identifier: MPL-2.0

use crate::{
    chromium::{Browser, BrowserEvent},
    display::Display,
    xlib::XConnection,
};
use greeter_browser::transport::{
    peer_uid, read_message, receive_greeter, send_message, BrowserResult, Start,
};
use greeter_browser::TIMEOUT;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::mpsc::{self, TryRecvError};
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
    let display = XConnection::open()?;
    let mut browser = Browser::launch(&home)?;
    let (callback_tx, callback_rx) = mpsc::channel();
    let (event_tx, event_rx) = mpsc::channel();
    thread::spawn(move || {
        let result = browser.wait_for_callback(start.challenge, |event| {
            let _ = event_tx.send(event);
        });
        drop(browser);
        let _ = callback_tx.send(result);
    });

    let input = greeter.try_clone()?;
    let (input_tx, input_rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = input_tx.send(replay_input(input));
    });
    greeter.set_write_timeout(Some(Duration::from_secs(2)))?;
    let frame_interval = Duration::from_millis(67);
    let mut next_frame = Instant::now();
    let expires = next_frame + TIMEOUT;
    let mut previous = Vec::new();
    let mut capture_window = None;
    loop {
        match callback_rx.try_recv() {
            Ok(result) => return result.map(BrowserResult::Callback),
            Err(TryRecvError::Disconnected) => return Ok(BrowserResult::Unavailable),
            Err(TryRecvError::Empty) => (),
        }
        for event in event_rx.try_iter() {
            match event {
                BrowserEvent::Origin(origin) if origin.len() <= 512 => {
                    let length = (origin.len() as u32) | (1 << 31);
                    greeter.write_all(&length.to_be_bytes())?;
                    greeter.write_all(origin.as_bytes())?;
                }
                BrowserEvent::Origin(_) => (),
                BrowserEvent::FirstPaint(window) => capture_window = Some(window),
            }
        }
        let now = Instant::now();
        if now >= expires || closed(control)? {
            return Ok(BrowserResult::Unavailable);
        }
        if now >= next_frame {
            if let Some(window) = capture_window {
                let frame = display.pixels(window)?;
                if frame != previous {
                    greeter.write_all(&(frame.len() as u32).to_be_bytes())?;
                    greeter.write_all(&frame)?;
                    previous = frame;
                }
            }
            next_frame = Instant::now() + frame_interval;
        }
        match input_rx.recv_timeout(next_frame.saturating_duration_since(Instant::now())) {
            Ok(result) => return result.map(|()| BrowserResult::Unavailable),
            Err(mpsc::RecvTimeoutError::Timeout) => (),
            Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(BrowserResult::Unavailable),
        }
    }
}

fn replay_input(mut greeter: UnixStream) -> io::Result<()> {
    // A slow capture or frame write must not hold a key down on the X server.
    let mut display = Display::open()?;
    let mut message = [0; 8];
    while greeter.read_exact(&mut message).is_ok() {
        display.input(message)?;
    }
    Ok(())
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
