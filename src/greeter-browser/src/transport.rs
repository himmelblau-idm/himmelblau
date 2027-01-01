// SPDX-License-Identifier: MPL-2.0

use crate::{Callback, Challenge, CHROMIUM_EXECUTABLES};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::fs::{self, Permissions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::thread;
use std::time::{Duration, Instant};

pub const SOCKET: &str = "/run/himmelblau-greeter/browser";
const SESSION_DIR: &str = "/run/himmelblau-greeter";
const MAX_MESSAGE: usize = 32 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const GDM_ACCOUNTS: &[&str] = &["gdm", "Debian-gdm", "gdm-greeter"];

#[derive(Deserialize, Serialize)]
pub struct Start {
    pub challenge: Challenge,
    pub greeter_uid: u32,
}

#[derive(Deserialize, Serialize)]
pub enum BrowserResult {
    Callback(Callback),
    Unavailable,
}

pub fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of_val(&credentials) as libc::socklen_t;
    // SAFETY: Both out pointers describe writable objects of the required size.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            std::ptr::from_mut(&mut credentials).cast(),
            &mut len,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    if len as usize != std::mem::size_of_val(&credentials) {
        return Err(io::Error::other("invalid peer credentials"));
    }
    Ok(credentials.uid)
}

fn display_available(executable: impl Fn(&str) -> bool) -> bool {
    (executable("/usr/bin/Xvfb") && executable("/usr/bin/xvfb-run"))
        || (executable("/usr/bin/xwfb-run")
            && executable("/usr/bin/Xwayland")
            && executable("/usr/bin/mutter")
            && executable("/usr/bin/dbus-run-session"))
}

pub fn available() -> bool {
    // GDM's local PAM worker is privileged. An ordinary program using
    // gdm-password as its PAM service cannot negotiate browser sign-in.
    // SAFETY: geteuid takes no arguments and has no preconditions.
    (unsafe { libc::geteuid() == 0 })
        && std::env::var_os("GDM_SESSION_DBUS_ADDRESS").is_some()
        && std::env::var_os("GDM_SESSION_FOR_REAUTH").is_none()
        && std::env::current_exe().is_ok_and(|p| p.ends_with("gdm-session-worker"))
        && CHROMIUM_EXECUTABLES
            .iter()
            .any(|path| std::path::Path::new(path).is_file())
        && display_available(|path| {
            fs::metadata(path).is_ok_and(|m| m.is_file() && m.mode() & 0o111 != 0)
        })
        && fs::symlink_metadata(SOCKET)
            .is_ok_and(|m| m.uid() == 0 && m.file_type().is_socket() && m.mode() & 0o077 == 0)
}

pub fn open(mut challenge: Challenge, prompt: impl FnOnce(&str)) -> io::Result<BrowserResult> {
    if !available() {
        return Ok(BrowserResult::Unavailable);
    }
    challenge.start_budget_if_missing()?;
    if challenge.time_left()?.is_zero() {
        return Ok(BrowserResult::Unavailable);
    }
    let mut control = UnixStream::connect(SOCKET)?;
    if peer_uid(&control)? != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "browser socket peer",
        ));
    }
    let gdm_uids = local_greeter_uids()?;
    if gdm_uids.is_empty() {
        return Ok(BrowserResult::Unavailable);
    }

    let dir = tempfile::Builder::new()
        .prefix("session-")
        .rand_bytes(24)
        .tempdir_in(SESSION_DIR)?;
    let path = dir.path().join("ui");
    let listener = UnixListener::bind(&path)?;
    fs::set_permissions(&path, Permissions::from_mode(0o666))?;
    fs::set_permissions(dir.path(), Permissions::from_mode(0o711))?;
    listener.set_nonblocking(true)?;

    let path = path
        .to_str()
        .ok_or_else(|| io::Error::other("invalid browser socket path"))?;
    prompt(path);
    let deadline = Instant::now() + CONNECT_TIMEOUT.min(challenge.time_left()?);
    let (greeter, greeter_uid) = loop {
        if Instant::now() >= deadline {
            return Ok(BrowserResult::Unavailable);
        }
        match listener.accept() {
            Ok((stream, _)) => {
                let uid = peer_uid(&stream)?;
                if gdm_uids.contains(&uid) {
                    break (stream, uid);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(25))
            }
            Err(e) => return Err(e),
        }
    };
    // Remove the pathname as soon as the authenticated peer is connected.
    drop(listener);
    dir.close()?;

    let remaining = challenge.time_left()?;
    if remaining.is_zero() {
        return Ok(BrowserResult::Unavailable);
    }
    control.set_write_timeout(Some(CONNECT_TIMEOUT.min(remaining)))?;
    send_fd(&control, &greeter)?;
    drop(greeter);
    let start = Start {
        challenge,
        greeter_uid,
    };
    send_message(&mut control, &start)?;
    let remaining = start.challenge.time_left()?;
    if remaining.is_zero() {
        return Ok(BrowserResult::Unavailable);
    }
    control.set_read_timeout(Some(remaining))?;
    read_message(&mut control)
}

fn local_greeter_uids() -> io::Result<Vec<u32>> {
    let passwd = fs::read_to_string("/etc/passwd")?;
    Ok(passwd
        .lines()
        .filter_map(|line| {
            let mut fields = line.split(':');
            if !GDM_ACCOUNTS.contains(&fields.next()?) {
                return None;
            }
            let uid = fields.nth(1)?.parse().ok()?;
            (uid != 0).then_some(uid)
        })
        .collect())
}

// A naturally aligned control buffer for Linux SCM_RIGHTS.
#[repr(C)]
struct Ancillary {
    header: libc::cmsghdr,
    descriptors: [RawFd; 2],
}

fn send_fd(control: &UnixStream, greeter: &UnixStream) -> io::Result<()> {
    let mut data = b'G';
    let mut iov = libc::iovec {
        iov_base: std::ptr::from_mut(&mut data).cast(),
        iov_len: 1,
    };
    let mut ancillary = Ancillary {
        header: libc::cmsghdr {
            cmsg_len: 0,
            cmsg_level: libc::SOL_SOCKET,
            cmsg_type: libc::SCM_RIGHTS,
        },
        descriptors: [greeter.as_raw_fd(), -1],
    };
    // SAFETY: The message points to initialized, live data and ancillary
    // objects. One descriptor is present and remains open for the call.
    let sent = unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        let size = std::mem::size_of::<RawFd>() as u32;
        ancillary.header.cmsg_len = libc::CMSG_LEN(size) as usize;
        msg.msg_control = std::ptr::from_mut(&mut ancillary).cast();
        msg.msg_controllen = libc::CMSG_SPACE(size) as usize;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        libc::sendmsg(control.as_raw_fd(), &msg, libc::MSG_NOSIGNAL)
    };
    match sent {
        1 => Ok(()),
        -1 => Err(io::Error::last_os_error()),
        _ => Err(io::Error::other("incomplete greeter descriptor message")),
    }
}

pub fn receive_greeter(control: &UnixStream) -> io::Result<UnixStream> {
    let mut data = 0u8;
    let mut iov = libc::iovec {
        iov_base: std::ptr::from_mut(&mut data).cast(),
        iov_len: 1,
    };
    let mut ancillary = Ancillary {
        header: libc::cmsghdr {
            cmsg_len: 0,
            cmsg_level: 0,
            cmsg_type: 0,
        },
        descriptors: [-1; 2],
    };
    // SAFETY: Both buffers are live and writable. MSG_CMSG_CLOEXEC keeps
    // newly received descriptors out of any subsequently launched browser.
    let (received, flags) = unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_control = std::ptr::from_mut(&mut ancillary).cast();
        msg.msg_controllen = std::mem::size_of_val(&ancillary);
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        let received = libc::recvmsg(control.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC);
        (received, msg.msg_flags)
    };
    if received < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut descriptors = Vec::new();
    if ancillary.header.cmsg_level == libc::SOL_SOCKET
        && ancillary.header.cmsg_type == libc::SCM_RIGHTS
    {
        for fd in ancillary.descriptors.into_iter().filter(|&fd| fd >= 0) {
            // SAFETY: Only SCM_RIGHTS populates these slots. Linux returns
            // ownership of each newly allocated descriptor.
            descriptors.push(unsafe { OwnedFd::from_raw_fd(fd) });
        }
    }
    if received != 1 || data != b'G' || flags & libc::MSG_CTRUNC != 0 || descriptors.len() != 1 {
        return Err(io::Error::other("invalid greeter descriptor message"));
    }
    let stream = UnixStream::from(
        descriptors
            .pop()
            .ok_or_else(|| io::Error::other("missing greeter descriptor"))?,
    );
    stream.peer_addr()?;
    Ok(stream)
}

pub fn send_message(stream: &mut UnixStream, value: &impl Serialize) -> io::Result<()> {
    let data = serde_json::to_vec(value)?;
    if data.len() > MAX_MESSAGE {
        return Err(io::Error::other("oversize browser message"));
    }
    stream.write_all(&(data.len() as u32).to_be_bytes())?;
    stream.write_all(&data)
}

pub fn read_message<T: DeserializeOwned>(stream: &mut UnixStream) -> io::Result<T> {
    let mut length = [0; 4];
    stream.read_exact(&mut length)?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 || length > MAX_MESSAGE {
        return Err(io::Error::other("invalid browser message length"));
    }
    let mut data = vec![0; length];
    stream.read_exact(&mut data)?;
    Ok(serde_json::from_slice(&data)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_requires_one_complete_backend() {
        let xvfb = ["/usr/bin/Xvfb", "/usr/bin/xvfb-run"];
        let xwayland = [
            "/usr/bin/xwfb-run",
            "/usr/bin/Xwayland",
            "/usr/bin/mutter",
            "/usr/bin/dbus-run-session",
        ];
        assert!(!display_available(|_| false));
        for backend in [xvfb.as_slice(), xwayland.as_slice()] {
            assert!(display_available(|path| backend.contains(&path)));
            for missing in backend {
                assert!(!display_available(|path| {
                    backend.contains(&path) && path != *missing
                }));
            }
        }
        assert!(!display_available(|path| {
            path == "/usr/bin/Xvfb" || path == "/usr/bin/xwfb-run"
        }));
    }

    #[test]
    fn passes_one_connected_socket_over_the_control_connection() {
        let (pam, worker) = UnixStream::pair().unwrap();
        let (mut shell, greeter) = UnixStream::pair().unwrap();
        send_fd(&pam, &greeter).unwrap();
        let mut received = receive_greeter(&worker).unwrap();
        drop(greeter);
        assert_eq!(peer_uid(&received).unwrap(), peer_uid(&shell).unwrap());
        send_message(&mut received, &"frame").unwrap();
        assert_eq!(read_message::<String>(&mut shell).unwrap(), "frame");
    }

    #[test]
    fn rejects_oversize_messages() {
        let (mut left, mut right) = UnixStream::pair().unwrap();
        left.write_all(&u32::MAX.to_be_bytes()).unwrap();
        assert!(read_message::<Start>(&mut right).is_err());
    }
}
