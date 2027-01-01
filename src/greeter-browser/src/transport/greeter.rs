// SPDX-License-Identifier: MPL-2.0

use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use zbus::{OwnedObjectPath, Proxy};

const PROVIDER: &str = "/run/systemd/userdb/org.gnome.DisplayManager";
const LOGIN: &str = "org.freedesktop.login1";
const GDM: &str = "org.gnome.DisplayManager";
const TIMEOUT: Duration = Duration::from_millis(300);

// An inaccessible or invalid provider is not evidence of a legacy GDM.
pub(super) fn service_present() -> std::io::Result<bool> {
    match std::fs::symlink_metadata(PROVIDER) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

// Query the local display manager, not the userdb multiplexer or general NSS.
async fn managed_uid(name: &str) -> Option<u32> {
    let mut socket = UnixStream::connect(PROVIDER).await.ok()?;
    if socket.peer_cred().ok()?.uid() != 0 {
        return None;
    }
    let request = serde_json::json!({
        "method": "io.systemd.UserDatabase.GetUserRecord",
        "parameters": {"service": GDM, "userName": name}
    });
    socket
        .write_all(request.to_string().as_bytes())
        .await
        .ok()?;
    socket.write_all(&[0]).await.ok()?;
    let mut bytes = Vec::new();
    BufReader::new(socket.take(16384))
        .read_until(0, &mut bytes)
        .await
        .ok()?;
    parse_record(&bytes, name)
}

// GDM's dynamic user store appends canonical decimal suffixes starting at 2.
// This is only a candidate filter, never authorization by name alone.
fn greeter_name(name: &str) -> bool {
    name == "gdm-greeter"
        || name.strip_prefix("gdm-greeter-").is_some_and(|suffix| {
            !suffix.starts_with('0')
                && suffix.bytes().all(|b| b.is_ascii_digit())
                && suffix.parse::<u32>().is_ok_and(|n| n >= 2)
        })
}

fn parse_record(bytes: &[u8], name: &str) -> Option<u32> {
    let reply: serde_json::Value = serde_json::from_slice(bytes.strip_suffix(&[0])?).ok()?;
    let record = &reply["parameters"]["record"];
    if reply.get("error").is_some()
        || reply.get("continues").is_some_and(|value| value != false)
        || record["service"] != GDM
        || !greeter_name(name)
        || record["userName"] != name
        || record["disposition"] != "dynamic"
    {
        return None;
    }
    let uid = u32::try_from(record["uid"].as_u64()?).ok()?;
    (uid != 0 && uid != u32::MAX).then_some(uid)
}

type Entry = (String, u32, String, String, OwnedObjectPath);

fn candidate(entries: Vec<Entry>, expected_seat: Option<&str>) -> Option<Entry> {
    // Without a PAM seat, never guess between multiple seated greeters.
    let mut matches = entries.iter().filter(|(_, _, name, seat, _)| {
        !seat.is_empty() && expected_seat.is_none_or(|s| s == seat) && greeter_name(name)
    });
    let entry = matches.next()?;
    if matches.next().is_some()
        || entries
            .iter()
            .filter(|(_, uid, _, seat, _)| *uid == entry.1 && !seat.is_empty())
            .count()
            != 1
    {
        return None;
    }
    Some(entry.clone())
}

async fn active(expected_seat: Option<&str>) -> Option<Greeter> {
    // Use the local system bus, never an address inherited from the caller.
    let bus = zbus::connection::Builder::address("unix:path=/run/dbus/system_bus_socket")
        .method_timeout(TIMEOUT)
        .build()
        .await
        .ok()?;
    let manager = Proxy::new(
        &bus,
        LOGIN,
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
    )
    .await
    .ok()?;
    let entries: Vec<Entry> = manager
        .call_with_flags("ListSessions", zbus::proxy::MethodFlags::NO_AUTO_START, &())
        .await
        .ok()??;
    let (id, user, name, seat, path) = candidate(entries, expected_seat)?;
    let uid = managed_uid(&name).await?;
    if uid != user {
        return None;
    }
    let session = Proxy::new(&bus, LOGIN, path.as_str(), "org.freedesktop.login1.Session")
        .await
        .ok()?;
    let (seat_name, seat_path): (String, OwnedObjectPath) =
        session.get_property("Seat").await.ok()?;
    if seat != seat_name {
        return None;
    }
    let service: String = session.get_property("Service").await.ok()?;
    let class: String = session.get_property("Class").await.ok()?;
    let kind: String = session.get_property("Type").await.ok()?;
    let display = Session {
        id: &id,
        uid: user,
        name: &name,
        seat: &seat,
        service: &service,
        class: &class,
        kind: &kind,
        active: session.get_property("Active").await.ok()?,
        remote: session.get_property("Remote").await.ok()?,
    };
    let owner = Proxy::new(
        &bus,
        LOGIN,
        seat_path.as_str(),
        "org.freedesktop.login1.Seat",
    )
    .await
    .ok()?;
    let (active_id, active_path): (String, OwnedObjectPath) =
        owner.get_property("ActiveSession").await.ok()?;
    if active_id != id || active_path != path {
        return None;
    }
    select(&[display], uid)
}

// Bound the entire lookup, including connect and D-Bus authentication, not
// just each method. The PAM transport is synchronous; never nest runtimes.
pub(super) fn current(budget: Duration, expected_seat: Option<&str>) -> Option<Greeter> {
    if budget.is_zero() || tokio::runtime::Handle::try_current().is_ok() {
        return None;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .ok()?;
    runtime.block_on(async {
        tokio::time::timeout(budget.min(TIMEOUT), active(expected_seat))
            .await
            .ok()
            .flatten()
    })
}

/// A local display-manager identity, never an account supplied by general NSS.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Greeter {
    uid: u32,
    session: String,
    seat: String,
}

impl Greeter {
    pub(super) fn matches(&self, peer: u32, budget: Duration, expected_seat: Option<&str>) -> bool {
        peer == self.uid && current(budget, expected_seat).as_ref() == Some(self)
    }
}

/// Only accept a single active local GDM display. Shell may run under the
/// user's service manager rather than the logind session scope.
struct Session<'a> {
    id: &'a str,
    uid: u32,
    name: &'a str,
    seat: &'a str,
    service: &'a str,
    class: &'a str,
    kind: &'a str,
    active: bool,
    remote: bool,
}

fn select(sessions: &[Session<'_>], managed_uid: u32) -> Option<Greeter> {
    let mut displays = sessions
        .iter()
        .filter(|s| s.active && !s.remote && s.class == "greeter");
    let s = displays.next()?;
    if displays.next().is_some()
        || s.uid == 0
        || s.uid != managed_uid
        || !greeter_name(s.name)
        || s.id.is_empty()
        || s.seat.is_empty()
        || s.service != "gdm-launch-environment"
        || !matches!(s.kind, "x11" | "wayland")
    {
        return None;
    }
    Some(Greeter {
        uid: s.uid,
        session: s.id.to_owned(),
        seat: s.seat.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbered_names_require_exact_provider_agreement() {
        let mut bytes = serde_json::json!({"parameters":{"record":{
            "service":GDM,"userName":"gdm-greeter-2","uid":60579,"disposition":"dynamic"
        }}})
        .to_string()
        .into_bytes();
        bytes.push(0);
        assert_eq!(parse_record(&bytes, "gdm-greeter-2"), Some(60579));
        assert_eq!(parse_record(&bytes, "gdm-greeter"), None);
        assert_eq!(parse_record(&bytes, "gdm-greeter-3"), None);
        assert!(select(
            &[Session {
                name: "gdm-greeter-2",
                ..local()
            }],
            60578
        )
        .is_some());
        for suffix in [
            "",
            "0",
            "1",
            "02",
            "+2",
            "-2",
            "2x",
            "4294967296",
            "1234567890123456",
        ] {
            assert!(!greeter_name(&format!("gdm-greeter-{suffix}")));
        }
    }

    #[test]
    fn seat_selection_rejects_ambiguity_and_uid_reuse() {
        let entry = |uid, name: &str, seat: &str| -> Entry {
            (
                format!("c{uid}"),
                uid,
                name.into(),
                seat.into(),
                OwnedObjectPath::try_from("/example").unwrap(),
            )
        };
        let first = entry(60578, "gdm-greeter", "seat0");
        let second = entry(60579, "gdm-greeter-2", "seat1");
        let both = vec![first.clone(), second.clone()];
        assert_eq!(candidate(both.clone(), Some("seat1")), Some(second.clone()));
        assert_eq!(candidate(vec![second.clone()], None), Some(second.clone()));
        assert!(candidate(both.clone(), None).is_none());
        assert!(candidate(both.clone(), Some("")).is_none());
        assert!(candidate(both, Some("seat2")).is_none());
        assert!(candidate(
            vec![first.clone(), entry(60579, "gdm-greeter-2", "seat0")],
            Some("seat0")
        )
        .is_none());
        assert!(candidate(vec![first, entry(60578, "other", "seat1")], Some("seat0")).is_none());
    }

    #[test]
    fn rejects_incomplete_or_untrusted_records() {
        let mut reply = serde_json::json!({"parameters": {"record": {
            "userName": "gdm-greeter", "disposition": "dynamic", "uid": 60578, "service": GDM
        }}});
        let parse = |value: &serde_json::Value| {
            let mut bytes = value.to_string().into_bytes();
            bytes.push(0);
            parse_record(&bytes, "gdm-greeter")
        };
        assert_eq!(parse(&reply), Some(60578));
        assert_eq!(
            parse_record(reply.to_string().as_bytes(), "gdm-greeter"),
            None
        );
        assert_eq!(parse_record(b"bad JSON\0", "gdm-greeter"), None);
        for (key, value) in [
            ("userName", serde_json::json!("user")),
            ("service", serde_json::json!("other")),
            ("disposition", serde_json::json!("regular")),
            ("uid", serde_json::json!(0)),
            ("uid", serde_json::json!(u32::MAX)),
            ("uid", serde_json::json!(u64::MAX)),
            ("uid", serde_json::Value::Null),
        ] {
            let mut invalid = reply.clone();
            invalid["parameters"]["record"][key] = value;
            assert_eq!(parse(&invalid), None);
        }
        reply["continues"] = serde_json::json!(true);
        assert_eq!(parse(&reply), None);
        reply["continues"] = serde_json::json!(false);
        reply["error"] = serde_json::json!("unknown");
        assert_eq!(parse(&reply), None);
    }

    fn local() -> Session<'static> {
        Session {
            id: "c1",
            uid: 60578,
            name: "gdm-greeter",
            seat: "seat0",
            service: "gdm-launch-environment",
            class: "greeter",
            kind: "wayland",
            active: true,
            remote: false,
        }
    }

    #[test]
    fn requires_one_local_managed_greeter() {
        assert!(select(&[local()], 60578).is_some());
        assert!(select(
            &[Session {
                kind: "x11",
                ..local()
            }],
            60578
        )
        .is_some());
        assert!(select(&[], 60578).is_none());
        assert!(select(&[local()], 42).is_none());
        assert!(select(&[Session { uid: 0, ..local() }], 0).is_none());
        assert!(select(
            &[
                local(),
                Session {
                    id: "c2",
                    seat: "seat1",
                    ..local()
                }
            ],
            60578
        )
        .is_none());
    }

    #[test]
    fn rejects_unrelated_sessions_even_when_uid_matches() {
        for session in [
            Session {
                active: false,
                ..local()
            },
            Session {
                remote: true,
                ..local()
            },
            Session {
                class: "user",
                ..local()
            },
            Session {
                name: "other",
                ..local()
            },
            Session {
                service: "login",
                ..local()
            },
            Session {
                kind: "tty",
                ..local()
            },
            Session {
                seat: "",
                ..local()
            },
            Session { id: "", ..local() },
        ] {
            assert!(select(&[session], 60578).is_none());
        }
    }

    #[test]
    fn distinguish_session_or_seat_replacement() {
        let before = select(&[local()], 60578).unwrap();
        for changed in [
            Session {
                id: "c2",
                ..local()
            },
            Session {
                seat: "seat1",
                ..local()
            },
        ] {
            assert_ne!(
                select(&[changed], 60578),
                Some(Greeter {
                    uid: before.uid,
                    session: before.session.clone(),
                    seat: before.seat.clone()
                })
            );
        }
    }
}
