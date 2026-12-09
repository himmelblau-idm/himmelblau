/*
   Unix Azure Entra ID implementation
   Copyright (C) David Mulder <dmulder@samba.org> 2024

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License for more details.

   You should have received a copy of the GNU General Public License
   along with this program.  If not, see <http://www.gnu.org/licenses/>.
*/
use crate::idprovider::interface::Id;
use rusqlite::{params, Connection, OpenFlags, Result};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::unix_proto::NssUser;

#[derive(PartialEq)]
pub enum Mode {
    ReadOnly,
    ReadWrite,
}

const MAX_AGE_SECS: i64 = 48 * 3600;

pub struct NssCache {
    conn: Option<Connection>,
    writable: bool,
}

impl NssCache {
    pub fn new(db_path: &str, mode: &Mode) -> Result<Self> {
        let is_root = unsafe { libc::getuid() } == 0;
        let path = Path::new(db_path);
        let mut writable = false;

        if !path.exists() && is_root && *mode == Mode::ReadWrite {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|_| rusqlite::Error::InvalidPath(parent.into()))?;
                fs::set_permissions(parent, fs::Permissions::from_mode(0o755))
                    .map_err(|_| rusqlite::Error::InvalidPath(parent.into()))?;
            }
        }

        let conn = if path.exists() {
            if is_root && *mode == Mode::ReadWrite {
                writable = true;
                Some(Connection::open(db_path)?)
            } else {
                Some(Connection::open_with_flags(
                    db_path,
                    OpenFlags::SQLITE_OPEN_READ_ONLY,
                )?)
            }
        } else if is_root && *mode == Mode::ReadWrite {
            writable = true;
            let conn = Connection::open(db_path)?;
            conn.execute(
                "CREATE TABLE IF NOT EXISTS nss_passwd (
                    name TEXT PRIMARY KEY,
                    uid INTEGER NOT NULL,
                    gid INTEGER NOT NULL,
                    gecos TEXT NOT NULL,
                    homedir TEXT NOT NULL,
                    shell TEXT NOT NULL,
                    last_updated INTEGER NOT NULL
                 )",
                [],
            )?;
            fs::set_permissions(db_path, fs::Permissions::from_mode(0o644))
                .map_err(|_| rusqlite::Error::InvalidPath(db_path.into()))?;
            Some(conn)
        } else {
            None
        };

        Ok(NssCache { conn, writable })
    }

    pub fn insert_user(&self, user: &NssUser) -> Result<()> {
        if let Some(conn) = &self.conn {
            if self.writable {
                if !user.cacheable {
                    // A lookup-only result must also invalidate older fallback rows.
                    conn.execute(
                        "DELETE FROM nss_passwd WHERE name = ?1 OR uid = ?2",
                        params![user.name, user.uid],
                    )?;
                    return Ok(());
                }
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs() as i64;

                let _ = conn.execute(
                    "INSERT OR REPLACE INTO nss_passwd (name, uid, gid, gecos, homedir, shell, last_updated)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![
                        user.name,
                        user.uid,
                        user.gid,
                        user.gecos,
                        user.homedir,
                        user.shell,
                        now
                    ],
                );
            }
        }
        Ok(())
    }

    pub(crate) fn has_canonical_user(&self, upn: &str) -> Result<bool> {
        let Some(conn) = &self.conn else {
            return Ok(false);
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        conn.query_row(
            "SELECT EXISTS (
                SELECT 1 FROM nss_passwd
                WHERE name = ?1 COLLATE NOCASE AND last_updated >= ?2
            )",
            params![upn, now - MAX_AGE_SECS],
            |row| row.get(0),
        )
    }

    pub fn get_user(&self, id: &Id) -> Option<NssUser> {
        self.conn.as_ref()?;

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;

        let (query, param) = match id {
            Id::Name(n) => (
                "SELECT name, uid, gid, gecos, homedir, shell, last_updated
                FROM nss_passwd WHERE name = ?1",
                n as &dyn rusqlite::ToSql,
            ),
            Id::Gid(uid) => (
                "SELECT name, uid, gid, gecos, homedir, shell, last_updated
                FROM nss_passwd WHERE uid = ?1",
                uid as &dyn rusqlite::ToSql,
            ),
        };

        if let Some(conn) = &self.conn {
            let mut stmt = conn.prepare(query).ok()?;
            let mut rows = stmt.query([param]).ok()?;
            if let Ok(Some(row)) = rows.next() {
                let last_updated: i64 = row.get(6).ok()?;
                if now - last_updated > MAX_AGE_SECS {
                    return None;
                }

                Some(NssUser {
                    name: row.get(0).ok()?,
                    uid: row.get(1).ok()?,
                    gid: row.get(2).ok()?,
                    gecos: row.get(3).ok()?,
                    homedir: row.get(4).ok()?,
                    shell: row.get(5).ok()?,
                    cacheable: true,
                })
            } else {
                None
            }
        } else {
            None
        }
    }

    pub fn get_users(&self) -> Vec<NssUser> {
        let mut users = Vec::new();
        if self.conn.is_none() {
            return users;
        }

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;

        if let Some(conn) = &self.conn {
            let mut stmt = match conn.prepare(
                "SELECT name, uid, gid, gecos, homedir, shell, last_updated FROM nss_passwd",
            ) {
                Ok(stmt) => stmt,
                Err(_) => return users,
            };

            let rows = stmt.query_map([], |row| {
                let last_updated: i64 = row.get(6)?;
                if now - last_updated <= MAX_AGE_SECS {
                    Ok(Some(NssUser {
                        name: row.get(0)?,
                        uid: row.get(1)?,
                        gid: row.get(2)?,
                        gecos: row.get(3)?,
                        homedir: row.get(4)?,
                        shell: row.get(5)?,
                        cacheable: true,
                    }))
                } else {
                    Ok(None)
                }
            });

            if let Ok(mapped_rows) = rows {
                for user in mapped_rows.flatten().flatten() {
                    users.push(user);
                }
            }
        }

        users
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::NssCache;
    use crate::idprovider::interface::Id;
    use crate::unix_proto::NssUser;
    use rusqlite::Connection;

    fn test_cache() -> NssCache {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE nss_passwd (
                name TEXT PRIMARY KEY, uid INTEGER, gid INTEGER, gecos TEXT,
                homedir TEXT, shell TEXT, last_updated INTEGER
            )",
        )
        .unwrap();
        NssCache {
            conn: Some(conn),
            writable: true,
        }
    }

    fn test_user() -> NssUser {
        NssUser {
            name: "user@example.com".to_string(),
            uid: 2000,
            gid: 2000,
            gecos: String::new(),
            homedir: "/home/user".to_string(),
            shell: "/bin/sh".to_string(),
            cacheable: false,
        }
    }

    #[test]
    fn retained_canonical_name_reserves_short_name_until_expiry() {
        let cache = test_cache();
        let mut user = test_user();
        user.cacheable = true;
        cache.insert_user(&user).unwrap();

        assert!(cache.has_canonical_user("USER@example.com").unwrap());
        assert!(!cache.has_canonical_user("user@other.example").unwrap());
        cache
            .conn
            .as_ref()
            .unwrap()
            .execute("UPDATE nss_passwd SET last_updated = 0", [])
            .unwrap();
        assert!(!cache.has_canonical_user("user@example.com").unwrap());
    }

    #[test]
    fn lookup_only_user_does_not_enter_fallback_cache() {
        let cache = test_cache();
        let mut user = test_user();
        let id = Id::Name(user.name.clone());

        cache.insert_user(&user).unwrap();
        assert!(cache.get_user(&id).is_none());
        user.cacheable = true;
        cache.insert_user(&user).unwrap();
        assert!(cache.get_user(&id).is_some());
    }

    #[test]
    fn lookup_only_user_evicts_matching_fallback_rows() {
        for (name, uid) in [
            ("user@example.com", 2000),
            ("user@example.com", 3000),
            ("renamed@example.com", 2000),
        ] {
            let cache = test_cache();
            let mut user = test_user();
            user.cacheable = true;
            let cached_name = Id::Name(user.name.clone());
            let cached_uid = Id::Gid(user.uid);
            cache.insert_user(&user).unwrap();
            assert!(cache.get_user(&cached_name).is_some());
            assert!(cache.get_user(&cached_uid).is_some());

            let mut unrelated = test_user();
            unrelated.name = "unrelated@example.com".to_string();
            unrelated.uid = 4000;
            unrelated.gid = 4000;
            unrelated.cacheable = true;
            cache.insert_user(&unrelated).unwrap();

            user.name = name.to_string();
            user.uid = uid;
            user.cacheable = false;
            cache.insert_user(&user).unwrap();

            assert!(cache.get_user(&cached_name).is_none());
            assert!(cache.get_user(&cached_uid).is_none());
            assert!(cache.get_user(&Id::Name(user.name.clone())).is_none());
            assert!(cache.get_user(&Id::Gid(user.uid)).is_none());
            assert!(cache.get_user(&Id::Name(unrelated.name.clone())).is_some());
            assert!(cache.get_user(&Id::Gid(unrelated.uid)).is_some());
            let users = cache.get_users();
            assert_eq!(users.len(), 1);
            assert_eq!(users[0].name, unrelated.name);
        }
    }
}
