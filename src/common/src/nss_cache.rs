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

pub struct NssCache {
    conn: Option<Connection>,
    writable: bool,
}

impl NssCache {
    pub fn new(db_path: &str, mode: &Mode) -> Result<Self> {
        let is_root = unsafe { libc::getuid() } == 0;
        let path = Path::new(db_path);
        let mut writable = false;

        if !path.exists() && is_root {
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
                let conn = Connection::open(db_path)?;
                Self::create_alias_table(&conn)?;
                Some(conn)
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
            Self::create_alias_table(&conn)?;
            fs::set_permissions(db_path, fs::Permissions::from_mode(0o644))
                .map_err(|_| rusqlite::Error::InvalidPath(db_path.into()))?;
            Some(conn)
        } else {
            None
        };

        Ok(NssCache { conn, writable })
    }

    fn create_alias_table(conn: &Connection) -> Result<()> {
        conn.execute(
            "CREATE TABLE IF NOT EXISTS sam_aliases (
            upn TEXT PRIMARY KEY COLLATE NOCASE, local_name TEXT NOT NULL COLLATE NOCASE
        )",
            [],
        )?;
        Ok(())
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
                // Alias learning is independent of fallback-entry expiry. An expired
                // identity must still be usable for offline authentication by its alias.
                match &user.sam_account_name {
                    Some(alias) => conn.execute(
                        "INSERT OR REPLACE INTO sam_aliases (upn, local_name) VALUES (?1, ?2)",
                        params![user.name, alias],
                    )?,
                    None => conn.execute("DELETE FROM sam_aliases WHERE upn = ?1", [&user.name])?,
                };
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

    /// Resolve only a unique short alias. Qualified names always mean UPNs.
    pub fn get_upn_by_local_name(&self, alias: &str, cn_upn: Option<&str>) -> Option<String> {
        if !crate::config::portable_login_name(alias) {
            return None;
        }
        let conn = self.conn.as_ref()?;
        let mut stmt = conn
            .prepare(
                "SELECT upn FROM sam_aliases WHERE local_name = ?1
                AND NOT EXISTS (SELECT 1 FROM nss_passwd WHERE name = ?2 COLLATE NOCASE)
                AND NOT EXISTS (SELECT 1 FROM sam_aliases WHERE upn = ?2)
                LIMIT 2",
            )
            .ok()?;
        let mut rows = stmt.query(params![alias, cn_upn]).ok()?;
        let upn: String = rows.next().ok()??.get(0).ok()?;
        if rows.next().ok()?.is_some() {
            return None;
        }
        Some(upn)
    }

    pub fn get_user(&self, id: &Id) -> Option<NssUser> {
        self.conn.as_ref()?;

        let max_age_secs: i64 = 48 * 3600; // 48 hours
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
                if now - last_updated > max_age_secs {
                    return None;
                }

                Some(NssUser {
                    sam_account_name: None,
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

        let max_age_secs: i64 = 48 * 3600; // 48 hours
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
                if now - last_updated <= max_age_secs {
                    Ok(Some(NssUser {
                        sam_account_name: None,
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
        NssCache::create_alias_table(&conn).unwrap();
        NssCache {
            conn: Some(conn),
            writable: true,
        }
    }

    fn test_user() -> NssUser {
        NssUser {
            sam_account_name: None,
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
    fn lookup_only_user_does_not_enter_fallback_cache() {
        let cache = test_cache();
        let mut user = test_user();
        let id = Id::Name(user.name.clone());
        user.sam_account_name = Some("onprem-user".into());

        cache.insert_user(&user).unwrap();
        assert!(cache.get_upn_by_local_name("onprem-user", None).is_none());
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
    #[test]
    fn learned_alias_keeps_canonical_keys_and_survives_offline_expiry() {
        let cache = test_cache();
        let mut user = test_user();
        user.cacheable = true;
        user.sam_account_name = Some("onprem-user".into());
        cache.insert_user(&user).unwrap();
        assert_eq!(
            cache.get_upn_by_local_name("ONPREM-USER", None),
            Some(user.name.clone())
        );
        assert_eq!(cache.get_user(&Id::Gid(user.uid)).unwrap().name, user.name);
        assert_eq!(cache.get_users()[0].name, user.name);
        assert!(cache
            .get_upn_by_local_name("onprem-user@example.com", None)
            .is_none());

        // Resolver's offline/expired result evicts NSS data, but its learned
        // alias must remain available to select the same UPN for PAM.
        user.cacheable = false;
        user.sam_account_name = Some("untrusted-alias".into());
        cache.insert_user(&user).unwrap();
        assert!(cache.get_user(&Id::Gid(user.uid)).is_none());
        assert_eq!(
            cache.get_upn_by_local_name("onprem-user", None),
            Some(user.name.clone())
        );
        assert!(cache
            .get_upn_by_local_name("untrusted-alias", None)
            .is_none());
    }

    #[test]
    fn duplicate_aliases_are_ambiguous_and_authoritative_refresh_removes_old_alias() {
        let cache = test_cache();
        let mut user = test_user();
        user.cacheable = true;
        user.sam_account_name = Some("onprem-user".into());
        cache.insert_user(&user).unwrap();
        let mut other = test_user();
        other.name = "other@example.com".into();
        other.uid = 3000;
        other.cacheable = true;
        other.sam_account_name = Some("ONPREM-USER".into());
        cache.insert_user(&other).unwrap();
        assert!(cache.get_upn_by_local_name("onprem-user", None).is_none());
        other.sam_account_name = None;
        cache.insert_user(&other).unwrap();
        assert_eq!(
            cache.get_upn_by_local_name("onprem-user", None),
            Some(user.name.clone())
        );
        user.sam_account_name = Some("renamed".into());
        cache.insert_user(&user).unwrap();
        assert!(cache.get_upn_by_local_name("onprem-user", None).is_none());
        assert_eq!(
            cache.get_upn_by_local_name("renamed", None),
            Some(user.name)
        );
    }

    #[test]
    fn legacy_nss_cache_remains_readable_and_can_learn_aliases_after_upgrade() {
        let cache = test_cache();
        let mut user = test_user();
        user.cacheable = true;
        cache.insert_user(&user).unwrap();
        let conn = cache.conn.as_ref().unwrap();
        conn.execute("DROP TABLE sam_aliases", []).unwrap();
        assert_eq!(cache.get_user(&Id::Gid(user.uid)).unwrap().name, user.name);
        assert!(cache.get_upn_by_local_name("onprem-user", None).is_none());
        NssCache::create_alias_table(conn).unwrap();
        user.sam_account_name = Some("onprem-user".into());
        cache.insert_user(&user).unwrap();
        assert_eq!(
            cache.get_upn_by_local_name("onprem-user", None),
            Some(user.name)
        );
    }
}
