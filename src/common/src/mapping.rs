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
use rusqlite::{params, Connection, OpenFlags, Result};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::OnceLock;
use tokio::sync::mpsc::{self, Sender};

#[derive(PartialEq)]
pub enum Mode {
    ReadOnly,
    ReadWrite,
}

/// Alias maintenance that must not wait on the serialized tasks queue.
///
/// The daemon registers a sender at startup. PAM and cache invalidation enqueue
/// here and return immediately. A dedicated worker drains the queue.
#[derive(Debug, Clone)]
pub enum LearnedMappingOp {
    Learn {
        supplied: String,
        authenticated_upn: String,
    },
    Forget(String),
    ForgetAll,
}

static LEARNED_MAPPING_TX: OnceLock<Sender<LearnedMappingOp>> = OnceLock::new();

pub fn learned_mapping_channel(
    bound: usize,
) -> (Sender<LearnedMappingOp>, mpsc::Receiver<LearnedMappingOp>) {
    mpsc::channel(bound)
}

pub fn register_learned_mapping_sender(tx: Sender<LearnedMappingOp>) {
    if LEARNED_MAPPING_TX.set(tx).is_err() {
        warn!("Learned name queue was already registered");
    }
}

/// Queue alias maintenance without blocking the caller.
///
/// A full queue does not drop the operation: the send waits on a background task.
/// When no daemon worker is registered, a forget is attempted directly so a root
/// caller can still remove the row.
pub fn enqueue_learned_mapping(op: LearnedMappingOp) {
    let Some(tx) = LEARNED_MAPPING_TX.get().cloned() else {
        match op {
            LearnedMappingOp::Forget(upn) => {
                if let Ok(cache) =
                    MappedNameCache::new(crate::constants::MAPPED_NAME_CACHE, &Mode::ReadWrite)
                {
                    let _ = cache.delete_learned_mapping(&upn);
                }
            }
            LearnedMappingOp::ForgetAll => {
                if let Ok(cache) =
                    MappedNameCache::new(crate::constants::MAPPED_NAME_CACHE, &Mode::ReadWrite)
                {
                    let _ = cache.delete_all_learned_mappings();
                }
            }
            LearnedMappingOp::Learn { .. } => {
                warn!("Learned name queue is not registered; alias was not persisted");
            }
        }
        return;
    };
    match tx.try_send(op) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(op)) => {
            if tokio::runtime::Handle::try_current().is_ok() {
                tokio::spawn(async move {
                    if tx.send(op).await.is_err() {
                        warn!("Learned name queue closed before the alias operation completed");
                    }
                });
            } else {
                warn!("Learned name queue is full and no async runtime is available");
            }
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            warn!("Learned name queue is closed");
        }
    }
}

pub struct MappedNameCache {
    conn: Option<Connection>,
    writable: bool,
}

impl MappedNameCache {
    fn create_learned_mapping_table(conn: &Connection) -> Result<()> {
        conn.execute(
            "CREATE TABLE IF NOT EXISTS learned_mapping (
                    upn TEXT PRIMARY KEY,
                    mapped_name TEXT NOT NULL
                 )",
            [],
        )?;
        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS learned_mapping_mapped_name
             ON learned_mapping (mapped_name)",
            [],
        )?;
        Ok(())
    }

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
                let conn = Connection::open(db_path)?;
                Self::create_learned_mapping_table(&conn)?;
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
                "CREATE TABLE IF NOT EXISTS mapping (
                        upn TEXT PRIMARY KEY,
                        mapped_name TEXT NOT NULL
                     )",
                [],
            )?;
            Self::create_learned_mapping_table(&conn)?;
            fs::set_permissions(db_path, fs::Permissions::from_mode(0o644))
                .map_err(|_| rusqlite::Error::InvalidPath(db_path.into()))?;
            Some(conn)
        } else {
            None
        };

        Ok(MappedNameCache { conn, writable })
    }

    #[cfg(test)]
    pub(crate) fn new_for_test(db_path: &str) -> Result<Self> {
        let conn = Connection::open(db_path)?;
        conn.execute(
            "CREATE TABLE IF NOT EXISTS mapping (
                    upn TEXT PRIMARY KEY,
                    mapped_name TEXT NOT NULL
                 )",
            [],
        )?;
        Self::create_learned_mapping_table(&conn)?;
        Ok(MappedNameCache {
            conn: Some(conn),
            writable: true,
        })
    }

    pub fn insert_mapping(&self, upn: &str, mapped_name: &str) -> Result<()> {
        if !upn.contains('@') || upn == mapped_name {
            return Ok(());
        }

        if let Some(conn) = &self.conn {
            if self.writable {
                conn.execute(
                    "INSERT OR REPLACE INTO mapping (upn, mapped_name) VALUES (?1, ?2)",
                    params![upn, mapped_name],
                )
                .map_err(|e| {
                    error!("Failed to insert name mapping for {}: {}", upn, e);
                    e
                })?;
            }
        }
        Ok(())
    }

    pub fn get_mapped_name(&self, upn: &str) -> String {
        if self.conn.is_none() {
            return upn.to_string();
        }

        if !upn.contains('@') {
            return upn.to_string();
        }

        if let Some(conn) = &self.conn {
            let mut stmt = match conn.prepare("SELECT mapped_name FROM mapping WHERE upn = ?1") {
                Ok(stmt) => stmt,
                Err(_) => return upn.to_string(),
            };
            let mut rows = match stmt.query(params![upn]) {
                Ok(rows) => rows,
                Err(_) => return upn.to_string(),
            };
            if let Ok(Some(row)) = rows.next() {
                match row.get(0) {
                    Ok(mapped_name) => mapped_name,
                    Err(_) => upn.to_string(),
                }
            } else {
                upn.to_string()
            }
        } else {
            upn.to_string()
        }
    }

    pub fn insert_learned_mapping(&self, upn: &str, mapped_name: &str) -> Result<bool> {
        if !upn.contains('@') || upn == mapped_name {
            return Ok(false);
        }
        if !self.writable {
            return Err(rusqlite::Error::InvalidQuery);
        }
        let conn = self.conn.as_ref().ok_or(rusqlite::Error::InvalidQuery)?;
        let changed = conn.execute(
            "INSERT OR IGNORE INTO learned_mapping (upn, mapped_name) VALUES (?1, ?2)",
            params![upn, mapped_name],
        )?;
        Ok(changed == 1)
    }

    /// Remove a learned alias. Rows are stored lowercase; match either case.
    pub fn delete_learned_mapping(&self, upn: &str) -> Result<bool> {
        if !upn.contains('@') {
            return Ok(false);
        }
        if !self.writable {
            return Err(rusqlite::Error::InvalidQuery);
        }
        let conn = self.conn.as_ref().ok_or(rusqlite::Error::InvalidQuery)?;
        let changed = conn.execute(
            "DELETE FROM learned_mapping WHERE lower(upn) = lower(?1)",
            params![upn],
        )?;
        Ok(changed > 0)
    }

    pub fn delete_all_learned_mappings(&self) -> Result<usize> {
        if !self.writable {
            return Err(rusqlite::Error::InvalidQuery);
        }
        let conn = self.conn.as_ref().ok_or(rusqlite::Error::InvalidQuery)?;
        conn.execute("DELETE FROM learned_mapping", [])
    }

    pub fn get_learned_mapped_name(&self, upn: &str) -> Option<String> {
        if !upn.contains('@') {
            return None;
        }

        let conn = self.conn.as_ref()?;
        let mut stmt = conn
            .prepare("SELECT mapped_name FROM learned_mapping WHERE upn = ?1")
            .ok()?;
        let mut rows = stmt.query(params![upn]).ok()?;
        let row = rows.next().ok()??;
        row.get(0).ok()
    }

    pub fn get_upn_from_learned_name(&self, mapped_name: &str) -> Option<String> {
        let conn = self.conn.as_ref()?;
        let mut stmt = conn
            .prepare("SELECT upn FROM learned_mapping WHERE mapped_name = ?1 LIMIT 1")
            .ok()?;
        let mut rows = stmt.query(params![mapped_name]).ok()?;
        let row = rows.next().ok()??;
        row.get(0).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn temp_db() -> String {
        std::env::temp_dir()
            .join(format!("himmelblau_mapping_test_{}.db", Uuid::new_v4()))
            .to_string_lossy()
            .into_owned()
    }

    #[test]
    fn read_only_learning_is_an_error_instead_of_false_success() {
        let path = temp_db();
        let writable = MappedNameCache::new_for_test(&path).unwrap();
        let reader = MappedNameCache::new(&path, &Mode::ReadOnly).unwrap();
        assert!(reader
            .insert_learned_mapping("alice@example.com", "alice")
            .is_err());
        assert_eq!(reader.get_learned_mapped_name("alice@example.com"), None);
        assert!(writable
            .insert_learned_mapping("alice@example.com", "alice")
            .unwrap());
        assert!(!writable
            .insert_learned_mapping("alice@example.com", "alice")
            .unwrap());
        assert_eq!(
            reader.get_upn_from_learned_name("alice"),
            Some("alice@example.com".to_string())
        );
        drop(reader);
        drop(writable);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn learned_reverse_lookup_is_persistent() {
        let path = temp_db();
        {
            let cache = MappedNameCache::new_for_test(&path).expect("open mapping cache");
            cache
                .insert_learned_mapping("alice@company.com", "alice")
                .expect("insert mapping");
            cache
                .insert_learned_mapping("alice@company.com", "alice")
                .expect("repeat insert");
            assert_eq!(
                cache.get_upn_from_learned_name("alice"),
                Some("alice@company.com".to_string())
            );
        }

        let cache = MappedNameCache::new_for_test(&path).expect("reopen mapping cache");
        assert_eq!(
            cache.get_upn_from_learned_name("alice"),
            Some("alice@company.com".to_string())
        );
        let _ = fs::remove_file(path);
    }

    #[test]
    fn removed_user_does_not_keep_the_short_name() {
        let path = temp_db();
        let cache = MappedNameCache::new_for_test(&path).unwrap();
        assert!(cache
            .insert_learned_mapping("alice@example.com", "alice")
            .unwrap());
        assert_eq!(
            cache.get_upn_from_learned_name("alice"),
            Some("alice@example.com".to_string())
        );

        assert!(cache.delete_learned_mapping("Alice@Example.com").unwrap());
        assert_eq!(cache.get_upn_from_learned_name("alice"), None);
        assert_eq!(cache.get_learned_mapped_name("alice@example.com"), None);
        assert!(!cache.delete_learned_mapping("alice@example.com").unwrap());

        // The short name is free for a later account.
        assert!(cache
            .insert_learned_mapping("alice@other.example", "alice")
            .unwrap());
        assert_eq!(
            cache.get_upn_from_learned_name("alice"),
            Some("alice@other.example".to_string())
        );
        assert_eq!(cache.delete_all_learned_mappings().unwrap(), 1);
        assert_eq!(cache.get_upn_from_learned_name("alice"), None);
        drop(cache);
        let _ = fs::remove_file(path);
    }
}
