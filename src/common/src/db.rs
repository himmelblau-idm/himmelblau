/*
 * Unix Azure Entra ID implementation
 * Copyright (C) William Brown <william@blackhats.net.au> and the Kanidm team 2018-2024
 * Copyright (C) David Mulder <dmulder@samba.org> 2024
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

use std::convert::TryFrom;
use std::fmt;
use std::path::Path;
use std::time::Duration;

use crate::idprovider::interface::{GroupToken, Id, UserToken};
use async_trait::async_trait;
use kanidm_lib_crypto::CryptoPolicy;
use kanidm_lib_crypto::DbPasswordV1;
use kanidm_lib_crypto::Password;
use libc::umask;
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use tokio::sync::{Mutex, MutexGuard};
use uuid::Uuid;

use serde::{de::DeserializeOwned, Serialize};

use kanidm_hsm_crypto::{
    provider::BoxedDynTpm, provider::TpmHmacS256, structures::HmacS256Key as HmacKey,
    structures::LoadableHmacS256Key as LoadableHmacKey,
    structures::LoadableStorageKey as LoadableMachineKey,
};

const DBV_MAIN: &str = "main";
// A blocked lookup holds the daemon's only runtime thread, so give up quickly.
const READ_BUSY_TIMEOUT: Duration = Duration::from_millis(100);

#[async_trait]
pub trait Cache {
    type Txn<'db>
    where
        Self: 'db;

    async fn write<'db>(&'db self) -> Self::Txn<'db>;
}

#[async_trait]
pub trait KeyStore {
    type Txn<'db>
    where
        Self: 'db;

    async fn write_keystore<'db>(&'db self) -> Self::Txn<'db>;
}

#[derive(Debug)]
pub enum CacheError {
    Cryptography,
    SerdeJson,
    Parse,
    Sqlite,
    TooManyResults,
    TransactionInvalidState,
    Tpm,
}

pub trait CacheTxn {
    fn migrate(&mut self) -> Result<(), CacheError>;

    fn commit(self) -> Result<(), CacheError>;

    fn invalidate(&mut self) -> Result<(), CacheError>;

    fn clear(&mut self) -> Result<(), CacheError>;

    fn clear_hello_keys(&mut self) -> Result<(), CacheError>;

    fn clear_hsm(&mut self) -> Result<(), CacheError>;

    fn get_hsm_machine_key(&mut self) -> Result<Option<LoadableMachineKey>, CacheError>;

    fn insert_hsm_machine_key(
        &mut self,
        machine_key: &LoadableMachineKey,
    ) -> Result<(), CacheError>;

    fn get_hsm_hmac_key(&mut self) -> Result<Option<LoadableHmacKey>, CacheError>;

    fn insert_hsm_hmac_key(&mut self, hmac_key: &LoadableHmacKey) -> Result<(), CacheError>;

    fn get_account(&mut self, account_id: &Id) -> Result<Option<(UserToken, u64)>, CacheError>;

    fn get_accounts(&mut self) -> Result<Vec<UserToken>, CacheError>;
    fn get_unexpired_accounts(&mut self, now: u64) -> Result<Vec<UserToken>, CacheError>;

    fn update_account(&mut self, account: &UserToken, expire: u64) -> Result<(), CacheError>;

    /// Delete accounts that `account` replaces because they share its name, SPN or UID.
    fn delete_replaced_accounts(&mut self, account: &UserToken) -> Result<(), CacheError>;

    /// Delete an account together with its synthetic primary group.
    fn delete_account(&mut self, a_uuid: Uuid) -> Result<(), CacheError>;

    fn clear_account_password(&mut self, a_uuid: Uuid) -> Result<(), CacheError>;

    fn update_account_password(
        &mut self,
        a_uuid: Uuid,
        cred: &str,
        tpm: &mut BoxedDynTpm,
        hmac_key: &HmacKey,
    ) -> Result<(), CacheError>;

    fn check_account_password(
        &mut self,
        a_uuid: Uuid,
        cred: &str,
        tpm: &mut BoxedDynTpm,
        hmac_key: &HmacKey,
    ) -> Result<bool, CacheError>;

    fn get_group(&mut self, grp_id: &Id) -> Result<Option<(GroupToken, u64)>, CacheError>;

    fn get_group_members(&mut self, g_uuid: Uuid) -> Result<Vec<UserToken>, CacheError>;

    fn get_groups(&mut self) -> Result<Vec<GroupToken>, CacheError>;

    fn update_group(&mut self, grp: &GroupToken, expire: u64) -> Result<(), CacheError>;

    fn delete_group(&mut self, g_uuid: Uuid) -> Result<(), CacheError>;
}

pub trait KeyStoreTxn {
    fn get_tagged_hsm_key<K: DeserializeOwned>(
        &mut self,
        tag: &str,
    ) -> Result<Option<K>, CacheError>;

    fn insert_tagged_hsm_key<K: Serialize>(&mut self, tag: &str, key: &K)
        -> Result<(), CacheError>;

    fn delete_tagged_hsm_key(&mut self, tag: &str) -> Result<(), CacheError>;
}

pub(crate) struct ScopedKeyStore<'a, D> {
    inner: &'a mut D,
    scope: Option<Uuid>,
}

impl<'a, D> ScopedKeyStore<'a, D> {
    pub(crate) fn new(inner: &'a mut D, scope: Option<Uuid>) -> Self {
        Self { inner, scope }
    }

    fn tag(&self, tag: &str) -> String {
        self.scope
            .map_or_else(|| tag.to_string(), |scope| format!("oidc/{scope}/{tag}"))
    }
}

impl<D: KeyStoreTxn> KeyStoreTxn for ScopedKeyStore<'_, D> {
    fn get_tagged_hsm_key<K: DeserializeOwned>(
        &mut self,
        tag: &str,
    ) -> Result<Option<K>, CacheError> {
        self.inner.get_tagged_hsm_key(&self.tag(tag))
    }

    fn insert_tagged_hsm_key<K: Serialize>(
        &mut self,
        tag: &str,
        key: &K,
    ) -> Result<(), CacheError> {
        self.inner.insert_tagged_hsm_key(&self.tag(tag), key)
    }

    fn delete_tagged_hsm_key(&mut self, tag: &str) -> Result<(), CacheError> {
        self.inner.delete_tagged_hsm_key(&self.tag(tag))
    }
}

pub struct Db {
    conn: Mutex<Connection>,
    // Lookups read committed data here rather than wait for a write transaction.
    read_conn: Option<Mutex<Connection>>,
    crypto_policy: CryptoPolicy,
}

pub struct DbTxn<'a> {
    conn: MutexGuard<'a, Connection>,
    committed: bool,
    crypto_policy: &'a CryptoPolicy,
}

pub struct DbReadTxn<'a> {
    txn: DbTxn<'a>,
}

#[derive(Debug)]
/// Errors coming back from the `Db` struct
pub enum DbError {
    Sqlite,
    Tpm,
}

impl Db {
    fn from_connection(conn: Connection, read_conn: Option<Connection>) -> Self {
        // We only build a single thread. If we need more than one, we'll
        // need to re-do this to account for path = "" for debug.
        let crypto_policy = CryptoPolicy::time_target(Duration::from_millis(250));

        trace!("Configured {:?}", crypto_policy);

        Db {
            conn: Mutex::new(conn),
            read_conn: read_conn.map(Mutex::new),
            crypto_policy,
        }
    }

    pub fn new(path: &str) -> Result<Self, DbError> {
        let before = unsafe { umask(0o0077) };
        let conn = Connection::open(path).map_err(|e| {
            error!(err = ?e, "rusqulite error");
            DbError::Sqlite
        })?;
        let _ = unsafe { umask(before) };
        // Without spilling, the writer locks readers out only while it commits.
        if let Err(e) = conn.pragma_update(None, "cache_spill", false) {
            warn!(err = ?e, "Unable to disable the cache spill");
        }
        let read_conn = Self::open_reader(&conn);
        Ok(Self::from_connection(conn, read_conn))
    }

    fn open_reader(conn: &Connection) -> Option<Connection> {
        let path = conn.path().filter(|path| !path.is_empty())?;
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let read_conn = Connection::open_with_flags(path, flags).and_then(|read_conn| {
            read_conn.busy_timeout(READ_BUSY_TIMEOUT)?;
            Ok(read_conn)
        });
        match read_conn {
            Ok(read_conn) => Some(read_conn),
            Err(e) => {
                warn!(err = ?e, "Unable to open a read connection, lookups will share the writer");
                None
            }
        }
    }

    pub fn open_read_only(path: &str) -> Result<Option<Self>, DbError> {
        match Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY) {
            Ok(conn) => Ok(Some(Self::from_connection(conn, None))),
            Err(e) => match Path::new(path).try_exists() {
                Ok(false) => Ok(None),
                _ => {
                    error!(err = ?e, "rusqulite error");
                    Err(DbError::Sqlite)
                }
            },
        }
    }

    pub fn open_existing_read_write(path: &str) -> Result<Option<Self>, DbError> {
        match Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE) {
            Ok(conn) => Ok(Some(Self::from_connection(conn, None))),
            Err(e) => match Path::new(path).try_exists() {
                Ok(false) => Ok(None),
                _ => {
                    error!(err = ?e, "rusqlite error");
                    Err(DbError::Sqlite)
                }
            },
        }
    }

    pub async fn get_loadable_hsm_key(&self) -> Result<Option<LoadableMachineKey>, CacheError> {
        let mut dbtxn = self.write().await;
        let initialized = dbtxn
            .conn
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM sqlite_master
                    WHERE type = 'table' AND name = 'db_version_t'
                )",
                [],
                |row| row.get::<_, bool>(0),
            )
            .map_err(|e| dbtxn.sqlite_error("check database initialization", &e))?;
        let loadable_machine_key = if initialized {
            dbtxn.get_hsm_machine_key()?
        } else {
            None
        };
        dbtxn.commit()?;
        Ok(loadable_machine_key)
    }

    /// Start a read-only transaction. Finish it before the next await, since
    /// the writer cannot commit while it is open.
    pub async fn read(&self) -> DbReadTxn<'_> {
        let conn = match &self.read_conn {
            Some(read_conn) => read_conn.lock().await,
            None => self.conn.lock().await,
        };
        DbReadTxn {
            txn: DbTxn::new(conn, &self.crypto_policy),
        }
    }
}

#[async_trait]
impl Cache for Db {
    type Txn<'db> = DbTxn<'db>;

    #[allow(clippy::expect_used)]
    async fn write<'db>(&'db self) -> Self::Txn<'db> {
        let conn = self.conn.lock().await;
        DbTxn::new(conn, &self.crypto_policy)
    }
}

impl fmt::Debug for Db {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Db {{}}")
    }
}

impl<'a> DbTxn<'a> {
    fn new(conn: MutexGuard<'a, Connection>, crypto_policy: &'a CryptoPolicy) -> Self {
        // Start the transaction
        // trace!("Starting db WR txn ...");
        #[allow(clippy::expect_used)]
        conn.execute("BEGIN TRANSACTION", [])
            .expect("Unable to begin transaction!");
        DbTxn {
            committed: false,
            conn,
            crypto_policy,
        }
    }

    /// This handles an error coming back from an sqlite event and dumps more information from it
    fn sqlite_error(&self, msg: &str, error: &rusqlite::Error) -> CacheError {
        error!(
            "sqlite {} error: {:?} db_path={:?}",
            msg,
            error,
            &self.conn.path()
        );
        CacheError::Sqlite
    }

    /// The other cached group holding `grp`'s GID, if any.
    fn gid_owner(&self, grp: &GroupToken) -> Option<String> {
        self.conn
            .query_row(
                "SELECT uuid FROM group_t WHERE gidnumber = :gidnumber AND uuid != :uuid",
                named_params! {
                    ":gidnumber": &grp.gidnumber,
                    ":uuid": &grp.uuid.as_hyphenated().to_string(),
                },
                |row| row.get(0),
            )
            .optional()
            .ok()
            .flatten()
    }

    /// This handles an error coming back from an sqlite transaction and dumps a load of information from it
    fn sqlite_transaction_error(
        &self,
        error: &rusqlite::Error,
        _stmt: &rusqlite::Statement,
    ) -> CacheError {
        error!(
            "sqlite transaction error={:?} db_path={:?}",
            error,
            &self.conn.path(),
        );
        // TODO: one day figure out if there's an easy way to dump the transaction without the token...
        CacheError::Sqlite
    }

    /// Delete an account, its memberships and its synthetic primary group, which
    /// shares the account UUID.
    fn delete_account_rows(&self, account_uuid: &str) -> Result<(), CacheError> {
        self.conn
            .execute(
                "DELETE FROM memberof_t WHERE a_uuid = :uuid OR g_uuid = :uuid",
                named_params! { ":uuid": account_uuid },
            )
            .map_err(|e| self.sqlite_error("account_t memberof_t cascade delete", &e))?;
        self.conn
            .execute(
                "DELETE FROM group_t WHERE uuid = :uuid",
                named_params! { ":uuid": account_uuid },
            )
            .map_err(|e| self.sqlite_error("account_t primary group delete", &e))?;
        self.conn
            .execute(
                "DELETE FROM account_t WHERE uuid = :uuid",
                named_params! { ":uuid": account_uuid },
            )
            .map(|_| ())
            .map_err(|e| self.sqlite_error("account_t delete", &e))
    }

    fn get_db_version(&self, key: &str) -> i64 {
        self.conn
            .query_row(
                "SELECT version FROM db_version_t WHERE id = :id",
                &[(":id", key)],
                |row| row.get(0),
            )
            .unwrap_or({
                // The value is missing, default to 0.
                0
            })
    }

    fn set_db_version(&self, key: &str, v: i64) -> Result<(), CacheError> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO db_version_t (id, version) VALUES(:id, :dbv)",
                named_params! {
                    ":id": &key,
                    ":dbv": v,
                },
            )
            .map(|_| ())
            .map_err(|e| self.sqlite_error("set db_version_t", &e))
    }

    fn get_account_data_name(
        &mut self,
        account_id: &str,
    ) -> Result<Vec<(Vec<u8>, i64)>, CacheError> {
        let mut stmt = self.conn
            .prepare(
        "SELECT token, expiry FROM account_t WHERE uuid = :account_id OR name = :account_id COLLATE NOCASE OR spn = :account_id COLLATE NOCASE"
            )
            .map_err(|e| {
                self.sqlite_error("select prepare", &e)
            })?;

        // Makes tuple (token, expiry)
        let data_iter = stmt
            .query_map([account_id], |row| Ok((row.get(0)?, row.get(1)?)))
            .map_err(|e| self.sqlite_error("query_map failure", &e))?;
        let data: Result<Vec<(Vec<u8>, i64)>, _> = data_iter
            .map(|v| v.map_err(|e| self.sqlite_error("map failure", &e)))
            .collect();
        data
    }

    fn get_account_data_gid(&mut self, gid: u32) -> Result<Vec<(Vec<u8>, i64)>, CacheError> {
        let mut stmt = self
            .conn
            .prepare("SELECT token, expiry FROM account_t WHERE gidnumber = :gid")
            .map_err(|e| self.sqlite_error("select prepare", &e))?;

        // Makes tuple (token, expiry)
        let data_iter = stmt
            .query_map(params![gid], |row| Ok((row.get(0)?, row.get(1)?)))
            .map_err(|e| self.sqlite_error("query_map", &e))?;
        let data: Result<Vec<(Vec<u8>, i64)>, _> = data_iter
            .map(|v| v.map_err(|e| self.sqlite_error("map", &e)))
            .collect();
        data
    }

    fn get_group_data_name(&mut self, grp_id: &str) -> Result<Vec<(Vec<u8>, i64)>, CacheError> {
        let mut stmt = self.conn
            .prepare(
                "SELECT token, expiry FROM group_t WHERE uuid = :grp_id OR name = :grp_id OR spn = :grp_id"
            )
            .map_err(|e| {
                self.sqlite_error("select prepare", &e)
            })?;

        // Makes tuple (token, expiry)
        let data_iter = stmt
            .query_map([grp_id], |row| Ok((row.get(0)?, row.get(1)?)))
            .map_err(|e| self.sqlite_error("query_map", &e))?;
        let data: Result<Vec<(Vec<u8>, i64)>, _> = data_iter
            .map(|v| v.map_err(|e| self.sqlite_error("map", &e)))
            .collect();
        data
    }

    fn get_group_data_gid(&mut self, gid: u32) -> Result<Vec<(Vec<u8>, i64)>, CacheError> {
        let mut stmt = self
            .conn
            .prepare("SELECT token, expiry FROM group_t WHERE gidnumber = :gid")
            .map_err(|e| self.sqlite_error("select prepare", &e))?;

        // Makes tuple (token, expiry)
        let data_iter = stmt
            .query_map(params![gid], |row| Ok((row.get(0)?, row.get(1)?)))
            .map_err(|e| self.sqlite_error("query_map", &e))?;
        let data: Result<Vec<(Vec<u8>, i64)>, _> = data_iter
            .map(|v| v.map_err(|e| self.sqlite_error("map", &e)))
            .collect();
        data
    }
}

impl<'a> KeyStoreTxn for DbTxn<'a> {
    fn get_tagged_hsm_key<K: DeserializeOwned>(
        &mut self,
        tag: &str,
    ) -> Result<Option<K>, CacheError> {
        let mut stmt = self
            .conn
            .prepare("SELECT value FROM hsm_data_t WHERE key = :key")
            .map_err(|e| self.sqlite_error("select prepare", &e))?;

        let data: Option<Vec<u8>> = stmt
            .query_row(
                named_params! {
                    ":key": tag
                },
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| self.sqlite_error("query_row", &e))?;

        match data {
            Some(d) => Ok(serde_json::from_slice(d.as_slice())
                .map_err(|e| {
                    error!("json error -> {:?}", e);
                })
                .ok()),
            None => Ok(None),
        }
    }

    fn insert_tagged_hsm_key<K: Serialize>(
        &mut self,
        tag: &str,
        key: &K,
    ) -> Result<(), CacheError> {
        let data = serde_json::to_vec(key).map_err(|e| {
            error!("insert_hsm_machine_key json error -> {:?}", e);
            CacheError::SerdeJson
        })?;

        let mut stmt = self
            .conn
            .prepare("INSERT OR REPLACE INTO hsm_data_t (key, value) VALUES (:key, :value)")
            .map_err(|e| self.sqlite_error("prepare", &e))?;

        stmt.execute(named_params! {
            ":key": tag,
            ":value": &data,
        })
        .map(|r| {
            trace!("insert -> {:?}", r);
        })
        .map_err(|e| self.sqlite_error("execute", &e))
    }

    fn delete_tagged_hsm_key(&mut self, tag: &str) -> Result<(), CacheError> {
        self.conn
            .execute(
                "DELETE FROM hsm_data_t where key = :key",
                named_params! {
                    ":key": tag,
                },
            )
            .map(|_| ())
            .map_err(|e| self.sqlite_error("delete hsm_data_t", &e))
    }
}

impl<'a> CacheTxn for DbTxn<'a> {
    fn migrate(&mut self) -> Result<(), CacheError> {
        self.conn.set_prepared_statement_cache_capacity(16);
        self.conn
            .prepare("PRAGMA journal_mode=WAL;")
            .and_then(|mut wal_stmt| wal_stmt.query([]).map(|_| ()))
            .map_err(|e| self.sqlite_error("account_t create", &e))?;

        // This definition can never change.
        self.conn
            .execute(
                "CREATE TABLE IF NOT EXISTS db_version_t (
                    id TEXT PRIMARY KEY,
                    version INTEGER
                )",
                [],
            )
            .map_err(|e| self.sqlite_error("db_version_t create", &e))?;

        let db_version = self.get_db_version(DBV_MAIN);

        if db_version < 1 {
            // Setup two tables - one for accounts, one for groups.
            // correctly index the columns.
            // Optional pw hash field
            self.conn
                .execute(
                    "CREATE TABLE IF NOT EXISTS account_t (
                    uuid TEXT PRIMARY KEY,
                    name TEXT NOT NULL UNIQUE,
                    spn TEXT NOT NULL UNIQUE,
                    gidnumber INTEGER NOT NULL UNIQUE,
                    password BLOB,
                    token BLOB NOT NULL,
                    expiry NUMERIC NOT NULL
                )
                ",
                    [],
                )
                .map_err(|e| self.sqlite_error("account_t create", &e))?;

            self.conn
                .execute(
                    "CREATE TABLE IF NOT EXISTS group_t (
                    uuid TEXT PRIMARY KEY,
                    name TEXT NOT NULL UNIQUE,
                    spn TEXT NOT NULL UNIQUE,
                    gidnumber INTEGER NOT NULL UNIQUE,
                    token BLOB NOT NULL,
                    expiry NUMERIC NOT NULL
                )
                ",
                    [],
                )
                .map_err(|e| self.sqlite_error("group_t create", &e))?;

            // We defer group foreign keys here because we now manually cascade delete these when
            // required. This is because insert or replace into will always delete then add
            // which triggers this. So instead we defer and manually cascade.
            //
            // However, on accounts, we CAN delete cascade because accounts will always redefine
            // their memberships on updates so this is safe to cascade on this direction.
            self.conn
                .execute(
                    "CREATE TABLE IF NOT EXISTS memberof_t (
                    g_uuid TEXT,
                    a_uuid TEXT,
                    FOREIGN KEY(g_uuid) REFERENCES group_t(uuid) DEFERRABLE INITIALLY DEFERRED,
                    FOREIGN KEY(a_uuid) REFERENCES account_t(uuid) ON DELETE CASCADE
                )
                ",
                    [],
                )
                .map_err(|e| self.sqlite_error("memberof_t create error", &e))?;

            // Create the hsm_data store. These are all generally encrypted private
            // keys, and the hsm structures will decrypt these as required.
            self.conn
                .execute(
                    "CREATE TABLE IF NOT EXISTS hsm_int_t (
                        key TEXT PRIMARY KEY,
                        value BLOB NOT NULL
                    )
                    ",
                    [],
                )
                .map_err(|e| self.sqlite_error("hsm_int_t create error", &e))?;

            self.conn
                .execute(
                    "CREATE TABLE IF NOT EXISTS hsm_data_t (
                        key TEXT PRIMARY KEY,
                        value BLOB NOT NULL
                    )
                    ",
                    [],
                )
                .map_err(|e| self.sqlite_error("hsm_data_t create error", &e))?;

            // Since this is the 0th migration, we have to reset the HSM here.
            self.clear_hsm()?;
        }

        if db_version < 2 {
            // Older versions cached fabricated lookup identities with a fresh
            // expiry, indistinguishable from authenticated accounts. Require a
            // trusted refresh before any of those rows can be reconciled into
            // local groups, but preserve identities and offline credentials.
            self.conn
                .execute("UPDATE account_t SET expiry = 0", [])
                .map_err(|e| self.sqlite_error("invalidate legacy accounts", &e))?;
        }

        if db_version < 3 {
            // Directory display names are not unique; identity and membership use UUIDs.
            self.conn
                .execute_batch(
                    "CREATE TEMP TABLE memberof_migration_v3 AS
                     SELECT g_uuid, a_uuid FROM memberof_t;
                DELETE FROM memberof_t;
                CREATE TABLE group_new (
                    uuid TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    spn TEXT NOT NULL,
                    gidnumber INTEGER NOT NULL UNIQUE,
                    token BLOB NOT NULL,
                    expiry NUMERIC NOT NULL
                );
                INSERT INTO group_new (uuid, name, spn, gidnumber, token, expiry)
                    SELECT uuid, name, spn, gidnumber, token, expiry FROM group_t;
                DROP TABLE group_t;
                ALTER TABLE group_new RENAME TO group_t;
                CREATE INDEX group_name_idx ON group_t(name);
                CREATE INDEX group_spn_idx ON group_t(spn);
                INSERT INTO memberof_t (g_uuid, a_uuid)
                    SELECT g_uuid, a_uuid FROM memberof_migration_v3;
                DROP TABLE memberof_migration_v3;",
                )
                .map_err(|e| self.sqlite_error("migrate group names", &e))?;
        }

        self.set_db_version(DBV_MAIN, 3)?;

        Ok(())
    }

    fn commit(mut self) -> Result<(), CacheError> {
        // trace!("Committing BE txn");
        if self.committed {
            error!("Invalid state, SQL transaction was already committed!");
            return Err(CacheError::TransactionInvalidState);
        }
        self.committed = true;

        self.conn
            .execute("COMMIT TRANSACTION", [])
            .map(|_| ())
            .map_err(|e| self.sqlite_error("commit", &e))
    }

    fn invalidate(&mut self) -> Result<(), CacheError> {
        self.conn
            .execute("UPDATE group_t SET expiry = 0", [])
            .map_err(|e| self.sqlite_error("update group_t", &e))?;

        self.conn
            .execute("UPDATE account_t SET expiry = 0", [])
            .map_err(|e| self.sqlite_error("update account_t", &e))?;

        Ok(())
    }

    fn clear(&mut self) -> Result<(), CacheError> {
        self.conn
            .execute("DELETE FROM memberof_t", [])
            .map_err(|e| self.sqlite_error("delete memberof_t", &e))?;

        self.conn
            .execute("DELETE FROM group_t", [])
            .map_err(|e| self.sqlite_error("delete group_t", &e))?;

        self.conn
            .execute("DELETE FROM account_t", [])
            .map_err(|e| self.sqlite_error("delete group_t", &e))?;

        Ok(())
    }

    fn clear_hello_keys(&mut self) -> Result<(), CacheError> {
        self.conn
            .execute(
                "DELETE FROM hsm_data_t
                 WHERE key LIKE '%/hello'
                    OR key LIKE '%/hello_decoupled'
                    OR key LIKE '%/hello_prt'
                    OR key LIKE '%/hello_refresh_token'
                    OR key LIKE '%/hello_totp'",
                [],
            )
            .map_err(|e| self.sqlite_error("delete hello keys", &e))?;

        Ok(())
    }

    fn clear_hsm(&mut self) -> Result<(), CacheError> {
        self.clear()?;

        self.conn
            .execute("DELETE FROM hsm_int_t", [])
            .map_err(|e| self.sqlite_error("delete hsm_int_t", &e))?;

        self.conn
            .execute("DELETE FROM hsm_data_t", [])
            .map_err(|e| self.sqlite_error("delete hsm_data_t", &e))?;

        Ok(())
    }

    fn get_hsm_machine_key(&mut self) -> Result<Option<LoadableMachineKey>, CacheError> {
        let mut stmt = self
            .conn
            .prepare("SELECT value FROM hsm_int_t WHERE key = 'mk'")
            .map_err(|e| self.sqlite_error("select prepare", &e))?;

        let data: Option<Vec<u8>> = stmt
            .query_row([], |row| row.get(0))
            .optional()
            .map_err(|e| self.sqlite_error("query_row", &e))?;

        data.map(|d| {
            serde_json::from_slice(d.as_slice()).map_err(|e| {
                error!("json error -> {:?}", e);
                CacheError::SerdeJson
            })
        })
        .transpose()
    }

    fn insert_hsm_machine_key(
        &mut self,
        machine_key: &LoadableMachineKey,
    ) -> Result<(), CacheError> {
        let data = serde_json::to_vec(machine_key).map_err(|e| {
            error!("insert_hsm_machine_key json error -> {:?}", e);
            CacheError::SerdeJson
        })?;

        let mut stmt = self
            .conn
            .prepare("INSERT OR REPLACE INTO hsm_int_t (key, value) VALUES (:key, :value)")
            .map_err(|e| self.sqlite_error("prepare", &e))?;

        stmt.execute(named_params! {
            ":key": "mk",
            ":value": &data,
        })
        .map(|r| {
            trace!("insert -> {:?}", r);
        })
        .map_err(|e| self.sqlite_error("execute", &e))
    }

    fn get_hsm_hmac_key(&mut self) -> Result<Option<LoadableHmacKey>, CacheError> {
        let mut stmt = self
            .conn
            .prepare("SELECT value FROM hsm_int_t WHERE key = 'hmac'")
            .map_err(|e| self.sqlite_error("select prepare", &e))?;

        let data: Option<Vec<u8>> = stmt
            .query_row([], |row| row.get(0))
            .optional()
            .map_err(|e| self.sqlite_error("query_row", &e))?;

        match data {
            Some(d) => Ok(serde_json::from_slice(d.as_slice())
                .map_err(|e| {
                    error!("json error -> {:?}", e);
                })
                .ok()),
            None => Ok(None),
        }
    }

    fn insert_hsm_hmac_key(&mut self, hmac_key: &LoadableHmacKey) -> Result<(), CacheError> {
        let data = serde_json::to_vec(hmac_key).map_err(|e| {
            error!("insert_hsm_hmac_key json error -> {:?}", e);
            CacheError::SerdeJson
        })?;

        let mut stmt = self
            .conn
            .prepare("INSERT OR REPLACE INTO hsm_int_t (key, value) VALUES (:key, :value)")
            .map_err(|e| self.sqlite_error("prepare", &e))?;

        stmt.execute(named_params! {
            ":key": "hmac",
            ":value": &data,
        })
        .map(|r| {
            trace!("insert -> {:?}", r);
        })
        .map_err(|e| self.sqlite_error("execute", &e))
    }

    fn get_account(&mut self, account_id: &Id) -> Result<Option<(UserToken, u64)>, CacheError> {
        let data = match account_id {
            Id::Name(n) => self.get_account_data_name(n.as_str()),
            Id::Gid(g) => self.get_account_data_gid(*g),
        }?;

        // Assert only one result?
        if data.len() >= 2 {
            error!("invalid db state, multiple entries matched query?");
            return Err(CacheError::TooManyResults);
        }

        if let Some((token, expiry)) = data.first() {
            // token convert with json.
            // If this errors, we specifically return Ok(None) because that triggers
            // the cache to refetch the token.
            match serde_json::from_slice(token.as_slice()) {
                Ok(t) => {
                    let e = u64::try_from(*expiry).map_err(|e| {
                        error!("u64 convert error -> {:?}", e);
                        CacheError::Parse
                    })?;
                    Ok(Some((t, e)))
                }
                Err(e) => {
                    warn!("recoverable - json error -> {:?}", e);
                    Ok(None)
                }
            }
        } else {
            Ok(None)
        }
    }

    fn get_accounts(&mut self) -> Result<Vec<UserToken>, CacheError> {
        let mut stmt = self
            .conn
            .prepare("SELECT token FROM account_t")
            .map_err(|e| self.sqlite_error("select prepare", &e))?;

        let data_iter = stmt
            .query_map([], |row| row.get(0))
            .map_err(|e| self.sqlite_error("query_map", &e))?;
        let data: Result<Vec<Vec<u8>>, _> = data_iter
            .map(|v| v.map_err(|e| self.sqlite_error("map", &e)))
            .collect();

        let data = data?;

        Ok(data
            .iter()
            // We filter map here so that anything invalid is skipped.
            .filter_map(|token| {
                // token convert with json.
                serde_json::from_slice(token.as_slice())
                    .map_err(|e| {
                        warn!("get_accounts json error -> {:?}", e);
                    })
                    .ok()
            })
            .collect())
    }

    fn get_unexpired_accounts(&mut self, now: u64) -> Result<Vec<UserToken>, CacheError> {
        let now = i64::try_from(now).map_err(|_| CacheError::Parse)?;
        let mut stmt = self
            .conn
            .prepare("SELECT token FROM account_t WHERE expiry > ?1")
            .map_err(|e| self.sqlite_error("select prepare", &e))?;
        let rows = stmt
            .query_map([now], |row| row.get::<_, Vec<u8>>(0))
            .map_err(|e| self.sqlite_error("query_map", &e))?;
        let data: Result<Vec<_>, _> = rows
            .map(|row| row.map_err(|e| self.sqlite_error("map", &e)))
            .collect();
        Ok(data?
            .into_iter()
            .filter_map(|token| serde_json::from_slice(&token).ok())
            .collect())
    }

    fn update_account(&mut self, account: &UserToken, expire: u64) -> Result<(), CacheError> {
        let data = serde_json::to_vec(account).map_err(|e| {
            error!("update_account json error -> {:?}", e);
            CacheError::SerdeJson
        })?;
        let expire = i64::try_from(expire).map_err(|e| {
            error!("update_account i64 conversion error -> {:?}", e);
            CacheError::Parse
        })?;

        // This is needed because sqlites 'insert or replace into', will null the password field
        // if present, and upsert MUST match the exact conflicting column, so that means we have
        // to manually manage the update or insert :( :(
        let account_uuid = account.uuid.as_hyphenated().to_string();

        self.delete_replaced_accounts(account)?;

        let updated = self.conn.execute(
                "UPDATE account_t SET name=:name, spn=:spn, gidnumber=:gidnumber, token=:token, expiry=:expiry WHERE uuid = :uuid",
            named_params!{
                ":uuid": &account_uuid,
                ":name": &account.name,
                ":spn": &account.spn,
                ":gidnumber": &account.gidnumber,
                ":token": &data,
                ":expiry": &expire,
            }
            )
            .map_err(|e| {
                self.sqlite_error("delete account_t duplicate", &e)
            })?;

        if updated == 0 {
            let mut stmt = self.conn
                .prepare("INSERT INTO account_t (uuid, name, spn, gidnumber, token, expiry) VALUES (:uuid, :name, :spn, :gidnumber, :token, :expiry) ON CONFLICT(uuid) DO UPDATE SET name=excluded.name, spn=excluded.name, gidnumber=excluded.gidnumber, token=excluded.token, expiry=excluded.expiry")
                .map_err(|e| {
                    self.sqlite_error("prepare", &e)
                })?;

            stmt.execute(named_params! {
                ":uuid": &account_uuid,
                ":name": &account.name,
                ":spn": &account.spn,
                ":gidnumber": &account.gidnumber,
                ":token": &data,
                ":expiry": &expire,
            })
            .map(|r| {
                trace!("insert -> {:?}", r);
            })
            .map_err(|error| self.sqlite_transaction_error(&error, &stmt))?;
        }

        // Now, we have to update the group memberships.

        // First remove everything that already exists:
        let mut stmt = self
            .conn
            .prepare("DELETE FROM memberof_t WHERE a_uuid = :a_uuid")
            .map_err(|e| self.sqlite_error("prepare", &e))?;

        stmt.execute([&account_uuid])
            .map(|r| {
                trace!("delete memberships -> {:?}", r);
            })
            .map_err(|error| self.sqlite_transaction_error(&error, &stmt))?;

        let mut stmt = self
            .conn
            .prepare("INSERT INTO memberof_t (a_uuid, g_uuid) VALUES (:a_uuid, :g_uuid)")
            .map_err(|e| self.sqlite_error("prepare", &e))?;
        // Now for each group, add the relation.
        account.groups.iter().try_for_each(|g| {
            stmt.execute(named_params! {
                ":a_uuid": &account_uuid,
                ":g_uuid": &g.uuid.as_hyphenated().to_string(),
            })
            .map(|r| {
                trace!("insert membership -> {:?}", r);
            })
            .map_err(|error| self.sqlite_transaction_error(&error, &stmt))
        })
    }

    fn delete_replaced_accounts(&mut self, account: &UserToken) -> Result<(), CacheError> {
        let replaced: Vec<(String, Vec<u8>)> = {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT uuid, token FROM account_t WHERE NOT uuid = :uuid AND (name = :name COLLATE NOCASE OR spn = :spn COLLATE NOCASE OR gidnumber = :gidnumber)",
                )
                .map_err(|e| self.sqlite_error("select prepare", &e))?;
            let rows = stmt
                .query_map(
                    named_params! {
                        ":uuid": &account.uuid.as_hyphenated().to_string(),
                        ":name": &account.name,
                        ":spn": &account.spn,
                        ":gidnumber": &account.gidnumber,
                    },
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .map_err(|e| self.sqlite_error("query_map", &e))?;
            rows.collect::<Result<_, _>>()
                .map_err(|e| self.sqlite_error("map", &e))?
        };
        for (_, data) in &replaced {
            let cached: UserToken =
                serde_json::from_slice(data).map_err(|_| CacheError::SerdeJson)?;
            if cached.tenant_id != account.tenant_id {
                error!(
                    existing = %cached.uuid,
                    existing_tenant = ?cached.tenant_id,
                    incoming = %account.uuid,
                    incoming_tenant = ?account.tenant_id,
                    "Account collision between providers"
                );
                return Err(CacheError::TooManyResults);
            }
        }
        replaced
            .iter()
            .try_for_each(|(uuid, _)| self.delete_account_rows(uuid))
    }

    fn delete_account(&mut self, a_uuid: Uuid) -> Result<(), CacheError> {
        self.delete_account_rows(&a_uuid.as_hyphenated().to_string())
    }

    fn clear_account_password(&mut self, a_uuid: Uuid) -> Result<(), CacheError> {
        self.conn
            .execute(
                "UPDATE account_t SET password = NULL WHERE uuid = ?1",
                [a_uuid.as_hyphenated().to_string()],
            )
            .map_err(|e| self.sqlite_error("clear account_t password", &e))
            .map(|_| ())
    }

    fn update_account_password(
        &mut self,
        a_uuid: Uuid,
        cred: &str,
        tpm: &mut BoxedDynTpm,
        hmac_key: &HmacKey,
    ) -> Result<(), CacheError> {
        let tpm_ctx: &mut dyn TpmHmacS256 = &mut **tpm;

        let pw = Password::new_argon2id_hsm(self.crypto_policy, cred, tpm_ctx, hmac_key).map_err(
            |e| {
                error!("password error -> {:?}", e);
                CacheError::Cryptography
            },
        )?;

        let dbpw = pw.to_dbpasswordv1();
        let data = serde_json::to_vec(&dbpw).map_err(|e| {
            error!("json error -> {:?}", e);
            CacheError::SerdeJson
        })?;

        self.conn
            .execute(
                "UPDATE account_t SET password = :data WHERE uuid = :a_uuid",
                named_params! {
                    ":a_uuid": &a_uuid.as_hyphenated().to_string(),
                    ":data": &data,
                },
            )
            .map_err(|e| self.sqlite_error("update account_t password", &e))
            .map(|_| ())
    }

    fn check_account_password(
        &mut self,
        a_uuid: Uuid,
        cred: &str,
        tpm: &mut BoxedDynTpm,
        hmac_key: &HmacKey,
    ) -> Result<bool, CacheError> {
        let mut stmt = self
            .conn
            .prepare("SELECT password FROM account_t WHERE uuid = :a_uuid AND password IS NOT NULL")
            .map_err(|e| self.sqlite_error("select prepare", &e))?;

        // Makes tuple (token, expiry)
        let data_iter = stmt
            .query_map([a_uuid.as_hyphenated().to_string()], |row| row.get(0))
            .map_err(|e| self.sqlite_error("query_map", &e))?;
        let data: Result<Vec<Vec<u8>>, _> = data_iter
            .map(|v| v.map_err(|e| self.sqlite_error("map", &e)))
            .collect();

        let data = data?;

        if data.is_empty() {
            info!("No cached password, failing authentication");
            return Ok(false);
        }

        if data.len() >= 2 {
            error!("invalid db state, multiple entries matched query?");
            return Err(CacheError::TooManyResults);
        }

        let pw = data.first().map(|raw| {
            // Map the option from data.first.
            let dbpw: DbPasswordV1 = serde_json::from_slice(raw.as_slice()).map_err(|e| {
                error!("json error -> {:?}", e);
            })?;
            Password::try_from(dbpw)
        });

        let pw = match pw {
            Some(Ok(p)) => p,
            _ => return Ok(false),
        };

        let tpm_ctx: &mut dyn TpmHmacS256 = &mut **tpm;

        pw.verify_ctx(cred, Some((tpm_ctx, hmac_key))).map_err(|e| {
            error!("password error -> {:?}", e);
            CacheError::Cryptography
        })
    }

    fn get_group(&mut self, grp_id: &Id) -> Result<Option<(GroupToken, u64)>, CacheError> {
        let data = match grp_id {
            Id::Name(n) => self.get_group_data_name(n.as_str()),
            Id::Gid(g) => self.get_group_data_gid(*g),
        }?;

        // Assert only one result?
        if data.len() >= 2 {
            error!("invalid db state, multiple entries matched query?");
            return Err(CacheError::TooManyResults);
        }

        if let Some((token, expiry)) = data.first() {
            // token convert with json.
            // If this errors, we specifically return Ok(None) because that triggers
            // the cache to refetch the token.
            match serde_json::from_slice(token.as_slice()) {
                Ok(t) => {
                    let e = u64::try_from(*expiry).map_err(|e| {
                        error!("u64 convert error -> {:?}", e);
                        CacheError::Parse
                    })?;
                    Ok(Some((t, e)))
                }
                Err(e) => {
                    warn!("recoverable - json error -> {:?}", e);
                    Ok(None)
                }
            }
        } else {
            Ok(None)
        }
    }

    fn get_group_members(&mut self, g_uuid: Uuid) -> Result<Vec<UserToken>, CacheError> {
        let mut stmt = self
            .conn
            .prepare("SELECT account_t.token FROM (account_t, memberof_t) WHERE account_t.uuid = memberof_t.a_uuid AND memberof_t.g_uuid = :g_uuid")
            .map_err(|e| {
                self.sqlite_error("select prepare", &e)
            })?;

        let data_iter = stmt
            .query_map([g_uuid.as_hyphenated().to_string()], |row| row.get(0))
            .map_err(|e| self.sqlite_error("query_map", &e))?;
        let data: Result<Vec<Vec<u8>>, _> = data_iter
            .map(|v| v.map_err(|e| self.sqlite_error("map", &e)))
            .collect();

        let data = data?;

        data.iter()
            .map(|token| {
                // token convert with json.
                // trace!("{:?}", token);
                serde_json::from_slice(token.as_slice()).map_err(|e| {
                    error!("json error -> {:?}", e);
                    CacheError::SerdeJson
                })
            })
            .collect()
    }

    fn get_groups(&mut self) -> Result<Vec<GroupToken>, CacheError> {
        let mut stmt = self
            .conn
            .prepare("SELECT token FROM group_t")
            .map_err(|e| self.sqlite_error("select prepare", &e))?;

        let data_iter = stmt
            .query_map([], |row| row.get(0))
            .map_err(|e| self.sqlite_error("query_map", &e))?;
        let data: Result<Vec<Vec<u8>>, _> = data_iter
            .map(|v| v.map_err(|e| self.sqlite_error("map", &e)))
            .collect();

        let data = data?;

        Ok(data
            .iter()
            .filter_map(|token| {
                // token convert with json.
                // trace!("{:?}", token);
                serde_json::from_slice(token.as_slice())
                    .map_err(|e| {
                        error!("json error -> {:?}", e);
                    })
                    .ok()
            })
            .collect())
    }

    fn update_group(&mut self, grp: &GroupToken, expire: u64) -> Result<(), CacheError> {
        let data = serde_json::to_vec(grp).map_err(|e| {
            error!("json error -> {:?}", e);
            CacheError::SerdeJson
        })?;
        let expire = i64::try_from(expire).map_err(|e| {
            error!("i64 convert error -> {:?}", e);
            CacheError::Parse
        })?;

        let mut stmt = self.conn
            .prepare("INSERT INTO group_t (uuid, name, spn, gidnumber, token, expiry) VALUES (:uuid, :name, :spn, :gidnumber, :token, :expiry) ON CONFLICT(uuid) DO UPDATE SET name=excluded.name, spn=excluded.spn, gidnumber=excluded.gidnumber, token=excluded.token, expiry=excluded.expiry")
            .map_err(|e| {
                self.sqlite_error("prepare", &e)
            })?;

        // We have to to-str uuid as the sqlite impl makes it a blob which breaks our selects in get.
        stmt.execute(named_params! {
            ":uuid": &grp.uuid.as_hyphenated().to_string(),
            ":name": &grp.name,
            ":spn": &grp.spn,
            ":gidnumber": &grp.gidnumber,
            ":token": &data,
            ":expiry": &expire,
        })
        .map(|r| {
            trace!("insert -> {:?}", r);
        })
        .map_err(|e| {
            if let Some(existing) = self.gid_owner(grp) {
                error!(
                    gid = grp.gidnumber,
                    %existing,
                    incoming = %grp.uuid,
                    "Group GID already belongs to another cached group"
                );
            }
            self.sqlite_error("execute", &e)
        })
    }

    fn delete_group(&mut self, g_uuid: Uuid) -> Result<(), CacheError> {
        let group_uuid = g_uuid.as_hyphenated().to_string();
        self.conn
            .execute(
                "DELETE FROM memberof_t WHERE g_uuid = :g_uuid",
                [&group_uuid],
            )
            .map(|_| ())
            .map_err(|e| self.sqlite_error("group_t memberof_t cascade delete", &e))?;
        self.conn
            .execute("DELETE FROM group_t WHERE uuid = :g_uuid", [&group_uuid])
            .map(|_| ())
            .map_err(|e| self.sqlite_error("group_t delete", &e))
    }
}

impl<'a> fmt::Debug for DbTxn<'a> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DbTxn {{}}")
    }
}

impl<'a> Drop for DbTxn<'a> {
    // Abort
    fn drop(&mut self) {
        if !self.committed {
            // trace!("Aborting BE WR txn");
            #[allow(clippy::expect_used)]
            self.conn
                .execute("ROLLBACK TRANSACTION", [])
                .expect("Unable to rollback transaction! Can not proceed!!!");
        }
    }
}

impl DbReadTxn<'_> {
    pub fn is_initialized(&self) -> Result<bool, CacheError> {
        self.txn
            .conn
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM sqlite_master
                    WHERE type = 'table' AND name = 'db_version_t'
                )",
                [],
                |row| row.get::<_, bool>(0),
            )
            .map_err(|e| self.txn.sqlite_error("check database initialization", &e))
    }

    pub fn get_accounts(&mut self) -> Result<Vec<UserToken>, CacheError> {
        self.txn.get_accounts()
    }

    pub fn get_account(&mut self, account_id: &Id) -> Result<Option<(UserToken, u64)>, CacheError> {
        self.txn.get_account(account_id)
    }

    pub fn get_unexpired_accounts(&mut self, now: u64) -> Result<Vec<UserToken>, CacheError> {
        self.txn.get_unexpired_accounts(now)
    }

    pub fn get_group(&mut self, grp_id: &Id) -> Result<Option<(GroupToken, u64)>, CacheError> {
        self.txn.get_group(grp_id)
    }

    pub fn get_group_members(&mut self, g_uuid: Uuid) -> Result<Vec<UserToken>, CacheError> {
        self.txn.get_group_members(g_uuid)
    }

    pub fn get_groups(&mut self) -> Result<Vec<GroupToken>, CacheError> {
        self.txn.get_groups()
    }
}

#[cfg(test)]
pub(crate) struct TestDbFile(pub(crate) String);

#[cfg(test)]
impl TestDbFile {
    pub(crate) fn new() -> Self {
        let path =
            std::env::temp_dir().join(format!("himmelblau_db_test_{}.db", uuid::Uuid::new_v4()));
        Self(
            path.to_str()
                .expect("Temporary test path is not valid UTF-8")
                .to_string(),
        )
    }
}

#[cfg(test)]
impl Drop for TestDbFile {
    fn drop(&mut self) {
        for suffix in ["", "-journal", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{}", self.0, suffix));
        }
    }
}

#[cfg(test)]
mod tests {

    use super::{Cache, CacheError, CacheTxn, Db, KeyStoreTxn, TestDbFile, DBV_MAIN};
    use crate::idprovider::interface::{GroupToken, Id, UserToken};
    use kanidm_hsm_crypto::{provider::BoxedDynTpm, provider::Tpm, AuthValue};
    use rusqlite::Connection;
    use std::path::Path;

    const TESTACCOUNT1_PASSWORD_A: &str = "password a for account1 test";
    const TESTACCOUNT1_PASSWORD_B: &str = "password b for account1 test";

    #[cfg(feature = "tpm")]
    fn setup_tpm() -> BoxedDynTpm {
        use kanidm_hsm_crypto::provider::TssTpm;
        BoxedDynTpm::new(TssTpm::new("device:/dev/tpmrm0").expect("Unable to build Tpm Context"))
    }

    #[cfg(not(feature = "tpm"))]
    fn setup_tpm() -> BoxedDynTpm {
        use kanidm_hsm_crypto::provider::SoftTpm;
        BoxedDynTpm::new(SoftTpm::new())
    }

    #[tokio::test]
    async fn invalid_hsm_machine_key_is_not_treated_as_missing() {
        let db = Db::new("").expect("failed to create.");
        let mut dbtxn = db.write().await;
        assert!(dbtxn.migrate().is_ok());
        assert!(dbtxn
            .conn
            .execute(
                "INSERT INTO hsm_int_t (key, value) VALUES ('mk', ?1)",
                [b"invalid".as_slice()],
            )
            .is_ok());

        assert!(matches!(
            dbtxn.get_hsm_machine_key(),
            Err(CacheError::SerdeJson)
        ));
    }

    #[tokio::test]
    async fn uninitialized_database_has_no_hsm_machine_key() {
        let db = Db::new("").expect("failed to create.");
        assert!(matches!(db.get_loadable_hsm_key().await, Ok(None)));
    }

    #[test]
    #[allow(clippy::expect_used)]
    fn existing_read_write_open_does_not_create_database() {
        let file = TestDbFile::new();
        assert!(!Path::new(&file.0).exists());

        assert!(Db::open_existing_read_write(&file.0)
            .expect("open existing database")
            .is_none());
        assert!(!Path::new(&file.0).exists());
    }

    #[tokio::test]
    #[allow(clippy::expect_used)]
    async fn existing_read_write_open_recovers_hot_journal() {
        const HOT_JOURNAL_PATH: &str = "HIMMELBLAU_TEST_HOT_JOURNAL_PATH";

        if let Ok(path) = std::env::var(HOT_JOURNAL_PATH) {
            let conn = Connection::open(&path).expect("open recovery test database");
            conn.execute_batch(
                "PRAGMA journal_mode = DELETE;
                 BEGIN EXCLUSIVE;
                 UPDATE recovery_test SET value = 2;",
            )
            .expect("create hot rollback journal");
            assert!(Path::new(&format!("{path}-journal")).exists());
            std::process::exit(0);
        }

        let file = TestDbFile::new();
        let conn = Connection::open(&file.0).expect("create recovery test database");
        conn.execute_batch(
            "PRAGMA journal_mode = DELETE;
             CREATE TABLE recovery_test (value INTEGER NOT NULL);
             INSERT INTO recovery_test VALUES (1);",
        )
        .expect("initialize recovery test database");
        drop(conn);

        let status = std::process::Command::new(
            std::env::current_exe().expect("get current test executable"),
        )
        .args([
            "--exact",
            "db::tests::existing_read_write_open_recovers_hot_journal",
            "--nocapture",
        ])
        .env(HOT_JOURNAL_PATH, &file.0)
        .status()
        .expect("run hot-journal child process");
        assert!(status.success(), "hot-journal child failed: {status}");
        assert!(Path::new(&format!("{}-journal", file.0)).exists());

        let db = Db::open_existing_read_write(&file.0)
            .expect("open existing database for recovery")
            .expect("database exists");
        let txn = db.read().await;
        let value = txn
            .txn
            .conn
            .query_row("SELECT value FROM recovery_test", [], |row| {
                row.get::<_, i64>(0)
            })
            .expect("read recovered database");
        assert_eq!(value, 1);
    }

    fn test_account() -> UserToken {
        UserToken {
            name: "testuser".to_string(),
            spn: "testuser@example.com".to_string(),
            displayname: "Before".to_string(),
            real_gidnumber: Some(2000),
            gidnumber: 2000,
            uuid: uuid::uuid!("0302b99c-f0f6-41ab-9492-852692b0fd16"),
            shell: None,
            groups: Vec::new(),
            tenant_id: Some(uuid::uuid!("58e8a301-2502-4814-81c5-a4d17c399a45")),
            oidc_account_id: None,
            valid: true,
        }
    }

    async fn setup_file_db(file: &TestDbFile) -> Db {
        let db = Db::new(&file.0).expect("failed to create.");
        let mut dbtxn = db.write().await;
        dbtxn.migrate().unwrap();
        dbtxn.update_account(&test_account(), 300).unwrap();
        dbtxn.commit().unwrap();
        db
    }

    #[tokio::test]
    async fn read_does_not_wait_for_a_write_larger_than_the_page_cache() {
        let file = TestDbFile::new();
        let db = setup_file_db(&file).await;

        let dbtxn = db.write().await;
        dbtxn
            .conn
            .execute_batch("PRAGMA cache_size = 5; CREATE TABLE filler (data BLOB)")
            .unwrap();
        for _ in 0..400 {
            dbtxn
                .conn
                .execute("INSERT INTO filler VALUES (randomblob(4000))", [])
                .unwrap();
        }

        let id = Id::Name(test_account().spn);
        assert!(db.read().await.get_account(&id).unwrap().is_some());
    }

    #[tokio::test]
    async fn read_gives_up_quickly_while_another_connection_holds_the_lock() {
        let file = TestDbFile::new();
        let db = setup_file_db(&file).await;
        let other = rusqlite::Connection::open(&file.0).unwrap();
        other.execute_batch("BEGIN EXCLUSIVE").unwrap();

        let started = std::time::Instant::now();
        let id = Id::Name(test_account().spn);
        assert!(db.read().await.get_account(&id).is_err());
        assert!(started.elapsed() < std::time::Duration::from_secs(1));

        other.execute_batch("ROLLBACK").unwrap();
        assert!(db.read().await.get_account(&id).unwrap().is_some());
    }

    #[tokio::test]
    async fn read_does_not_wait_for_an_open_write_transaction() {
        let file = TestDbFile::new();
        let db = setup_file_db(&file).await;
        let mut account = test_account();
        account.displayname = "After".to_string();
        let mut dbtxn = db.write().await;
        dbtxn.update_account(&account, 300).unwrap();

        let id = Id::Name(account.spn.clone());
        let mut reader = tokio::time::timeout(std::time::Duration::from_secs(5), db.read())
            .await
            .expect("lookup waited for the write transaction");
        let (cached, _) = reader.get_account(&id).unwrap().unwrap();
        assert_eq!(cached.displayname, "Before");
        drop(reader);

        dbtxn.commit().unwrap();
        let (cached, _) = db.read().await.get_account(&id).unwrap().unwrap();
        assert_eq!(cached.displayname, "After");
    }

    #[tokio::test]
    async fn test_cache_db_migrate_invalidates_legacy_account_expiry_once() {
        let db = Db::new("").expect("failed to create.");
        let mut dbtxn = db.write().await;
        dbtxn.migrate().unwrap();

        // Version 1 has the same tables, but lookup-only accounts were cached
        // with future expiries even when they had never authenticated.
        dbtxn.set_db_version(DBV_MAIN, 1).unwrap();
        let group = GroupToken {
            name: "testgroup".to_string(),
            spn: "testgroup@example.com".to_string(),
            gidnumber: 2001,
            uuid: uuid::uuid!("b500be97-8552-42a5-aca0-668bc5625705"),
        };
        let lookup_only = UserToken {
            name: "testuser".to_string(),
            spn: "testuser@example.com".to_string(),
            displayname: "Test User".to_string(),
            real_gidnumber: Some(2000),
            gidnumber: 2000,
            uuid: uuid::uuid!("0302b99c-f0f6-41ab-9492-852692b0fd16"),
            shell: None,
            groups: vec![group.clone()],
            tenant_id: Some(uuid::uuid!("58e8a301-2502-4814-81c5-a4d17c399a45")),
            oidc_account_id: None,
            valid: true,
        };
        let authenticated = UserToken {
            name: "authenticated".to_string(),
            spn: "authenticated@example.com".to_string(),
            gidnumber: 2002,
            uuid: uuid::uuid!("bcb7ca11-7049-4588-a761-aeacbeecffa8"),
            ..lookup_only.clone()
        };
        dbtxn.update_group(&group, 200).unwrap();
        dbtxn.update_account(&lookup_only, 200).unwrap();
        dbtxn.update_account(&authenticated, 200).unwrap();
        let password = b"existing password verifier".to_vec();
        dbtxn
            .conn
            .execute(
                "UPDATE account_t SET password = ?1 WHERE name = ?2",
                params![&password, &authenticated.name],
            )
            .unwrap();
        let key_tag = "authenticated@example.com/hello";
        let key_data = "existing sealed credential".to_string();
        dbtxn.insert_tagged_hsm_key(key_tag, &key_data).unwrap();
        assert_eq!(dbtxn.get_unexpired_accounts(100).unwrap().len(), 2);
        dbtxn.commit().unwrap();

        let mut dbtxn = db.write().await;
        dbtxn.migrate().unwrap();
        assert_eq!(dbtxn.get_db_version(DBV_MAIN), 3);
        assert!(dbtxn.get_unexpired_accounts(100).unwrap().is_empty());
        for account in [&lookup_only, &authenticated] {
            let (stored, expiry) = dbtxn
                .get_account(&Id::Name(account.spn.clone()))
                .unwrap()
                .unwrap();
            assert_eq!(expiry, 0);
            assert_eq!(
                serde_json::to_vec(&stored).unwrap(),
                serde_json::to_vec(account).unwrap()
            );
        }
        let stored_password: Vec<u8> = dbtxn
            .conn
            .query_row(
                "SELECT password FROM account_t WHERE name = ?1",
                [&authenticated.name],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(stored_password, password);
        assert_eq!(
            dbtxn.get_tagged_hsm_key::<String>(key_tag).unwrap(),
            Some(key_data)
        );
        assert_eq!(dbtxn.get_group_members(group.uuid).unwrap().len(), 2);
        assert_eq!(
            dbtxn
                .get_group(&Id::Name(group.spn.clone()))
                .unwrap()
                .unwrap()
                .1,
            200
        );
        dbtxn.commit().unwrap();

        // A subsequent authenticated refresh must survive future startups;
        // the untouched legacy lookup-only row must remain expired.
        let mut dbtxn = db.write().await;
        dbtxn.update_account(&authenticated, 300).unwrap();
        dbtxn.commit().unwrap();
        let mut dbtxn = db.write().await;
        dbtxn.migrate().unwrap();
        let accounts = dbtxn.get_unexpired_accounts(100).unwrap();
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].uuid, authenticated.uuid);
        dbtxn.commit().unwrap();
    }

    #[tokio::test]
    #[allow(clippy::expect_used, clippy::unwrap_used)]
    async fn test_cache_db_migrate_preserves_memberships_with_foreign_keys() {
        let db = Db::new("").expect("failed to create.");
        db.conn
            .lock()
            .await
            .pragma_update(None, "foreign_keys", true)
            .unwrap();

        let group = GroupToken {
            name: "testgroup".to_string(),
            spn: "testgroup@example.com".to_string(),
            gidnumber: 2001,
            uuid: uuid::uuid!("b500be97-8552-42a5-aca0-668bc5625705"),
        };
        let mut account = test_account();
        account.groups = vec![group.clone()];

        let mut dbtxn = db.write().await;
        dbtxn.migrate().unwrap();
        dbtxn.update_group(&group, 300).unwrap();
        dbtxn.update_account(&account, 300).unwrap();
        dbtxn.commit().unwrap();

        let dbtxn = db.write().await;
        dbtxn.set_db_version(DBV_MAIN, 2).unwrap();
        dbtxn.commit().unwrap();

        let mut dbtxn = db.write().await;
        dbtxn.migrate().unwrap();
        let members = dbtxn.get_group_members(group.uuid).unwrap();
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].spn, account.spn);
        dbtxn.commit().unwrap();
    }

    #[tokio::test]
    async fn test_clear_hello_keys() {
        let db = Db::new("").expect("failed to create.");
        let mut dbtxn = db.write().await;
        assert!(dbtxn.migrate().is_ok());

        let hello_keys = [
            "testuser@example.com/hello",
            "testuser@example.com/hello_decoupled",
            "testuser@example.com/hello_prt",
            "testuser@example.com/hello_refresh_token",
            "testuser@example.com/hello_totp",
        ];
        let unrelated_key = "testuser@example.com/not_hello";
        let value = "test value".to_string();

        for key in hello_keys {
            dbtxn.insert_tagged_hsm_key(key, &value).unwrap();
        }
        dbtxn.insert_tagged_hsm_key(unrelated_key, &value).unwrap();

        assert!(dbtxn.clear_hello_keys().is_ok());

        for key in hello_keys {
            let stored: Option<String> = dbtxn.get_tagged_hsm_key(key).unwrap();
            assert!(stored.is_none());
        }

        let stored: Option<String> = dbtxn.get_tagged_hsm_key(unrelated_key).unwrap();
        assert_eq!(stored, Some(value));

        assert!(dbtxn.commit().is_ok());
    }

    #[tokio::test]
    async fn test_cache_db_account_basic() {
        let db = Db::new("").expect("failed to create.");
        let mut dbtxn = db.write().await;
        assert!(dbtxn.migrate().is_ok());

        let mut ut1 = UserToken {
            name: "testuser".to_string(),
            spn: "testuser@example.com".to_string(),
            displayname: "Test User".to_string(),
            real_gidnumber: Some(2000),
            gidnumber: 2000,
            uuid: uuid::uuid!("0302b99c-f0f6-41ab-9492-852692b0fd16"),
            shell: None,
            groups: Vec::new(),
            tenant_id: Some(uuid::uuid!("58e8a301-2502-4814-81c5-a4d17c399a45")),
            oidc_account_id: None,
            valid: true,
        };

        let id_name = Id::Name("testuser".to_string());
        let id_name2 = Id::Name("testuser2".to_string());
        let id_spn = Id::Name("testuser@example.com".to_string());
        let id_spn2 = Id::Name("testuser2@example.com".to_string());
        let id_uuid = Id::Name("0302b99c-f0f6-41ab-9492-852692b0fd16".to_string());
        let id_gid = Id::Gid(2000);

        // test finding no account
        let r1 = dbtxn.get_account(&id_name).unwrap();
        assert!(r1.is_none());
        let r2 = dbtxn.get_account(&id_spn).unwrap();
        assert!(r2.is_none());
        let r3 = dbtxn.get_account(&id_uuid).unwrap();
        assert!(r3.is_none());
        let r4 = dbtxn.get_account(&id_gid).unwrap();
        assert!(r4.is_none());

        // test adding an account
        dbtxn.update_account(&ut1, 0).unwrap();

        // test we can get it.
        let r1 = dbtxn.get_account(&id_name).unwrap();
        assert!(r1.is_some());
        let r2 = dbtxn.get_account(&id_spn).unwrap();
        assert!(r2.is_some());
        let r3 = dbtxn.get_account(&id_uuid).unwrap();
        assert!(r3.is_some());
        let r4 = dbtxn.get_account(&id_gid).unwrap();
        assert!(r4.is_some());

        // test adding an account that was renamed
        ut1.name = "testuser2".to_string();
        ut1.spn = "testuser2@example.com".to_string();
        dbtxn.update_account(&ut1, 0).unwrap();

        // get the account
        let r1 = dbtxn.get_account(&id_name).unwrap();
        assert!(r1.is_none());
        let r2 = dbtxn.get_account(&id_spn).unwrap();
        assert!(r2.is_none());
        let r1 = dbtxn.get_account(&id_name2).unwrap();
        assert!(r1.is_some());
        let r2 = dbtxn.get_account(&id_spn2).unwrap();
        assert!(r2.is_some());
        let r3 = dbtxn.get_account(&id_uuid).unwrap();
        assert!(r3.is_some());
        let r4 = dbtxn.get_account(&id_gid).unwrap();
        assert!(r4.is_some());

        // Clear cache
        assert!(dbtxn.clear().is_ok());

        // should be nothing
        let r1 = dbtxn.get_account(&id_name2).unwrap();
        assert!(r1.is_none());
        let r2 = dbtxn.get_account(&id_spn2).unwrap();
        assert!(r2.is_none());
        let r3 = dbtxn.get_account(&id_uuid).unwrap();
        assert!(r3.is_none());
        let r4 = dbtxn.get_account(&id_gid).unwrap();
        assert!(r4.is_none());

        assert!(dbtxn.commit().is_ok());
    }

    #[tokio::test]
    async fn test_cache_db_group_basic() {
        let db = Db::new("").expect("failed to create.");
        let mut dbtxn = db.write().await;
        assert!(dbtxn.migrate().is_ok());

        let mut gt1 = GroupToken {
            name: "testgroup".to_string(),
            spn: "testgroup@example.com".to_string(),
            gidnumber: 2000,
            uuid: uuid::uuid!("0302b99c-f0f6-41ab-9492-852692b0fd16"),
        };

        let id_name = Id::Name("testgroup".to_string());
        let id_name2 = Id::Name("testgroup2".to_string());
        let id_spn = Id::Name("testgroup@example.com".to_string());
        let id_spn2 = Id::Name("testgroup2@example.com".to_string());
        let id_uuid = Id::Name("0302b99c-f0f6-41ab-9492-852692b0fd16".to_string());
        let id_gid = Id::Gid(2000);

        // test finding no group
        let r1 = dbtxn.get_group(&id_name).unwrap();
        assert!(r1.is_none());
        let r2 = dbtxn.get_group(&id_spn).unwrap();
        assert!(r2.is_none());
        let r3 = dbtxn.get_group(&id_uuid).unwrap();
        assert!(r3.is_none());
        let r4 = dbtxn.get_group(&id_gid).unwrap();
        assert!(r4.is_none());

        // test adding a group
        dbtxn.update_group(&gt1, 0).unwrap();
        let r1 = dbtxn.get_group(&id_name).unwrap();
        assert!(r1.is_some());
        let r2 = dbtxn.get_group(&id_spn).unwrap();
        assert!(r2.is_some());
        let r3 = dbtxn.get_group(&id_uuid).unwrap();
        assert!(r3.is_some());
        let r4 = dbtxn.get_group(&id_gid).unwrap();
        assert!(r4.is_some());

        // add a group via update
        gt1.name = "testgroup2".to_string();
        gt1.spn = "testgroup2@example.com".to_string();
        dbtxn.update_group(&gt1, 0).unwrap();
        let r1 = dbtxn.get_group(&id_name).unwrap();
        assert!(r1.is_none());
        let r2 = dbtxn.get_group(&id_spn).unwrap();
        assert!(r2.is_none());
        let r1 = dbtxn.get_group(&id_name2).unwrap();
        assert!(r1.is_some());
        let r2 = dbtxn.get_group(&id_spn2).unwrap();
        assert!(r2.is_some());
        let r3 = dbtxn.get_group(&id_uuid).unwrap();
        assert!(r3.is_some());
        let r4 = dbtxn.get_group(&id_gid).unwrap();
        assert!(r4.is_some());

        // clear cache
        assert!(dbtxn.clear().is_ok());

        // should be nothing.
        let r1 = dbtxn.get_group(&id_name2).unwrap();
        assert!(r1.is_none());
        let r2 = dbtxn.get_group(&id_spn2).unwrap();
        assert!(r2.is_none());
        let r3 = dbtxn.get_group(&id_uuid).unwrap();
        assert!(r3.is_none());
        let r4 = dbtxn.get_group(&id_gid).unwrap();
        assert!(r4.is_none());

        assert!(dbtxn.commit().is_ok());
    }

    #[tokio::test]
    async fn test_cache_db_account_group_update() {
        let db = Db::new("").expect("failed to create.");
        let mut dbtxn = db.write().await;
        assert!(dbtxn.migrate().is_ok());

        let gt1 = GroupToken {
            name: "testuser".to_string(),
            spn: "testuser@example.com".to_string(),
            gidnumber: 2000,
            uuid: uuid::uuid!("0302b99c-f0f6-41ab-9492-852692b0fd16"),
        };

        let gt2 = GroupToken {
            name: "testgroup".to_string(),
            spn: "testgroup@example.com".to_string(),
            gidnumber: 2001,
            uuid: uuid::uuid!("b500be97-8552-42a5-aca0-668bc5625705"),
        };

        let mut ut1 = UserToken {
            name: "testuser".to_string(),
            spn: "testuser@example.com".to_string(),
            displayname: "Test User".to_string(),
            real_gidnumber: Some(2000),
            gidnumber: 2000,
            uuid: uuid::uuid!("0302b99c-f0f6-41ab-9492-852692b0fd16"),
            shell: None,
            groups: vec![gt1.clone(), gt2],
            tenant_id: Some(uuid::uuid!("58e8a301-2502-4814-81c5-a4d17c399a45")),
            oidc_account_id: None,
            valid: true,
        };

        // First, add the groups.
        ut1.groups.iter().for_each(|g| {
            dbtxn.update_group(g, 0).unwrap();
        });

        // The add the account
        dbtxn.update_account(&ut1, 0).unwrap();

        // Now, get the memberships of the two groups.
        let m1 = dbtxn
            .get_group_members(uuid::uuid!("0302b99c-f0f6-41ab-9492-852692b0fd16"))
            .unwrap();
        let m2 = dbtxn
            .get_group_members(uuid::uuid!("b500be97-8552-42a5-aca0-668bc5625705"))
            .unwrap();
        assert!(m1[0].name == "testuser");
        assert!(m2[0].name == "testuser");

        // Now alter testuser, remove gt2, update.
        ut1.groups = vec![gt1];
        dbtxn.update_account(&ut1, 0).unwrap();

        // Check that the memberships have updated correctly.
        let m1 = dbtxn
            .get_group_members(uuid::uuid!("0302b99c-f0f6-41ab-9492-852692b0fd16"))
            .unwrap();
        let m2 = dbtxn
            .get_group_members(uuid::uuid!("b500be97-8552-42a5-aca0-668bc5625705"))
            .unwrap();
        assert!(m1[0].name == "testuser");
        assert!(m2.is_empty());

        assert!(dbtxn.commit().is_ok());
    }

    #[tokio::test]
    async fn test_cache_db_account_password() {
        let db = Db::new("").expect("failed to create.");

        let mut dbtxn = db.write().await;
        assert!(dbtxn.migrate().is_ok());

        let mut hsm = setup_tpm();

        let auth_value = AuthValue::ephemeral().unwrap();

        let loadable_machine_key = hsm.root_storage_key_create(&auth_value).unwrap();
        let machine_key = hsm
            .root_storage_key_load(&auth_value, &loadable_machine_key)
            .unwrap();

        let loadable_hmac_key = hsm.hmac_s256_create(&machine_key).unwrap();
        let hmac_key = hsm
            .hmac_s256_load(&machine_key, &loadable_hmac_key)
            .unwrap();

        let uuid1 = uuid::uuid!("0302b99c-f0f6-41ab-9492-852692b0fd16");
        let mut ut1 = UserToken {
            name: "testuser".to_string(),
            spn: "testuser@example.com".to_string(),
            displayname: "Test User".to_string(),
            real_gidnumber: Some(2000),
            gidnumber: 2000,
            uuid: uuid1,
            shell: None,
            groups: Vec::new(),
            tenant_id: Some(uuid::uuid!("58e8a301-2502-4814-81c5-a4d17c399a45")),
            oidc_account_id: None,
            valid: true,
        };

        // Test that with no account, is false
        assert!(matches!(
            dbtxn.check_account_password(uuid1, TESTACCOUNT1_PASSWORD_A, &mut hsm, &hmac_key),
            Ok(false)
        ));
        // test adding an account
        dbtxn.update_account(&ut1, 0).unwrap();
        // check with no password is false.
        assert!(matches!(
            dbtxn.check_account_password(uuid1, TESTACCOUNT1_PASSWORD_A, &mut hsm, &hmac_key),
            Ok(false)
        ));
        // update the pw
        assert!(dbtxn
            .update_account_password(uuid1, TESTACCOUNT1_PASSWORD_A, &mut hsm, &hmac_key)
            .is_ok());
        // Check it now works.
        assert!(matches!(
            dbtxn.check_account_password(uuid1, TESTACCOUNT1_PASSWORD_A, &mut hsm, &hmac_key),
            Ok(true)
        ));
        assert!(matches!(
            dbtxn.check_account_password(uuid1, TESTACCOUNT1_PASSWORD_B, &mut hsm, &hmac_key),
            Ok(false)
        ));
        // Update the pw
        assert!(dbtxn
            .update_account_password(uuid1, TESTACCOUNT1_PASSWORD_B, &mut hsm, &hmac_key)
            .is_ok());
        // Check it matches.
        assert!(matches!(
            dbtxn.check_account_password(uuid1, TESTACCOUNT1_PASSWORD_A, &mut hsm, &hmac_key),
            Ok(false)
        ));
        assert!(matches!(
            dbtxn.check_account_password(uuid1, TESTACCOUNT1_PASSWORD_B, &mut hsm, &hmac_key),
            Ok(true)
        ));

        // Check that updating the account does not break the password.
        ut1.displayname = "Test User Update".to_string();
        dbtxn.update_account(&ut1, 0).unwrap();
        assert!(matches!(
            dbtxn.check_account_password(uuid1, TESTACCOUNT1_PASSWORD_B, &mut hsm, &hmac_key),
            Ok(true)
        ));

        assert!(dbtxn.commit().is_ok());
    }

    #[tokio::test]
    async fn test_cache_db_group_rename_duplicate() {
        let db = Db::new("").expect("failed to create.");
        let mut dbtxn = db.write().await;
        assert!(dbtxn.migrate().is_ok());

        let mut gt1 = GroupToken {
            name: "testgroup".to_string(),
            spn: "testgroup@example.com".to_string(),
            gidnumber: 2000,
            uuid: uuid::uuid!("0302b99c-f0f6-41ab-9492-852692b0fd16"),
        };

        let gt2 = GroupToken {
            name: "testgroup".to_string(),
            spn: "testgroup@example.com".to_string(),
            gidnumber: 2001,
            uuid: uuid::uuid!("799123b2-3802-4b19-b0b8-1ffae2aa9a4b"),
        };

        let id_name = Id::Name("testgroup".to_string());
        let id_name2 = Id::Name("testgroup2".to_string());

        // test finding no group
        let r1 = dbtxn.get_group(&id_name).unwrap();
        assert!(r1.is_none());

        // test adding a group
        dbtxn.update_group(&gt1, 0).unwrap();
        let r0 = dbtxn.get_group(&id_name).unwrap();
        assert!(r0.unwrap().0.uuid == uuid::uuid!("0302b99c-f0f6-41ab-9492-852692b0fd16"));

        // Do the "rename" of gt1 which is what would allow gt2 to be valid.
        gt1.name = "testgroup2".to_string();
        gt1.spn = "testgroup2@example.com".to_string();
        // Now, add gt2 which dups on gt1 name/spn.
        dbtxn.update_group(&gt2, 0).unwrap();
        assert!(dbtxn.get_group(&id_name).is_err());
        let gid_owner = |dbtxn: &mut super::DbTxn<'_>, gid| {
            dbtxn
                .get_group(&Id::Gid(gid))
                .ok()
                .flatten()
                .map(|(g, _)| g.uuid)
        };
        assert_eq!(gid_owner(&mut dbtxn, 2000), Some(gt1.uuid));
        assert_eq!(gid_owner(&mut dbtxn, 2001), Some(gt2.uuid));
        let mut colliding = gt2.clone();
        colliding.gidnumber = gt1.gidnumber;
        assert!(dbtxn.update_group(&colliding, 0).is_err());
        assert_eq!(gid_owner(&mut dbtxn, 2000), Some(gt1.uuid));
        let r3 = dbtxn.get_group(&id_name2).unwrap();
        assert!(r3.is_none());

        // Now finally update gt1
        dbtxn.update_group(&gt1, 0).unwrap();

        // Both now coexist
        let r4 = dbtxn.get_group(&id_name).unwrap();
        assert!(r4.unwrap().0.uuid == uuid::uuid!("799123b2-3802-4b19-b0b8-1ffae2aa9a4b"));
        let r5 = dbtxn.get_group(&id_name2).unwrap();
        assert!(r5.unwrap().0.uuid == uuid::uuid!("0302b99c-f0f6-41ab-9492-852692b0fd16"));

        assert!(dbtxn.commit().is_ok());
    }

    #[tokio::test]
    #[allow(clippy::expect_used, clippy::unwrap_used)]
    async fn test_cache_db_group_gid_collision_names_both_groups() {
        use crate::test_log::Events;
        let db = Db::new("").expect("failed to create.");
        let mut dbtxn = db.write().await;
        dbtxn.migrate().unwrap();
        let existing = GroupToken {
            name: "existing".to_string(),
            spn: "existing@example.com".to_string(),
            gidnumber: 3000,
            uuid: uuid::uuid!("5d0f7c1e-2a4b-4c8d-9e6f-1a2b3c4d5e6f"),
        };
        let incoming = GroupToken {
            name: "incoming".to_string(),
            spn: "incoming@example.org".to_string(),
            gidnumber: 3000,
            uuid: uuid::uuid!("8e1a2b3c-4d5e-4f60-8a7b-9c0d1e2f3a4b"),
        };
        dbtxn.update_group(&existing, 0).unwrap();

        let events = Events::default();
        let result = tracing::dispatcher::with_default(&events.dispatch(), || {
            dbtxn.update_group(&incoming, 0)
        });

        assert!(result.is_err());
        let collisions = events.with_message("Group GID already belongs to another cached group");
        assert_eq!(collisions.len(), 1, "{collisions:?}");
        assert_eq!(collisions[0].get("gid").map(String::as_str), Some("3000"));
        assert_eq!(
            collisions[0].get("existing"),
            Some(&existing.uuid.to_string())
        );
        assert_eq!(
            collisions[0].get("incoming"),
            Some(&incoming.uuid.to_string())
        );
        let (owner, _) = dbtxn.get_group(&Id::Gid(3000)).unwrap().unwrap();
        assert_eq!(owner.uuid, existing.uuid);
    }

    #[tokio::test]
    async fn test_cache_db_account_rename_duplicate() {
        let db = Db::new("").expect("failed to create.");
        let mut dbtxn = db.write().await;
        assert!(dbtxn.migrate().is_ok());

        let mut ut1 = UserToken {
            name: "testuser".to_string(),
            spn: "testuser@example.com".to_string(),
            displayname: "Test User".to_string(),
            real_gidnumber: Some(2000),
            gidnumber: 2000,
            uuid: uuid::uuid!("0302b99c-f0f6-41ab-9492-852692b0fd16"),
            shell: None,
            groups: Vec::new(),
            tenant_id: Some(uuid::uuid!("58e8a301-2502-4814-81c5-a4d17c399a45")),
            oidc_account_id: None,
            valid: true,
        };

        let ut2 = UserToken {
            name: "testuser".to_string(),
            spn: "testuser@example.com".to_string(),
            displayname: "Test User".to_string(),
            real_gidnumber: Some(2001),
            gidnumber: 2001,
            uuid: uuid::uuid!("799123b2-3802-4b19-b0b8-1ffae2aa9a4b"),
            shell: None,
            groups: Vec::new(),
            tenant_id: Some(uuid::uuid!("58e8a301-2502-4814-81c5-a4d17c399a45")),
            oidc_account_id: None,
            valid: true,
        };

        let id_name = Id::Name("testuser".to_string());
        let id_name2 = Id::Name("testuser2".to_string());

        // test finding no account
        let r1 = dbtxn.get_account(&id_name).unwrap();
        assert!(r1.is_none());

        // test adding an account
        dbtxn.update_account(&ut1, 0).unwrap();
        let r0 = dbtxn.get_account(&id_name).unwrap();
        assert!(r0.unwrap().0.uuid == uuid::uuid!("0302b99c-f0f6-41ab-9492-852692b0fd16"));

        // Do the "rename" of gt1 which is what would allow gt2 to be valid.
        ut1.name = "testuser2".to_string();
        ut1.spn = "testuser2@example.com".to_string();
        // Now, add gt2 which dups on gt1 name/spn.
        dbtxn.update_account(&ut2, 0).unwrap();
        let r2 = dbtxn.get_account(&id_name).unwrap();
        assert!(r2.unwrap().0.uuid == uuid::uuid!("799123b2-3802-4b19-b0b8-1ffae2aa9a4b"));
        let r3 = dbtxn.get_account(&id_name2).unwrap();
        assert!(r3.is_none());

        // Now finally update gt1
        dbtxn.update_account(&ut1, 0).unwrap();

        // Both now coexist
        let r4 = dbtxn.get_account(&id_name).unwrap();
        assert!(r4.unwrap().0.uuid == uuid::uuid!("799123b2-3802-4b19-b0b8-1ffae2aa9a4b"));
        let r5 = dbtxn.get_account(&id_name2).unwrap();
        assert!(r5.unwrap().0.uuid == uuid::uuid!("0302b99c-f0f6-41ab-9492-852692b0fd16"));

        assert!(dbtxn.commit().is_ok());
    }

    #[tokio::test]
    #[allow(clippy::expect_used, clippy::unwrap_used)]
    async fn test_cache_db_account_replacement_removes_synthetic_primary_group() {
        let db = Db::new("").expect("failed to create.");
        let mut dbtxn = db.write().await;
        dbtxn.migrate().unwrap();

        let primary = |account: &UserToken| GroupToken {
            name: account.spn.clone(),
            spn: account.spn.clone(),
            uuid: account.uuid,
            gidnumber: account.gidnumber,
        };
        fn replace(dbtxn: &mut super::DbTxn<'_>, account: &UserToken) -> Result<(), CacheError> {
            dbtxn.delete_replaced_accounts(account)?;
            account
                .groups
                .iter()
                .try_for_each(|g| dbtxn.update_group(g, 0))?;
            dbtxn.update_account(account, 0)
        }
        let mut old = test_account();
        old.groups = vec![primary(&old)];
        replace(&mut dbtxn, &old).unwrap();

        let mut recreated = old.clone();
        recreated.uuid = uuid::uuid!("6f1c2a14-3b8e-4d0a-9f6e-2c7b5d1e8a90");
        recreated.groups = vec![primary(&recreated)];
        replace(&mut dbtxn, &recreated).unwrap();

        let (account, _) = dbtxn
            .get_account(&Id::Name(old.spn.clone()))
            .unwrap()
            .unwrap();
        assert_eq!(account.uuid, recreated.uuid);
        let (group, _) = dbtxn.get_group(&Id::Gid(old.gidnumber)).unwrap().unwrap();
        assert_eq!(group.uuid, recreated.uuid);
        assert!(dbtxn.get_group_members(old.uuid).unwrap().is_empty());

        let unrelated = GroupToken {
            name: "unrelated".to_string(),
            spn: "unrelated@example.com".to_string(),
            uuid: uuid::uuid!("a3d5e7f9-1b2c-4d6e-8f0a-1b3c5d7e9f01"),
            gidnumber: recreated.gidnumber,
        };
        assert!(dbtxn.update_group(&unrelated, 0).is_err());
        let (group, _) = dbtxn.get_group(&Id::Gid(old.gidnumber)).unwrap().unwrap();
        assert_eq!(group.uuid, recreated.uuid);

        dbtxn.delete_account(recreated.uuid).unwrap();
        assert!(dbtxn.get_group(&Id::Gid(old.gidnumber)).unwrap().is_none());
        assert!(dbtxn.commit().is_ok());
    }

    #[tokio::test]
    #[allow(clippy::expect_used, clippy::unwrap_used)]
    async fn test_cache_db_account_replacement_ignores_name_case() {
        let db = Db::new("").expect("failed to create.");
        let mut dbtxn = db.write().await;
        dbtxn.migrate().unwrap();

        let old = test_account();
        dbtxn.update_account(&old, 0).unwrap();

        let mut recreated = old.clone();
        recreated.uuid = uuid::uuid!("6f1c2a14-3b8e-4d0a-9f6e-2c7b5d1e8a90");
        recreated.name = old.name.to_uppercase();
        recreated.spn = old.spn.to_uppercase();
        recreated.gidnumber = 2001;
        dbtxn.delete_replaced_accounts(&recreated).unwrap();
        dbtxn.update_account(&recreated, 0).unwrap();

        let (account, _) = dbtxn
            .get_account(&Id::Name(old.spn.clone()))
            .unwrap()
            .unwrap();
        assert_eq!(account.uuid, recreated.uuid);
        assert!(dbtxn
            .get_account(&Id::Gid(old.gidnumber))
            .unwrap()
            .is_none());
        assert!(dbtxn.commit().is_ok());
    }

    #[tokio::test]
    #[allow(clippy::expect_used, clippy::unwrap_used)]
    async fn test_cache_db_account_replacement_refuses_other_tenant() {
        let db = Db::new("").expect("failed to create.");
        let mut dbtxn = db.write().await;
        dbtxn.migrate().unwrap();

        let old = test_account();
        dbtxn.update_account(&old, 0).unwrap();

        for tenant_id in [
            Some(uuid::uuid!("b1c2d3e4-f5a6-4b7c-8d9e-0f1a2b3c4d5e")),
            None,
        ] {
            let mut other = old.clone();
            other.uuid = uuid::uuid!("6f1c2a14-3b8e-4d0a-9f6e-2c7b5d1e8a90");
            other.spn = old.spn.to_uppercase();
            other.gidnumber = 2001;
            other.tenant_id = tenant_id;
            assert!(matches!(
                dbtxn.delete_replaced_accounts(&other),
                Err(CacheError::TooManyResults)
            ));
        }

        let (account, _) = dbtxn
            .get_account(&Id::Name(old.spn.clone()))
            .unwrap()
            .unwrap();
        assert_eq!(account.uuid, old.uuid);
        assert!(dbtxn.commit().is_ok());
    }
}
