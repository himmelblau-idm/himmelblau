/*
 * Unix Azure Entra ID implementation
 * Copyright (C) William Brown <william@blackhats.net.au> and the Kanidm team 2018-2024
 * Copyright (C) David Mulder <dmulder@samba.org> 2024
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

// use async_trait::async_trait;
use hashbrown::HashSet;
use libc::uid_t;
use libkrimes::proto::KerberosCredentials;
use std::collections::{BTreeSet, HashMap};
use std::fmt::Display;
use std::fs;
use std::num::NonZeroUsize;
use std::ops::DerefMut;
use std::path::Path;
use std::string::ToString;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use lru::LruCache;
use tokio::sync::{Mutex, Notify};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::config::InitgroupsMode;
use crate::constants::SERVER_CONFIG_PATH;
use crate::db::{Cache, CacheError, CacheTxn, Db};
use crate::idprovider::himmelblau::is_synthetic_primary_group;
use crate::idprovider::interface::synthetic_primary_group_gid;
use crate::idprovider::interface::{
    AuthCacheAction,
    AuthCredHandler,
    AuthRequest,
    AuthResult,
    CacheState,
    GroupToken,
    Id,
    IdProvider,
    IdpError,
    // KeyStore,
    UserToken,
    UserTokenState,
};
use crate::reserved_ids::is_systemd_dynamic_id;
use crate::unix_config::{HomeAttr, UidAttr};
use crate::unix_proto::{HomeDirectoryInfo, NssGroup, NssUser, PamAuthRequest, PamAuthResponse};
use crate::user_map::UserMap;

use kanidm_hsm_crypto::{
    provider::BoxedDynTpm, structures::HmacS256Key as HmacKey, structures::StorageKey as MachineKey,
};

use tokio::sync::broadcast;

use himmelblau::auth::UserToken as UnixUserToken;

const NXCACHE_SIZE: NonZeroUsize = NonZeroUsize::new(128).unwrap();
const UNREACHABLE_RETRY: Duration = Duration::from_secs(15);

// These keys deliberately mirror account_t's UUID/name/SPN/GID conflicts.
// They are not tenant-scoped because the database's uniqueness constraints are not.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum PasswordCacheKey {
    Uuid(Uuid),
    Name(String),
    Spn(String),
    Gid(u32),
}

#[derive(Clone, Copy)]
struct PasswordCacheGeneration {
    identity_generation: u64,
    password_generation: Option<u64>,
    uuid: Uuid,
    tenant_id: Option<Uuid>,
}

#[derive(Debug, PartialEq, Eq)]
enum CacheUpdateResult {
    Updated,
    Superseded,
    IdentityChanged,
    UidConflict,
    PrimaryGidConflict,
}

#[derive(Debug)]
enum CacheUserTokenError {
    Cache(CacheError),
    PrimaryGidConflict,
}

impl From<CacheError> for CacheUserTokenError {
    fn from(error: CacheError) -> Self {
        Self::Cache(error)
    }
}

#[allow(clippy::large_enum_variant)]
pub enum AuthSession {
    InProgress {
        account_id: String,
        service: String,
        id: Id,
        token: Option<Box<UserToken>>,
        pending_password: Option<(u64, Zeroizing<String>)>,
        // Retain the accepted identity's order through local PIN/TOTP setup too.
        cache_generation: u64,
        identity_staged: bool,
        online_at_init: bool,
        cred_handler: AuthCredHandler,
        /// Some authentication operations may need to spawn background tasks. These tasks need
        /// to know when to stop as the caller has disconnected. This reciever allows that, so
        /// that tasks which .resubscribe() to this channel can then select! on it and be notified
        /// when they need to stop.
        shutdown_rx: broadcast::Receiver<()>,
        no_hello_pin: bool,
        force_reauth: bool,
    },
    Success(String),
    Denied,
}

/// How a user lookup treats an expired entry while the provider may be reachable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnExpiry {
    Refresh,
    RefreshIfReachable,
    RefreshInBackground,
}

#[derive(Default)]
struct IdentityRefreshes {
    queued: Vec<String>,
    // At most one refresh per identity per cache lifetime.
    next_allowed: HashMap<String, SystemTime>,
}

fn refresh_due(state: &CacheState) -> bool {
    match state {
        CacheState::Online => true,
        CacheState::OfflineNextCheck(time) => SystemTime::now() >= *time,
        CacheState::Offline => false,
    }
}

#[derive(Clone, Default)]
struct LocalIdentitySnapshot {
    identities: HashSet<Id>,
    groups: HashSet<Id>,
    // Only the configured UPN may use this local account's UID/primary GID.
    mapped_primary_ids: HashMap<String, (u32, u32)>,
}

pub struct Resolver<I>
where
    I: IdProvider + Sync,
{
    // Generic / modular types.
    db: Db,
    hsm: Mutex<BoxedDynTpm>,
    machine_key: MachineKey,
    hmac_key: HmacKey,
    client: I,
    pam_allow_groups: BTreeSet<String>,
    oidc_auth: bool,
    timeout_seconds: u64,
    default_shell: String,
    home_prefix: String,
    home_attr: HomeAttr,
    home_alias: Option<HomeAttr>,
    uid_attr_map: UidAttr,
    gid_attr_map: UidAttr,
    initgroups_mode: InitgroupsMode,
    allow_id_overrides: HashSet<Id>,
    user_map: UserMap,
    nxset: Mutex<LocalIdentitySnapshot>,
    nxcache: Mutex<LruCache<Id, SystemTime>>,
    password_generation: AtomicU64,
    // Keep committed identity observations and password invalidations while older sessions exist.
    // Both this map and all pending sessions disappear on daemon restart.
    password_cache_generations: Mutex<HashMap<PasswordCacheKey, PasswordCacheGeneration>>,
    identity_refreshes: Mutex<IdentityRefreshes>,
    identity_refresh_ready: Notify,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolverError;

pub type ResolverResult<T> = Result<T, ResolverError>;

impl Display for ResolverError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("resolver error")
    }
}

impl std::error::Error for ResolverError {}

impl From<()> for ResolverError {
    fn from(_: ()) -> Self {
        Self
    }
}

impl Display for Id {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&match self {
            Id::Name(s) => s.to_string(),
            Id::Gid(g) => g.to_string(),
        })
    }
}

#[cfg(test)]
#[allow(clippy::items_after_test_module)]
#[allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::unwrap_used
)]
mod tests {
    use super::{AuthSession, CacheUpdateResult, CacheUserTokenError, OnExpiry, Resolver};
    use crate::config::InitgroupsMode;
    use crate::db::{Cache, CacheTxn, Db, KeyStoreTxn};
    use crate::idprovider::interface::{
        tpm, AuthCacheAction, AuthCredHandler, AuthRequest, AuthResult, CacheState, GroupToken, Id,
        IdProvider, IdpError, UserToken, UserTokenState,
    };
    use crate::unix_config::{HomeAttr, UidAttr};
    use crate::unix_proto::{PamAuthRequest, PamAuthResponse};
    use crate::user_map::UserMap;
    use async_trait::async_trait;
    use himmelblau::UserToken as UnixUserToken;
    use kanidm_hsm_crypto::{provider::BoxedDynTpm, provider::SoftTpm, provider::Tpm, AuthValue};
    use libkrimes::proto::KerberosCredentials;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::RwLock;
    use std::time::{Duration, SystemTime};
    use tokio::sync::{broadcast, Notify};

    #[tokio::test]
    async fn local_uid_does_not_exclude_enrolled_group() {
        let resolver = setup_resolver().await;
        resolver
            .reload_nxset(
                [
                    ("local-user".to_string(), 1000, 1003),
                    ("private-user".to_string(), 2201, 2201),
                ]
                .into_iter(),
                [("local-group".to_string(), 2200)].into_iter(),
            )
            .await;
        let mut token = test_token();
        token.groups[0].gidnumber = 1000;
        token.groups[0].uuid = uuid::uuid!("178d0231-deef-4e04-b04c-e259985db84d");
        let mut blocked = token.groups[0].clone();
        blocked.name = "another-entra-group".to_string();
        blocked.spn = blocked.name.clone();
        blocked.uuid = uuid::uuid!("b7c2b94e-7de9-475a-856e-553a8d7a4410");
        blocked.gidnumber = 2200;
        token.groups.push(blocked);
        let mut private = token.groups[0].clone();
        private.name = "private-entra-group".to_string();
        private.spn = private.name.clone();
        private.uuid = uuid::uuid!("ba3de6b9-d19d-423d-83f4-fc99c4f1b1d0");
        private.gidnumber = 2201;
        token.groups.push(private);
        resolver
            .set_cache_usertoken(&mut token, false)
            .await
            .unwrap();
        assert!(resolver.get_nssgroup_gid(1000).await.unwrap().is_some());
        assert!(resolver.get_nssgroup_gid(2200).await.unwrap().is_none());
        assert!(resolver.get_nssgroup_gid(2201).await.unwrap().is_none());
        assert!(resolver.check_nxset(None, Some(1000)).await);
        assert!(resolver.check_nxset(None, Some(2200)).await);
        let nxset = resolver.nxset.lock().await;
        assert!(Resolver::<OfflineFallbackProvider>::excluded(
            &nxset.groups,
            None,
            Some(1003)
        ));
        assert!(Resolver::<OfflineFallbackProvider>::excluded(
            &nxset.groups,
            Some("local-user"),
            None
        ));
    }

    #[tokio::test]
    async fn primary_gid_policy_blocks_local_and_reserved_cache_entries() {
        let resolver = setup_resolver().await;
        resolver.client.set_cache_state(CacheState::Offline);
        resolver
            .reload_nxset(
                std::iter::empty(),
                [("local-group".to_string(), 2200)].into_iter(),
            )
            .await;

        for primary_gid in [2200, crate::reserved_ids::SYSTEMD_DYNAMIC_ID_MIN] {
            let mut token = test_token();
            token.real_gidnumber = Some(primary_gid);
            assert!(resolver
                .set_cache_usertoken(&mut token, false)
                .await
                .is_err());

            // Seed the database directly to represent a mapping cached by an
            // older version before this policy was enforced on writes.
            let expiry = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_secs()
                + 3600;
            let mut dbtxn = resolver.db.write().await;
            dbtxn.update_account(&token, expiry).unwrap();
            dbtxn.commit().unwrap();

            assert!(resolver
                .lookup_cached_usertoken(&Id::Name(token.name.clone()))
                .await
                .unwrap()
                .1
                .is_none());
            assert!(resolver
                .get_nssaccount_name(&token.name, OnExpiry::Refresh)
                .await
                .unwrap()
                .is_none());
            assert!(resolver
                .pam_account_beginsession(&token.name)
                .await
                .unwrap()
                .is_none());
            assert!(resolver
                .get_unexpired_nssaccounts()
                .await
                .unwrap()
                .is_empty());
        }
    }

    #[tokio::test]
    async fn primary_gid_policy_preserves_shared_remote_groups() {
        let resolver = setup_resolver().await;
        resolver
            .reload_nxset(
                std::iter::empty(),
                [("local-group".to_string(), 2200)].into_iter(),
            )
            .await;

        let primary_group = GroupToken {
            name: "remote-primary-group".to_string(),
            spn: "remote-primary-group".to_string(),
            uuid: uuid::uuid!("48d69d70-b372-44b3-809c-f4892436639d"),
            gidnumber: 2300,
        };
        let mut first = test_token();
        first.gidnumber = 3000;
        first.real_gidnumber = Some(primary_group.gidnumber);
        first.groups.push(primary_group.clone());
        let mut second = first.clone();
        second.name = "second-user".to_string();
        second.spn = "second-user@example.com".to_string();
        second.uuid = uuid::uuid!("74957638-e270-458c-b2b6-b8c14ce58e9f");
        second.gidnumber = 3001;

        resolver
            .set_cache_usertoken(&mut first, false)
            .await
            .unwrap();
        resolver
            .set_cache_usertoken(&mut second, false)
            .await
            .unwrap();

        let users = resolver.get_unexpired_nssaccounts().await.unwrap();
        assert_eq!(users.len(), 2);
        assert!(users.iter().all(|user| user.gid == primary_group.gidnumber));
        assert!(resolver
            .get_nssgroup_gid(primary_group.gidnumber)
            .await
            .unwrap()
            .is_some());
    }

    #[tokio::test]
    async fn primary_gid_policy_preserves_explicit_local_user_mapping() {
        for group_name in ["shared-primary", "local-user"] {
            let resolver = setup_mapped_resolver().await;
            resolver.client.set_cache_state(CacheState::Offline);
            resolver
                .reload_nxset(
                    [("local-user".to_string(), 2000, 2200)].into_iter(),
                    [(group_name.to_string(), 2200)].into_iter(),
                )
                .await;

            let mut token = test_token();
            token.name = token.spn.clone();
            token.real_gidnumber = Some(2200);
            resolver
                .set_cache_usertoken(&mut token, false)
                .await
                .unwrap();

            let user = resolver
                .get_nssaccount_name(&token.spn, OnExpiry::Refresh)
                .await
                .unwrap()
                .unwrap();
            assert_eq!((user.uid, user.gid), (2000, 2200));
            let session = resolver
                .pam_account_beginsession(&token.spn)
                .await
                .unwrap()
                .unwrap();
            assert_eq!((session.uid, session.gid), (2000, 2200));
            let users = resolver.get_unexpired_nssaccounts().await.unwrap();
            assert_eq!(users.len(), 1);
            assert_eq!((users[0].uid, users[0].gid), (2000, 2200));

            // A mapped private group remains excluded for every other UPN,
            // even when its /etc/group name is itself an allowed local name.
            let mut unrelated = token.clone();
            unrelated.spn = "unmapped@example.com".to_string();
            unrelated.name = unrelated.spn.clone();
            assert!(matches!(
                resolver.set_cache_usertoken(&mut unrelated, false).await,
                Err(CacheUserTokenError::PrimaryGidConflict)
            ));
        }
    }

    #[tokio::test]
    async fn primary_gid_mapping_exception_requires_matching_local_ids() {
        let resolver = setup_mapped_resolver().await;
        resolver
            .reload_nxset(
                [("local-user".to_string(), 2000, 2200)].into_iter(),
                [
                    ("shared-primary".to_string(), 2200),
                    // A mapped username can also name a different local group.
                    ("local-user".to_string(), 2300),
                    ("another-local-group".to_string(), 2400),
                ]
                .into_iter(),
            )
            .await;

        for (uid, gid) in [(2001, 2200), (2000, 2300), (2000, 2400)] {
            let mut token = test_token();
            token.gidnumber = uid;
            token.real_gidnumber = Some(gid);
            assert!(matches!(
                resolver.set_cache_usertoken(&mut token, false).await,
                Err(CacheUserTokenError::PrimaryGidConflict)
            ));
        }

        let mut unrelated = test_token();
        unrelated.spn = "unmapped@example.com".to_string();
        unrelated.name = unrelated.spn.clone();
        unrelated.gidnumber = 3000;
        unrelated.real_gidnumber = Some(2300);
        assert!(matches!(
            resolver.set_cache_usertoken(&mut unrelated, false).await,
            Err(CacheUserTokenError::PrimaryGidConflict)
        ));

        // Initial provider placeholders use generated IDs before the local
        // mapping is resolved during authentication. Preserve that flow.
        let mut provisional = test_token();
        provisional.gidnumber = 3000;
        provisional.real_gidnumber = Some(3000);
        assert!(!resolver.check_primary_gid(&provisional).await);

        let reserved = crate::reserved_ids::SYSTEMD_DYNAMIC_ID_MIN;
        resolver
            .reload_nxset(
                [("local-user".to_string(), 2000, reserved)].into_iter(),
                std::iter::empty(),
            )
            .await;
        let mut token = test_token();
        token.real_gidnumber = Some(reserved);
        assert!(matches!(
            resolver.set_cache_usertoken(&mut token, false).await,
            Err(CacheUserTokenError::PrimaryGidConflict)
        ));
    }

    #[tokio::test]
    async fn primary_gid_mapping_refresh_rechecks_cached_users() {
        let resolver = setup_mapped_resolver().await;
        resolver.client.set_cache_state(CacheState::Offline);
        resolver
            .reload_nxset(
                [("local-user".to_string(), 2000, 2200)].into_iter(),
                [("shared-primary".to_string(), 2200)].into_iter(),
            )
            .await;
        let mut token = test_token();
        token.name = token.spn.clone();
        token.real_gidnumber = Some(2200);
        resolver
            .set_cache_usertoken(&mut token, false)
            .await
            .unwrap();

        // A changed UID, changed primary GID, or removed local account must
        // revoke the old mapping exception without requiring a cache purge.
        for local_ids in [Some((2001, 2200)), Some((2000, 2300)), None] {
            resolver
                .reload_nxset(
                    local_ids
                        .into_iter()
                        .map(|(uid, gid)| ("local-user".to_string(), uid, gid)),
                    [("shared-primary".to_string(), 2200)].into_iter(),
                )
                .await;
            assert!(resolver
                .lookup_cached_usertoken(&Id::Name(token.spn.clone()))
                .await
                .unwrap()
                .1
                .is_none());
            assert!(resolver
                .get_nssaccount_name(&token.spn, OnExpiry::Refresh)
                .await
                .unwrap()
                .is_none());
            assert!(resolver
                .pam_account_beginsession(&token.spn)
                .await
                .unwrap()
                .is_none());
            assert!(resolver
                .get_unexpired_nssaccounts()
                .await
                .unwrap()
                .is_empty());
        }
    }

    struct OfflineFallbackProvider {
        cache_state: RwLock<CacheState>,
        check_online_result: AtomicBool,
        probe_online_result: AtomicBool,
        unreachable_domain: RwLock<Option<String>>,
        probe_stall: AtomicBool,
        probe_release: Notify,
        cache_state_calls: AtomicUsize,
        check_online_calls: AtomicUsize,
        probe_online_calls: AtomicUsize,
        try_unseal_online: AtomicBool,
        user_get_calls: AtomicUsize,
        try_unseal_calls: AtomicUsize,
        user_get_error: AtomicUsize,
        user_get_stall: AtomicBool,
        user_get_release: Notify,
        user_get_goes_offline: AtomicBool,
        auth_token: RwLock<UserToken>,
    }

    impl OfflineFallbackProvider {
        fn new() -> Self {
            Self {
                cache_state: RwLock::new(CacheState::Online),
                check_online_result: AtomicBool::new(true),
                probe_online_result: AtomicBool::new(true),
                unreachable_domain: RwLock::new(None),
                probe_stall: AtomicBool::new(false),
                probe_release: Notify::new(),
                cache_state_calls: AtomicUsize::new(0),
                check_online_calls: AtomicUsize::new(0),
                probe_online_calls: AtomicUsize::new(0),
                try_unseal_online: AtomicBool::new(false),
                user_get_calls: AtomicUsize::new(0),
                try_unseal_calls: AtomicUsize::new(0),
                user_get_error: AtomicUsize::new(0),
                user_get_stall: AtomicBool::new(false),
                user_get_release: Notify::new(),
                user_get_goes_offline: AtomicBool::new(false),
                auth_token: RwLock::new(test_token()),
            }
        }

        fn auth_token(&self) -> UserToken {
            self.auth_token
                .read()
                .expect("auth token lock poisoned")
                .clone()
        }

        fn set_cache_state(&self, state: CacheState) {
            *self.cache_state.write().expect("cache state lock poisoned") = state;
        }
    }

    #[async_trait]
    impl IdProvider for OfflineFallbackProvider {
        async fn check_online(
            &self,
            _tpm: &mut tpm::provider::BoxedDynTpm,
            _now: SystemTime,
        ) -> bool {
            self.check_online_calls.fetch_add(1, Ordering::AcqRel);
            self.check_online_result.load(Ordering::Acquire)
        }

        async fn probe_online(&self, account_id: Option<&str>, _now: SystemTime) -> bool {
            self.probe_online_calls.fetch_add(1, Ordering::AcqRel);
            if self.probe_stall.load(Ordering::Acquire) {
                self.probe_release.notified().await;
            }
            let unreachable = self
                .unreachable_domain
                .read()
                .expect("unreachable domain lock poisoned")
                .clone();
            if let (Some(domain), Some(account_id)) = (unreachable, account_id) {
                if account_id.ends_with(&format!("@{domain}")) {
                    return false;
                }
            }
            self.probe_online_result.load(Ordering::Acquire)
        }

        async fn unix_user_get<D: KeyStoreTxn + Send>(
            &self,
            _id: &Id,
            _token: Option<&UserToken>,
            _keystore: &mut D,
            _tpm: &mut tpm::provider::BoxedDynTpm,
            _machine_key: &tpm::structures::StorageKey,
        ) -> Result<UserTokenState, IdpError> {
            self.user_get_calls.fetch_add(1, Ordering::AcqRel);
            if self.user_get_stall.load(Ordering::Acquire) {
                self.user_get_release.notified().await;
            }
            if self.user_get_goes_offline.load(Ordering::Acquire) {
                self.set_cache_state(CacheState::OfflineNextCheck(
                    SystemTime::now() + Duration::from_secs(60),
                ));
                return Ok(UserTokenState::UseCached);
            }
            match self.user_get_error.load(Ordering::Acquire) {
                1 => Err(IdpError::NotFound {
                    what: "user".to_string(),
                    where_: "test provider".to_string(),
                }),
                2 => Err(IdpError::BadRequest),
                3..=5 | 7 if matches!(_id, Id::Name(_)) => {
                    Ok(UserTokenState::LookupOnly(test_token()))
                }
                6 => Ok(UserTokenState::Update(self.auth_token())),
                8 => Ok(UserTokenState::LookupOnly(self.auth_token())),
                9 => Ok(UserTokenState::Provisional(self.auth_token())),
                _ => Ok(UserTokenState::UseCached),
            }
        }

        async fn unix_user_access<D: KeyStoreTxn + Send>(
            &self,
            _id: &Id,
            _scopes: Vec<String>,
            _token: Option<&UserToken>,
            _client_id: Option<String>,
            _redirect_uri: Option<String>,
            _req_cnf: Option<String>,
            _keystore: &mut D,
            _tpm: &mut tpm::provider::BoxedDynTpm,
            _machine_key: &tpm::structures::StorageKey,
        ) -> Result<UnixUserToken, IdpError> {
            Err(IdpError::BadRequest)
        }

        async fn unix_user_tgts<D: KeyStoreTxn + Send>(
            &self,
            _id: &Id,
            _old_token: Option<&UserToken>,
            _keystore: &mut D,
            _tpm: &mut tpm::provider::BoxedDynTpm,
            _machine_key: &tpm::structures::StorageKey,
        ) -> (
            Option<Box<KerberosCredentials>>,
            Option<Box<KerberosCredentials>>,
            Option<String>,
            Option<String>,
        ) {
            (None, None, None, None)
        }

        async fn unix_user_prt_cookie<D: KeyStoreTxn + Send>(
            &self,
            _id: &Id,
            _token: Option<&UserToken>,
            _sso_nonce: Option<&str>,
            _keystore: &mut D,
            _tpm: &mut tpm::provider::BoxedDynTpm,
            _machine_key: &tpm::structures::StorageKey,
        ) -> Result<String, IdpError> {
            Err(IdpError::BadRequest)
        }

        async fn change_auth_token<D: KeyStoreTxn + Send>(
            &self,
            _account_id: &str,
            _token: &UnixUserToken,
            _new_tok: &str,
            _keystore: &mut D,
            _tpm: &mut tpm::provider::BoxedDynTpm,
            _machine_key: &tpm::structures::StorageKey,
        ) -> Result<bool, IdpError> {
            Err(IdpError::BadRequest)
        }

        async fn unix_user_online_auth_init<D: KeyStoreTxn + Send>(
            &self,
            _account_id: &str,
            _token: Option<&UserToken>,
            _service: &str,
            _no_hello_pin: bool,
            _force_reauth: bool,
            _gdm_browser: bool,
            _keystore: &mut D,
            _tpm: &mut tpm::provider::BoxedDynTpm,
            _machine_key: &tpm::structures::StorageKey,
            _shutdown_rx: &broadcast::Receiver<()>,
        ) -> Result<(AuthRequest, AuthCredHandler), IdpError> {
            if matches!(self.user_get_error.load(Ordering::Acquire), 3..=5 | 7 | 9) {
                return Ok((
                    AuthRequest::Password {
                        prompt: None,
                        long_prompt: None,
                    },
                    AuthCredHandler::None,
                ));
            }
            self.set_cache_state(CacheState::OfflineNextCheck(
                SystemTime::now() + Duration::from_secs(60),
            ));
            Err(IdpError::BadRequest)
        }

        async fn unix_user_online_auth_step<D: KeyStoreTxn + Send>(
            &self,
            _account_id: &str,
            _old_token: &UserToken,
            _service: &str,
            _no_hello_pin: bool,
            _cred_handler: &mut AuthCredHandler,
            _pam_next_req: PamAuthRequest,
            _keystore: &mut D,
            _tpm: &mut tpm::provider::BoxedDynTpm,
            _machine_key: &tpm::structures::StorageKey,
            _shutdown_rx: &broadcast::Receiver<()>,
        ) -> Result<(AuthResult, AuthCacheAction), IdpError> {
            if self.user_get_error.load(Ordering::Acquire) == 5 {
                return Ok((
                    AuthResult::Success {
                        token: self.auth_token(),
                    },
                    AuthCacheAction::None,
                ));
            }
            if self.user_get_error.load(Ordering::Acquire) == 3 {
                return Ok((
                    AuthResult::Success {
                        token: self.auth_token(),
                    },
                    AuthCacheAction::PasswordHashUpdate {
                        cred: match _pam_next_req {
                            PamAuthRequest::Password { cred } => cred,
                            _ => return Err(IdpError::BadRequest),
                        },
                    },
                ));
            }
            if matches!(self.user_get_error.load(Ordering::Acquire), 4 | 7) {
                if matches!(&_pam_next_req, PamAuthRequest::Password { cred } if cred == "direct-totp")
                {
                    return Ok((
                        AuthResult::Next(AuthRequest::HelloTOTP {
                            msg: "Enter local TOTP".to_string(),
                        }),
                        AuthCacheAction::None,
                    ));
                }
                if let PamAuthRequest::HelloTOTP { cred } = &_pam_next_req {
                    return Ok((
                        AuthResult::Success {
                            token: self.auth_token(),
                        },
                        if cred == "cache-password" {
                            AuthCacheAction::PasswordHashUpdate {
                                cred: "late-secret".to_string(),
                            }
                        } else {
                            AuthCacheAction::None
                        },
                    ));
                }
                if matches!(&_pam_next_req, PamAuthRequest::SetupPin { pin } if pin == "totp") {
                    return Ok((
                        AuthResult::Next(AuthRequest::HelloTOTP {
                            msg: "Enter local TOTP".to_string(),
                        }),
                        AuthCacheAction::None,
                    ));
                }
                if matches!(&_pam_next_req, PamAuthRequest::SetupPin { pin } if pin == "retry") {
                    return Ok((
                        AuthResult::Next(AuthRequest::SetupPin {
                            msg: "Try a different PIN".to_string(),
                        }),
                        AuthCacheAction::None,
                    ));
                }
                if matches!(_pam_next_req, PamAuthRequest::SetupPin { .. }) {
                    return Ok((
                        AuthResult::Success {
                            token: self.auth_token(),
                        },
                        AuthCacheAction::None,
                    ));
                }
                if self.user_get_error.load(Ordering::Acquire) == 7 {
                    return Ok((
                        AuthResult::Next(AuthRequest::SetupPin {
                            msg: "Set PIN".to_string(),
                        }),
                        AuthCacheAction::None,
                    ));
                }
                return Ok((
                    AuthResult::Next(AuthRequest::SetupPin {
                        msg: "Set PIN".to_string(),
                    }),
                    AuthCacheAction::PasswordHashUpdate {
                        cred: match _pam_next_req {
                            PamAuthRequest::Password { cred } => cred,
                            _ => return Err(IdpError::BadRequest),
                        },
                    },
                ));
            }
            Err(IdpError::BadRequest)
        }

        async fn unix_user_offline_auth_init<D: KeyStoreTxn + Send>(
            &self,
            _account_id: &str,
            _token: Option<&UserToken>,
            _service: &str,
            _no_hello_pin: bool,
            _keystore: &mut D,
        ) -> Result<(AuthRequest, AuthCredHandler), IdpError> {
            Ok((AuthRequest::Pin, AuthCredHandler::None))
        }

        async fn unix_user_offline_auth_step<D: KeyStoreTxn + Send>(
            &self,
            _account_id: &str,
            _token: &UserToken,
            _cred_handler: &mut AuthCredHandler,
            _pam_next_req: PamAuthRequest,
            _keystore: &mut D,
            _tpm: &mut tpm::provider::BoxedDynTpm,
            _machine_key: &tpm::structures::StorageKey,
            _online_at_init: bool,
        ) -> Result<AuthResult, IdpError> {
            Err(IdpError::BadRequest)
        }

        async fn unix_user_try_unseal<D: KeyStoreTxn + Send>(
            &self,
            _account_id: &str,
            _cred: &str,
            _keystore: &mut D,
            _tpm: &mut tpm::provider::BoxedDynTpm,
            _machine_key: &tpm::structures::StorageKey,
            online: bool,
        ) -> Result<bool, IdpError> {
            self.try_unseal_calls.fetch_add(1, Ordering::AcqRel);
            self.try_unseal_online.store(online, Ordering::Release);
            Ok(true)
        }

        async fn unix_group_get(
            &self,
            _id: &Id,
            _tpm: &mut tpm::provider::BoxedDynTpm,
        ) -> Result<GroupToken, IdpError> {
            Err(IdpError::NotFound {
                what: "group".to_string(),
                where_: "test".to_string(),
            })
        }

        async fn get_cachestate(&self, _account_id: Option<&str>) -> CacheState {
            self.cache_state_calls.fetch_add(1, Ordering::AcqRel);
            self.cache_state
                .read()
                .expect("cache state lock poisoned")
                .clone()
        }

        async fn offline_break_glass(&self, _ttl: Option<u64>) -> Result<(), IdpError> {
            Ok(())
        }
    }

    fn test_token() -> UserToken {
        let group = GroupToken {
            name: "linux-users".to_string(),
            spn: "linux-users".to_string(),
            uuid: uuid::uuid!("9f8a7a5a-a8e8-5c57-9f4f-7dfe21126c23"),
            gidnumber: 2100,
        };
        UserToken {
            name: "testuser".to_string(),
            spn: "testuser@example.com".to_string(),
            uuid: uuid::uuid!("0302b99c-f0f6-41ab-9492-852692b0fd16"),
            real_gidnumber: Some(2000),
            gidnumber: 2000,
            displayname: "Test User".to_string(),
            shell: None,
            groups: vec![group],
            tenant_id: Some(uuid::uuid!("58e8a301-2502-4814-81c5-a4d17c399a45")),
            valid: true,
        }
    }

    async fn setup_resolver_with_expiry(expiry: u64) -> Resolver<OfflineFallbackProvider> {
        setup_resolver_with(expiry, InitgroupsMode::Named, Vec::new()).await
    }

    async fn setup_resolver_with(
        expiry: u64,
        initgroups_mode: InitgroupsMode,
        extra_groups: Vec<GroupToken>,
    ) -> Resolver<OfflineFallbackProvider> {
        let db = Db::new("").expect("failed to create test db");
        setup_resolver_with_db(db, expiry, initgroups_mode, extra_groups, test_token()).await
    }

    async fn setup_resolver_with_db(
        db: Db,
        expiry: u64,
        initgroups_mode: InitgroupsMode,
        extra_groups: Vec<GroupToken>,
        token: UserToken,
    ) -> Resolver<OfflineFallbackProvider> {
        setup_resolver_with_db_and_user_map(
            db,
            expiry,
            initgroups_mode,
            extra_groups,
            token,
            UserMap::default(),
        )
        .await
    }

    async fn setup_resolver_with_db_and_user_map(
        db: Db,
        expiry: u64,
        initgroups_mode: InitgroupsMode,
        extra_groups: Vec<GroupToken>,
        mut token: UserToken,
        user_map: UserMap,
    ) -> Resolver<OfflineFallbackProvider> {
        let mut dbtxn = db.write().await;
        dbtxn.migrate().expect("failed to migrate test db");
        let named_group = token.groups[0].clone();
        token.groups.extend(extra_groups);
        dbtxn
            .update_group(&named_group, expiry)
            .expect("failed to seed test group");
        dbtxn
            .update_account(&token, expiry)
            .expect("failed to seed test token");
        dbtxn.commit().expect("failed to commit test db");

        let mut hsm = BoxedDynTpm::new(SoftTpm::new());
        let auth_value = AuthValue::ephemeral().expect("failed to create auth value");
        let loadable_machine_key = hsm
            .root_storage_key_create(&auth_value)
            .expect("failed to create machine key");
        let machine_key = hsm
            .root_storage_key_load(&auth_value, &loadable_machine_key)
            .expect("failed to load machine key");

        Resolver::new(
            db,
            OfflineFallbackProvider::new(),
            hsm,
            machine_key,
            3600,
            vec!["9f8a7a5a-a8e8-5c57-9f4f-7dfe21126c23".to_string()],
            false,
            "/bin/sh".to_string(),
            "/home/".to_string(),
            HomeAttr::Name,
            None,
            UidAttr::Name,
            UidAttr::Name,
            initgroups_mode,
            user_map,
        )
        .await
        .expect("failed to create resolver")
    }

    async fn setup_mapped_resolver() -> Resolver<OfflineFallbackProvider> {
        let path =
            std::env::temp_dir().join(format!("himmelblau-user-map-{}", uuid::Uuid::new_v4()));
        std::fs::write(&path, "local-user:testuser@example.com\n").unwrap();
        let user_map = UserMap::new(path.to_str().unwrap());
        std::fs::remove_file(path).unwrap();
        setup_resolver_with_db_and_user_map(
            Db::new("").unwrap(),
            0,
            InitgroupsMode::Named,
            Vec::new(),
            test_token(),
            user_map,
        )
        .await
    }

    async fn setup_resolver() -> Resolver<OfflineFallbackProvider> {
        setup_resolver_with_expiry(0).await
    }

    async fn setup_sql_resolver() -> (Resolver<OfflineFallbackProvider>, rusqlite::Connection) {
        let uri = format!(
            "file:password-cache-{}?mode=memory&cache=shared",
            uuid::Uuid::new_v4()
        );
        let conn = rusqlite::Connection::open(&uri).unwrap();
        let db = Db::new(&uri).unwrap();
        let resolver =
            setup_resolver_with_db(db, 0, InitgroupsMode::Named, Vec::new(), test_token()).await;
        (resolver, conn)
    }

    #[tokio::test]
    async fn lookup_only_user_is_not_cached_before_first_login() {
        let resolver = setup_resolver().await;
        resolver
            .delete_cache_usertoken(test_token().uuid)
            .await
            .unwrap();
        resolver.client.user_get_error.store(3, Ordering::Release);

        let user = resolver
            .get_nssaccount_name("testuser@example.com", OnExpiry::Refresh)
            .await
            .unwrap()
            .unwrap();
        assert!(!user.cacheable);
        assert!(resolver.get_cached_usertokens().await.unwrap().is_empty());
        assert!(resolver
            .get_nssaccount_gid(user.uid, OnExpiry::Refresh)
            .await
            .unwrap()
            .is_none());

        let (_shutdown_tx, shutdown_rx) = broadcast::channel(1);
        let (mut session, response) = resolver
            .pam_account_authenticate_init(
                "testuser@example.com",
                "sshd",
                false,
                false,
                shutdown_rx,
            )
            .await
            .unwrap();
        assert!(matches!(response, PamAuthResponse::Password { .. }));
        assert!(resolver.get_cached_usertokens().await.unwrap().is_empty());

        let response = resolver
            .pam_account_authenticate_step(
                &mut session,
                PamAuthRequest::Password {
                    cred: "secret".to_string(),
                },
            )
            .await
            .unwrap();
        assert!(matches!(response, PamAuthResponse::Success));
        assert_eq!(resolver.get_cached_usertokens().await.unwrap().len(), 1);
        assert!(resolver
            .check_cache_userpassword(test_token().uuid, "secret")
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn lookup_only_user_does_not_revalidate_expired_cached_identity() {
        let resolver = setup_resolver().await;
        let token = test_token();
        resolver
            .set_cache_userpassword(token.uuid, "secret")
            .await
            .unwrap();
        resolver.client.user_get_error.store(3, Ordering::Release);

        let user = resolver
            .get_nssaccount_name(&token.spn, OnExpiry::Refresh)
            .await
            .unwrap()
            .unwrap();
        assert!(!user.cacheable);
        assert!(resolver.get_nssaccounts().await.unwrap().is_empty());
        let mut dbtxn = resolver.db.write().await;
        let (cached, expiry) = dbtxn
            .get_account(&Id::Name(token.spn.clone()))
            .unwrap()
            .unwrap();
        // The lookup-only result deliberately has the same UUID as the
        // expired row left behind by migration.
        assert_eq!(cached.uuid, token.uuid);
        assert_eq!(expiry, 0);
        dbtxn.commit().unwrap();
        assert!(resolver
            .check_cache_userpassword(token.uuid, "secret")
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn trusted_user_refresh_is_cacheable() {
        let resolver = setup_resolver().await;
        let token = test_token();
        resolver.client.user_get_error.store(6, Ordering::Release);

        assert!(
            resolver
                .get_nssaccount_name(&token.spn, OnExpiry::Refresh)
                .await
                .unwrap()
                .unwrap()
                .cacheable
        );
        let (expired, cached) = resolver
            .get_cached_usertoken(&Id::Name(token.spn))
            .await
            .unwrap();
        assert!(!expired);
        assert_eq!(cached.unwrap().uuid, token.uuid);
        assert!(
            resolver
                .get_nssaccount_gid(token.gidnumber, OnExpiry::Refresh)
                .await
                .unwrap()
                .unwrap()
                .cacheable
        );
        assert_eq!(resolver.client.user_get_calls.load(Ordering::Acquire), 1);
    }

    #[tokio::test]
    async fn unexpired_cached_user_is_cacheable() {
        let expiry = (SystemTime::now() + Duration::from_secs(3600))
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        for state in [
            CacheState::Online,
            CacheState::Offline,
            CacheState::OfflineNextCheck(SystemTime::now() + Duration::from_secs(60)),
        ] {
            let resolver = setup_resolver_with_expiry(expiry).await;
            resolver.client.set_cache_state(state);
            let token = test_token();
            for id in [
                Id::Name(token.spn),
                Id::Name(token.name),
                Id::Gid(token.gidnumber),
            ] {
                assert!(
                    resolver
                        .get_nssaccount(id, OnExpiry::Refresh)
                        .await
                        .unwrap()
                        .unwrap()
                        .cacheable
                );
            }
            assert_eq!(resolver.client.user_get_calls.load(Ordering::Acquire), 0);
        }
    }

    #[tokio::test]
    async fn expired_cached_user_remains_available_but_not_cacheable() {
        for (state, error) in [
            (CacheState::Offline, 0),
            (
                CacheState::OfflineNextCheck(SystemTime::now() + Duration::from_secs(60)),
                0,
            ),
            (CacheState::OfflineNextCheck(SystemTime::UNIX_EPOCH), 0),
            (CacheState::Online, 0),
            (CacheState::Online, 1),
            (CacheState::Online, 2),
        ] {
            let resolver = setup_resolver().await;
            let token = test_token();
            resolver.client.set_cache_state(state);
            resolver
                .client
                .user_get_error
                .store(error, Ordering::Release);
            resolver
                .client
                .check_online_result
                .store(false, Ordering::Release);
            resolver
                .set_cache_userpassword(token.uuid, "secret")
                .await
                .unwrap();

            let cached = resolver
                .get_usertoken(Id::Name(token.spn.clone()))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(cached.uuid, token.uuid);
            for id in [Id::Name(token.spn.clone()), Id::Gid(token.gidnumber)] {
                assert!(
                    !resolver
                        .get_nssaccount(id, OnExpiry::Refresh)
                        .await
                        .unwrap()
                        .unwrap()
                        .cacheable
                );
            }
            let mut dbtxn = resolver.db.write().await;
            let (_, expiry) = dbtxn.get_account(&Id::Name(token.spn)).unwrap().unwrap();
            assert_eq!(expiry, 0);
            dbtxn.commit().unwrap();
            assert!(resolver
                .check_cache_userpassword(token.uuid, "secret")
                .await
                .unwrap());
        }
    }

    #[tokio::test]
    async fn background_lookup_answers_an_expired_entry_without_the_provider() {
        let resolver = setup_resolver().await;
        let token = test_token();
        resolver.client.user_get_error.store(6, Ordering::Release);

        for id in [
            Id::Name(token.spn.clone()),
            Id::Name(token.name.clone()),
            Id::Gid(token.gidnumber),
        ] {
            let user = resolver
                .get_nssaccount(id, OnExpiry::RefreshInBackground)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(user.uid, token.gidnumber);
            assert!(!user.cacheable);
        }
        assert_eq!(resolver.client.user_get_calls.load(Ordering::Acquire), 0);
        assert_eq!(
            resolver.client.check_online_calls.load(Ordering::Acquire),
            0
        );
        assert_eq!(
            resolver.identity_refreshes.lock().await.queued,
            vec![token.spn.clone()]
        );
    }

    #[tokio::test]
    async fn background_lookup_does_not_queue_a_refresh_while_offline() {
        for state in [
            CacheState::Offline,
            CacheState::OfflineNextCheck(SystemTime::now() + Duration::from_secs(60)),
        ] {
            let resolver = setup_resolver().await;
            resolver.client.set_cache_state(state);

            let user = resolver
                .get_nssaccount_name(&test_token().spn, OnExpiry::RefreshInBackground)
                .await
                .unwrap()
                .unwrap();
            assert!(!user.cacheable);
            assert!(resolver.identity_refreshes.lock().await.queued.is_empty());
            assert_eq!(
                resolver.client.check_online_calls.load(Ordering::Acquire),
                0
            );
            assert_eq!(resolver.client.user_get_calls.load(Ordering::Acquire), 0);
        }
    }

    #[tokio::test]
    async fn background_lookup_of_an_uncached_user_asks_the_provider() {
        let resolver = setup_resolver().await;
        resolver
            .delete_cache_usertoken(test_token().uuid)
            .await
            .unwrap();
        resolver.client.user_get_error.store(3, Ordering::Release);

        let user = resolver
            .get_nssaccount_name("testuser@example.com", OnExpiry::RefreshInBackground)
            .await
            .unwrap()
            .unwrap();
        assert!(!user.cacheable);
        assert_eq!(resolver.client.user_get_calls.load(Ordering::Acquire), 1);
        assert!(resolver.identity_refreshes.lock().await.queued.is_empty());
    }

    #[tokio::test]
    async fn background_lookup_does_not_wait_for_provider_work() {
        let file = crate::db::TestDbFile::new();
        let db = Db::new(&file.0).expect("failed to create test db");
        let resolver =
            setup_resolver_with_db(db, 0, InitgroupsMode::Named, Vec::new(), test_token()).await;
        let token = test_token();
        resolver
            .client
            .probe_online_result
            .store(false, Ordering::Release);

        let _hsm = resolver.hsm.lock().await;
        let mut dbtxn = resolver.db.write().await;
        dbtxn.update_account(&token, 0).unwrap();

        let lookups = async {
            let user = resolver
                .get_nssaccount_name(&token.spn, OnExpiry::RefreshInBackground)
                .await
                .unwrap()
                .unwrap();
            let groups = resolver
                .get_initgroups(&token.spn, OnExpiry::RefreshIfReachable)
                .await
                .unwrap();
            let group = resolver
                .get_nssgroup_gid(token.groups[0].gidnumber)
                .await
                .unwrap();
            (user, groups, group)
        };
        let (user, groups, group) = tokio::time::timeout(Duration::from_secs(5), lookups)
            .await
            .expect("lookup waited for provider work");
        assert_eq!(user.uid, token.gidnumber);
        assert_eq!(groups, Some(vec![token.groups[0].gidnumber]));
        assert_eq!(group.unwrap().gid, token.groups[0].gidnumber);
    }

    fn removed_group() -> GroupToken {
        GroupToken {
            name: "removed-group".to_string(),
            spn: "removed-group".to_string(),
            uuid: uuid::uuid!("3c1e4f4a-8f3e-4a0e-9a54-0b6e2a0f8c11"),
            gidnumber: 2200,
        }
    }

    #[tokio::test]
    async fn initgroups_drops_a_removed_group_when_the_provider_is_reachable() {
        let resolver = setup_resolver_with(0, InitgroupsMode::Full, vec![removed_group()]).await;
        resolver.client.user_get_error.store(6, Ordering::Release);

        assert_eq!(
            resolver
                .get_initgroups(&test_token().spn, OnExpiry::RefreshIfReachable)
                .await
                .unwrap(),
            Some(vec![test_token().groups[0].gidnumber])
        );
        assert_eq!(
            resolver.client.probe_online_calls.load(Ordering::Acquire),
            1
        );
        assert_eq!(resolver.client.user_get_calls.load(Ordering::Acquire), 1);
        assert!(resolver.identity_refreshes.lock().await.queued.is_empty());
    }

    #[tokio::test]
    async fn initgroups_answers_from_the_cache_when_the_provider_is_unreachable() {
        let resolver = setup_resolver_with(0, InitgroupsMode::Full, vec![removed_group()]).await;
        resolver.client.user_get_error.store(6, Ordering::Release);
        resolver
            .client
            .probe_online_result
            .store(false, Ordering::Release);

        assert_eq!(
            resolver
                .get_initgroups(&test_token().spn, OnExpiry::RefreshIfReachable)
                .await
                .unwrap(),
            Some(vec![
                test_token().groups[0].gidnumber,
                removed_group().gidnumber
            ])
        );
        assert_eq!(resolver.client.user_get_calls.load(Ordering::Acquire), 0);
        assert_eq!(
            resolver.client.check_online_calls.load(Ordering::Acquire),
            0
        );
    }

    #[tokio::test]
    async fn queued_refresh_probes_the_provider_before_refreshing() {
        let (_shutdown_tx, shutdown_rx) = broadcast::channel::<()>(1);
        let resolver = setup_resolver().await;
        let token = test_token();
        resolver.client.user_get_error.store(6, Ordering::Release);
        resolver
            .get_nssaccount_name(&token.spn, OnExpiry::RefreshInBackground)
            .await
            .unwrap();

        resolver.refresh_queued_identities(&shutdown_rx).await;
        assert_eq!(
            resolver.client.probe_online_calls.load(Ordering::Acquire),
            1
        );
        assert_eq!(resolver.client.user_get_calls.load(Ordering::Acquire), 1);
        assert!(resolver.identity_refreshes.lock().await.queued.is_empty());

        let user = resolver
            .get_nssaccount_name(&token.spn, OnExpiry::RefreshInBackground)
            .await
            .unwrap()
            .unwrap();
        assert!(user.cacheable);
        assert_eq!(resolver.client.user_get_calls.load(Ordering::Acquire), 1);
    }

    #[tokio::test]
    async fn queued_refresh_waits_for_an_unreachable_provider() {
        let (_shutdown_tx, shutdown_rx) = broadcast::channel::<()>(1);
        let resolver = setup_resolver().await;
        let token = test_token();
        resolver.client.user_get_error.store(6, Ordering::Release);
        resolver
            .client
            .probe_online_result
            .store(false, Ordering::Release);
        resolver
            .get_nssaccount_name(&token.spn, OnExpiry::RefreshInBackground)
            .await
            .unwrap();

        resolver.refresh_queued_identities(&shutdown_rx).await;
        assert_eq!(
            resolver.client.probe_online_calls.load(Ordering::Acquire),
            1
        );
        assert_eq!(resolver.client.user_get_calls.load(Ordering::Acquire), 0);

        resolver
            .client
            .set_cache_state(CacheState::OfflineNextCheck(
                SystemTime::now() + Duration::from_secs(60),
            ));
        let user = resolver
            .get_nssaccount_name(&token.spn, OnExpiry::RefreshInBackground)
            .await
            .unwrap()
            .unwrap();
        assert!(!user.cacheable);
        assert!(resolver.identity_refreshes.lock().await.queued.is_empty());

        resolver
            .client
            .set_cache_state(CacheState::OfflineNextCheck(SystemTime::UNIX_EPOCH));
        resolver
            .get_nssaccount_name(&token.spn, OnExpiry::RefreshInBackground)
            .await
            .unwrap();
        assert!(resolver.identity_refreshes.lock().await.queued.is_empty());

        resolver
            .identity_refreshes
            .lock()
            .await
            .next_allowed
            .insert(token.spn.clone(), SystemTime::UNIX_EPOCH);
        resolver
            .get_nssaccount_name(&token.spn, OnExpiry::RefreshInBackground)
            .await
            .unwrap();
        assert_eq!(
            resolver.identity_refreshes.lock().await.queued,
            vec![token.spn.clone()]
        );
    }

    #[tokio::test]
    async fn queued_refresh_runs_once_per_cache_lifetime() {
        let (_shutdown_tx, shutdown_rx) = broadcast::channel::<()>(1);
        let resolver = setup_resolver().await;
        let token = test_token();
        resolver
            .get_nssaccount_name(&token.spn, OnExpiry::RefreshInBackground)
            .await
            .unwrap();
        resolver.refresh_queued_identities(&shutdown_rx).await;
        assert_eq!(resolver.client.user_get_calls.load(Ordering::Acquire), 1);

        let user = resolver
            .get_nssaccount_name(&token.spn, OnExpiry::RefreshInBackground)
            .await
            .unwrap()
            .unwrap();
        assert!(!user.cacheable);
        assert!(resolver.identity_refreshes.lock().await.queued.is_empty());
        resolver.refresh_queued_identities(&shutdown_rx).await;
        assert_eq!(
            resolver.client.probe_online_calls.load(Ordering::Acquire),
            1
        );
        assert_eq!(resolver.client.user_get_calls.load(Ordering::Acquire), 1);
    }

    #[tokio::test]
    async fn queued_refresh_probes_each_domain_once() {
        let (_shutdown_tx, shutdown_rx) = broadcast::channel::<()>(1);
        let resolver = setup_resolver().await;
        let mut dbtxn = resolver.db.write().await;
        for (index, spn) in ["second@example.com", "offline@contoso.com"]
            .into_iter()
            .enumerate()
        {
            let index = u32::try_from(index).unwrap();
            let token = UserToken {
                name: spn.split('@').next().unwrap().to_string(),
                spn: spn.to_string(),
                uuid: uuid::Uuid::new_v4(),
                gidnumber: 3000 + index,
                real_gidnumber: Some(3000 + index),
                ..test_token()
            };
            dbtxn.update_account(&token, 0).unwrap();
        }
        dbtxn.commit().unwrap();
        *resolver.client.unreachable_domain.write().unwrap() = Some("contoso.com".to_string());

        for spn in [
            "testuser@example.com",
            "second@example.com",
            "offline@contoso.com",
        ] {
            resolver
                .get_nssaccount_name(spn, OnExpiry::RefreshInBackground)
                .await
                .unwrap()
                .unwrap();
        }
        resolver.refresh_queued_identities(&shutdown_rx).await;

        assert_eq!(
            resolver.client.probe_online_calls.load(Ordering::Acquire),
            2
        );
        assert_eq!(resolver.client.user_get_calls.load(Ordering::Acquire), 2);
    }

    #[tokio::test]
    async fn queued_refresh_stops_a_domain_once_a_refresh_finds_it_offline() {
        let (_shutdown_tx, shutdown_rx) = broadcast::channel::<()>(1);
        let resolver = setup_resolver().await;
        let mut dbtxn = resolver.db.write().await;
        let second = UserToken {
            name: "second".to_string(),
            spn: "second@example.com".to_string(),
            uuid: uuid::Uuid::new_v4(),
            gidnumber: 3000,
            real_gidnumber: Some(3000),
            ..test_token()
        };
        dbtxn.update_account(&second, 0).unwrap();
        dbtxn.commit().unwrap();
        resolver
            .client
            .user_get_goes_offline
            .store(true, Ordering::Release);

        for spn in [test_token().spn, second.spn.clone()] {
            resolver
                .get_nssaccount_name(&spn, OnExpiry::RefreshInBackground)
                .await
                .unwrap();
        }
        resolver.refresh_queued_identities(&shutdown_rx).await;

        assert_eq!(
            resolver.client.probe_online_calls.load(Ordering::Acquire),
            1
        );
        assert_eq!(resolver.client.user_get_calls.load(Ordering::Acquire), 1);
        let refreshes = resolver.identity_refreshes.lock().await;
        for spn in [test_token().spn, second.spn] {
            assert!(refreshes
                .next_allowed
                .get(&spn)
                .is_some_and(|retry| *retry <= SystemTime::now() + Duration::from_secs(15)));
        }
    }

    #[tokio::test]
    async fn queued_refresh_skips_an_entry_cleared_during_the_probe() {
        let (_shutdown_tx, shutdown_rx) = broadcast::channel::<()>(1);
        let resolver = setup_resolver().await;
        resolver.client.user_get_error.store(6, Ordering::Release);
        resolver
            .get_nssaccount_name(&test_token().spn, OnExpiry::RefreshInBackground)
            .await
            .unwrap();
        resolver.client.probe_stall.store(true, Ordering::Release);

        let clear = async {
            while resolver.client.probe_online_calls.load(Ordering::Acquire) == 0 {
                tokio::task::yield_now().await;
            }
            resolver
                .delete_cache_usertoken(test_token().uuid)
                .await
                .unwrap();
            resolver.client.probe_release.notify_one();
        };
        tokio::join!(resolver.refresh_queued_identities(&shutdown_rx), clear);

        assert_eq!(resolver.client.user_get_calls.load(Ordering::Acquire), 0);
        assert!(resolver.get_cached_usertokens().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn invalidate_lets_lookups_queue_a_refresh_again() {
        let (_shutdown_tx, shutdown_rx) = broadcast::channel::<()>(1);
        let resolver = setup_resolver().await;
        let spn = test_token().spn;
        resolver
            .get_nssaccount_name(&spn, OnExpiry::RefreshInBackground)
            .await
            .unwrap();
        resolver.refresh_queued_identities(&shutdown_rx).await;
        resolver
            .get_nssaccount_name(&spn, OnExpiry::RefreshInBackground)
            .await
            .unwrap();
        assert!(resolver.identity_refreshes.lock().await.queued.is_empty());

        resolver.invalidate().await.unwrap();
        resolver
            .get_nssaccount_name(&spn, OnExpiry::RefreshInBackground)
            .await
            .unwrap();
        assert_eq!(resolver.identity_refreshes.lock().await.queued, vec![spn]);
    }

    #[tokio::test]
    async fn queued_refresh_stops_at_shutdown() {
        let resolver = setup_resolver().await;
        resolver.client.user_get_error.store(6, Ordering::Release);
        resolver
            .get_nssaccount_name(&test_token().spn, OnExpiry::RefreshInBackground)
            .await
            .unwrap();
        let (shutdown_tx, shutdown_rx) = broadcast::channel(1);
        shutdown_tx.send(()).unwrap();

        resolver.refresh_queued_identities(&shutdown_rx).await;
        assert_eq!(
            resolver.client.probe_online_calls.load(Ordering::Acquire),
            0
        );
        assert_eq!(resolver.client.user_get_calls.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn lookups_answer_while_a_refresh_waits_on_the_provider() {
        let (_shutdown_tx, shutdown_rx) = broadcast::channel::<()>(1);
        let file = crate::db::TestDbFile::new();
        let db = Db::new(&file.0).expect("failed to create test db");
        let resolver =
            setup_resolver_with_db(db, 0, InitgroupsMode::Named, Vec::new(), test_token()).await;
        let token = test_token();
        resolver.client.user_get_error.store(6, Ordering::Release);
        resolver
            .client
            .user_get_stall
            .store(true, Ordering::Release);
        resolver
            .get_nssaccount_name(&token.spn, OnExpiry::RefreshInBackground)
            .await
            .unwrap();

        let checks = async {
            while resolver.client.user_get_calls.load(Ordering::Acquire) == 0 {
                tokio::task::yield_now().await;
            }
            let lookups = async {
                resolver
                    .get_nssaccount_name(&token.spn, OnExpiry::RefreshInBackground)
                    .await
                    .unwrap()
                    .unwrap();
                resolver
                    .get_nssgroup_gid(token.groups[0].gidnumber)
                    .await
                    .unwrap()
                    .unwrap();
            };
            tokio::time::timeout(Duration::from_secs(5), lookups)
                .await
                .expect("lookup waited for the refresh");
            assert!(
                tokio::time::timeout(Duration::from_millis(200), resolver.hsm.lock())
                    .await
                    .is_err()
            );
            resolver.client.user_get_release.notify_one();
        };
        tokio::join!(resolver.refresh_queued_identities(&shutdown_rx), checks);

        assert!(
            resolver
                .get_nssaccount_name(&token.spn, OnExpiry::RefreshInBackground)
                .await
                .unwrap()
                .unwrap()
                .cacheable
        );
    }

    #[tokio::test]
    async fn refresh_worker_runs_queued_refreshes_until_shutdown() {
        let resolver = setup_resolver().await;
        let token = test_token();
        resolver.client.user_get_error.store(6, Ordering::Release);
        let (shutdown_tx, shutdown_rx) = broadcast::channel(1);

        let lookup = async {
            resolver
                .get_nssaccount_name(&token.spn, OnExpiry::RefreshInBackground)
                .await
                .unwrap();
            while resolver.client.user_get_calls.load(Ordering::Acquire) == 0 {
                tokio::task::yield_now().await;
            }
            shutdown_tx.send(()).unwrap();
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(resolver.refresh_expired_identities(shutdown_rx), lookup)
        })
        .await
        .expect("refresh worker did not stop");
        assert_eq!(resolver.client.user_get_calls.load(Ordering::Acquire), 1);
    }

    #[tokio::test]
    async fn account_authorization_refreshes_an_expired_entry_first() {
        let resolver = setup_resolver().await;
        resolver.client.user_get_error.store(6, Ordering::Release);

        assert_eq!(
            resolver
                .pam_account_allowed(&test_token().spn)
                .await
                .unwrap(),
            Some(true)
        );
        assert_eq!(resolver.client.user_get_calls.load(Ordering::Acquire), 1);
        assert!(resolver.identity_refreshes.lock().await.queued.is_empty());
    }

    #[tokio::test]
    async fn account_authorization_without_allow_list_skips_refresh_for_cached_users() {
        let mut resolver = setup_resolver().await;
        resolver.pam_allow_groups.clear();
        resolver.client.user_get_error.store(2, Ordering::Release);

        assert_eq!(
            resolver
                .pam_account_allowed(&test_token().spn)
                .await
                .unwrap(),
            Some(true)
        );
        assert_eq!(resolver.client.user_get_calls.load(Ordering::Acquire), 0);
        assert!(resolver.identity_refreshes.lock().await.queued.is_empty());
    }

    #[tokio::test]
    async fn account_authorization_without_allow_list_allows_uncached_lookup_only_users() {
        let mut resolver = setup_resolver().await;
        resolver.pam_allow_groups.clear();
        resolver
            .delete_cache_usertoken(test_token().uuid)
            .await
            .unwrap();
        resolver.client.user_get_error.store(3, Ordering::Release);

        assert_eq!(
            resolver
                .pam_account_allowed(&test_token().spn)
                .await
                .unwrap(),
            Some(true)
        );
        assert!(resolver.get_cached_usertokens().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn account_authorization_without_allow_list_reports_unresolved_users_as_unknown() {
        for user_get_error in [1, 2] {
            let mut resolver = setup_resolver().await;
            resolver.pam_allow_groups.clear();
            resolver
                .client
                .user_get_error
                .store(user_get_error, Ordering::Release);

            assert_eq!(
                resolver
                    .pam_account_allowed("unknown@example.com")
                    .await
                    .unwrap(),
                None
            );
        }
    }

    #[tokio::test]
    async fn colliding_account_is_hidden_from_lookup_and_denied_after_authentication() {
        let resolver = setup_resolver().await;
        let owner = test_token();
        resolver
            .set_cache_userpassword(owner.uuid, "owner-password")
            .await
            .unwrap();
        let other = UserToken {
            uuid: uuid::Uuid::new_v4(),
            name: "other".to_string(),
            spn: "other@example.com".to_string(),
            ..owner.clone()
        };
        *resolver.client.auth_token.write().unwrap() = other.clone();

        for mode in [8, 9, 6] {
            resolver
                .client
                .user_get_error
                .store(mode, Ordering::Release);
            assert!(resolver
                .get_nssaccount_name(&other.spn, OnExpiry::Refresh)
                .await
                .unwrap()
                .is_none());
        }

        // A preliminary lookup can differ from the identity derived from
        // authenticated claims. Check the final UID before returning success.
        *resolver.client.auth_token.write().unwrap() = UserToken {
            uuid: uuid::Uuid::new_v4(),
            gidnumber: other.gidnumber + 1,
            ..other.clone()
        };
        resolver.client.user_get_error.store(9, Ordering::Release);
        let (_shutdown_tx, shutdown_rx) = broadcast::channel(1);
        let (mut session, prompt) = resolver
            .pam_account_authenticate_init(&other.spn, "sshd", false, false, shutdown_rx)
            .await
            .unwrap();
        assert!(matches!(prompt, PamAuthResponse::Password { .. }));
        *resolver.client.auth_token.write().unwrap() = other;
        resolver.client.user_get_error.store(3, Ordering::Release);
        let response = resolver
            .pam_account_authenticate_step(
                &mut session,
                PamAuthRequest::Password {
                    cred: "other-password".to_string(),
                },
            )
            .await
            .unwrap();
        assert!(matches!(response, PamAuthResponse::Denied(_)));
        assert!(matches!(session, AuthSession::Denied));
        let cached = resolver.get_cached_usertokens().await.unwrap();
        assert_eq!(cached.len(), 1);
        assert_eq!(cached[0].uuid, owner.uuid);
        assert!(resolver
            .check_cache_userpassword(owner.uuid, "owner-password")
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn evicted_uid_owner_can_still_be_discovered_for_login() {
        let mut resolver = setup_resolver().await;
        resolver.pam_allow_groups.clear();
        let owner = test_token();
        resolver.delete_cache_usertoken(owner.uuid).await.unwrap();
        let provisional = UserToken {
            uuid: uuid::Uuid::new_v4(),
            ..owner.clone()
        };
        *resolver.client.auth_token.write().unwrap() = provisional;
        resolver.client.user_get_error.store(9, Ordering::Release);

        let user = resolver
            .get_nssaccount_name(&owner.spn, OnExpiry::Refresh)
            .await
            .unwrap()
            .unwrap();
        assert!(!user.cacheable);
        // Account authorization for the reserved UID requires its real UUID.
        assert_eq!(
            resolver.pam_account_allowed(&owner.spn).await.unwrap(),
            None
        );

        let (_shutdown_tx, shutdown_rx) = broadcast::channel(1);
        let (mut session, prompt) = resolver
            .pam_account_authenticate_init(&owner.spn, "sshd", false, false, shutdown_rx)
            .await
            .unwrap();
        assert!(matches!(prompt, PamAuthResponse::Password { .. }));
        *resolver.client.auth_token.write().unwrap() = owner.clone();
        resolver.client.user_get_error.store(3, Ordering::Release);
        let response = resolver
            .pam_account_authenticate_step(
                &mut session,
                PamAuthRequest::Password {
                    cred: "owner-password".to_string(),
                },
            )
            .await
            .unwrap();
        assert!(matches!(response, PamAuthResponse::Success));
        assert_eq!(
            resolver.pam_account_allowed(&owner.spn).await.unwrap(),
            Some(true)
        );
    }

    #[tokio::test]
    async fn online_auth_succeeds_when_offline_password_cache_fails() {
        for (setup_pin, cached_password) in [
            (false, None),
            (true, None),
            (false, Some("old-secret")),
            (true, Some("old-secret")),
            (false, Some("secret")),
        ] {
            // Share an isolated in-memory database with a connection that can
            // fail only verifier replacements, leaving identity caching operational.
            let (resolver, conn) = setup_sql_resolver().await;
            if let Some(cred) = cached_password {
                resolver
                    .set_cache_userpassword(test_token().uuid, cred)
                    .await
                    .unwrap();
            } else {
                resolver
                    .delete_cache_usertoken(test_token().uuid)
                    .await
                    .unwrap();
            }
            conn.execute_batch(
                "CREATE TRIGGER fail_password_cache BEFORE UPDATE OF password ON account_t
                 WHEN NEW.password IS NOT NULL
                 BEGIN SELECT RAISE(ABORT, 'injected password cache failure'); END;",
            )
            .unwrap();
            resolver
                .client
                .user_get_error
                .store(if setup_pin { 4 } else { 3 }, Ordering::Release);

            for cache_fails in [true, false] {
                if !cache_fails {
                    // A later login must update the verifier once storage
                    // recovers, including a password staged until PIN setup.
                    conn.execute_batch("DROP TRIGGER fail_password_cache")
                        .unwrap();
                }
                let (_shutdown_tx, shutdown_rx) = broadcast::channel(1);
                let (mut session, response) = resolver
                    .pam_account_authenticate_init(
                        "testuser@example.com",
                        "sshd",
                        false,
                        false,
                        shutdown_rx,
                    )
                    .await
                    .unwrap();
                assert!(matches!(response, PamAuthResponse::Password { .. }));
                let mut response = resolver
                    .pam_account_authenticate_step(
                        &mut session,
                        PamAuthRequest::Password {
                            cred: "secret".to_string(),
                        },
                    )
                    .await
                    .unwrap();
                if setup_pin {
                    assert!(matches!(response, PamAuthResponse::SetupPin { .. }));
                    if cache_fails && cached_password.is_none() {
                        assert!(resolver.get_cached_usertokens().await.unwrap().is_empty());
                    }
                    response = resolver
                        .pam_account_authenticate_step(
                            &mut session,
                            PamAuthRequest::SetupPin {
                                pin: "123456".to_string(),
                            },
                        )
                        .await
                        .unwrap();
                }

                assert!(matches!(response, PamAuthResponse::Success));
                assert!(
                    matches!(session, AuthSession::Success(ref spn) if spn == "testuser@example.com")
                );
                assert_eq!(resolver.get_cached_usertokens().await.unwrap().len(), 1);
                assert_eq!(
                    resolver
                        .check_cache_userpassword(test_token().uuid, "secret")
                        .await
                        .unwrap(),
                    !cache_fails
                );
                assert!(!resolver
                    .check_cache_userpassword(test_token().uuid, "old-secret")
                    .await
                    .unwrap());
            }
        }
    }

    #[tokio::test]
    async fn authentication_without_password_update_preserves_verifier() {
        let resolver = setup_resolver().await;
        resolver
            .set_cache_userpassword(test_token().uuid, "old-secret")
            .await
            .unwrap();
        let mut token = test_token();
        resolver
            .set_cache_usertoken(&mut token, false)
            .await
            .unwrap();
        assert!(resolver
            .check_cache_userpassword(token.uuid, "old-secret")
            .await
            .unwrap());

        resolver.client.user_get_error.store(5, Ordering::Release);
        let (_shutdown_tx, shutdown_rx) = broadcast::channel(1);
        let (mut session, _) = resolver
            .pam_account_authenticate_init(
                "testuser@example.com",
                "sshd",
                false,
                false,
                shutdown_rx,
            )
            .await
            .unwrap();
        let response = resolver
            .pam_account_authenticate_step(
                &mut session,
                PamAuthRequest::Password {
                    cred: "secret".to_string(),
                },
            )
            .await
            .unwrap();
        assert!(matches!(response, PamAuthResponse::Success));
        assert!(resolver
            .check_cache_userpassword(token.uuid, "old-secret")
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn failed_password_invalidation_rejects_login_and_rolls_back_token() {
        let (resolver, conn) = setup_sql_resolver().await;
        let token = test_token();
        resolver
            .set_cache_userpassword(token.uuid, "old-secret")
            .await
            .unwrap();
        conn.execute_batch(
            "CREATE TRIGGER fail_password_invalidation BEFORE UPDATE OF password ON account_t
             WHEN NEW.password IS NULL
             BEGIN SELECT RAISE(ABORT, 'injected password invalidation failure'); END;",
        )
        .unwrap();
        resolver.client.user_get_error.store(3, Ordering::Release);
        let (_shutdown_tx, shutdown_rx) = broadcast::channel(1);
        let (mut session, _) = resolver
            .pam_account_authenticate_init(
                "testuser@example.com",
                "sshd",
                false,
                false,
                shutdown_rx,
            )
            .await
            .unwrap();
        assert!(resolver
            .pam_account_authenticate_step(
                &mut session,
                PamAuthRequest::Password {
                    cred: "secret".to_string(),
                },
            )
            .await
            .is_err());
        assert!(!matches!(session, AuthSession::Success(_)));
        assert!(resolver.password_cache_generations.lock().await.is_empty());
        let mut dbtxn = resolver.db.write().await;
        let (cached, expiry) = dbtxn.get_account(&Id::Name(token.spn)).unwrap().unwrap();
        assert_eq!(expiry, 0);
        assert!(cached.shell.is_none());
        dbtxn.commit().unwrap();
        // Failed invalidation leaves the old transaction state intact, but
        // must never report this online authentication as successful.
        assert!(resolver
            .check_cache_userpassword(token.uuid, "old-secret")
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn failed_password_replacement_does_not_erase_newer_verifier() {
        let (resolver, conn) = setup_sql_resolver().await;
        let mut token = test_token();
        resolver
            .set_cache_userpassword(token.uuid, "old-secret")
            .await
            .unwrap();
        resolver
            .set_cache_usertoken(&mut token, true)
            .await
            .unwrap();
        // Another authentication can save its verifier between this login's
        // invalidation and its replacement attempt.
        resolver
            .set_cache_userpassword(token.uuid, "newer-secret")
            .await
            .unwrap();
        conn.execute_batch(
            "CREATE TRIGGER fail_password_cache BEFORE UPDATE OF password ON account_t
             WHEN NEW.password IS NOT NULL
             BEGIN SELECT RAISE(ABORT, 'injected password cache failure'); END;",
        )
        .unwrap();
        assert!(resolver
            .set_cache_userpassword(token.uuid, "secret")
            .await
            .is_err());
        assert!(resolver
            .check_cache_userpassword(token.uuid, "newer-secret")
            .await
            .unwrap());
        assert!(!resolver
            .check_cache_userpassword(token.uuid, "old-secret")
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn older_pin_setup_cannot_replace_newer_password_generation() {
        for (newer_cache_fails, older_cache_fails) in [(false, false), (true, false), (false, true)]
        {
            let (resolver, conn) = setup_sql_resolver().await;
            resolver.client.user_get_error.store(4, Ordering::Release);
            let (_shutdown_tx, shutdown_rx) = broadcast::channel(1);
            // Start B first: credential acceptance, not session creation,
            // determines which password update is newer.
            let (mut newer, _) = resolver
                .pam_account_authenticate_init(
                    "testuser@example.com",
                    "sshd",
                    false,
                    false,
                    shutdown_rx.resubscribe(),
                )
                .await
                .unwrap();
            let (mut older, _) = resolver
                .pam_account_authenticate_init(
                    "testuser@example.com",
                    "sshd",
                    false,
                    false,
                    shutdown_rx,
                )
                .await
                .unwrap();
            // An initial lookup may have a synthetic UUID. Use only the final
            // authenticated UUID when comparing password generations.
            if let AuthSession::InProgress {
                token: Some(token), ..
            } = &mut older
            {
                token.uuid = uuid::Uuid::new_v4();
            }
            let response = resolver
                .pam_account_authenticate_step(
                    &mut older,
                    PamAuthRequest::Password {
                        cred: "old-secret".to_string(),
                    },
                )
                .await
                .unwrap();
            assert!(matches!(response, PamAuthResponse::SetupPin { .. }));

            let fail_replacement =
                "CREATE TRIGGER fail_password_cache BEFORE UPDATE OF password ON account_t
                 WHEN NEW.password IS NOT NULL
                 BEGIN SELECT RAISE(ABORT, 'injected password cache failure'); END;";
            if newer_cache_fails {
                conn.execute_batch(fail_replacement).unwrap();
            }
            let mut newer_token = test_token();
            newer_token.displayname = "Newer profile".to_string();
            newer_token.groups.clear();
            *resolver.client.auth_token.write().unwrap() = newer_token.clone();
            resolver.client.user_get_error.store(3, Ordering::Release);
            let response = resolver
                .pam_account_authenticate_step(
                    &mut newer,
                    PamAuthRequest::Password {
                        cred: "new-secret".to_string(),
                    },
                )
                .await
                .unwrap();
            assert!(matches!(response, PamAuthResponse::Success));
            if newer_cache_fails {
                // A durable invalidation must also supersede older sessions
                // when its optional replacement failed.
                conn.execute_batch("DROP TRIGGER fail_password_cache")
                    .unwrap();
            } else if older_cache_fails {
                conn.execute_batch(fail_replacement).unwrap();
            }

            *resolver.client.auth_token.write().unwrap() = test_token();
            resolver.client.user_get_error.store(4, Ordering::Release);
            let response = resolver
                .pam_account_authenticate_step(
                    &mut older,
                    PamAuthRequest::SetupPin {
                        pin: "123456".to_string(),
                    },
                )
                .await
                .unwrap();
            assert!(matches!(response, PamAuthResponse::Success));
            let cached = resolver.get_cached_usertokens().await.unwrap();
            assert_eq!(cached.len(), 1);
            assert_eq!(cached[0].displayname, newer_token.displayname);
            assert!(cached[0].groups.is_empty());
            assert!(!resolver
                .check_cache_userpassword(test_token().uuid, "old-secret")
                .await
                .unwrap());
            assert_eq!(
                resolver
                    .check_cache_userpassword(test_token().uuid, "new-secret")
                    .await
                    .unwrap(),
                !newer_cache_fails
            );
        }
    }

    async fn stage_test_pin(
        resolver: &Resolver<OfflineFallbackProvider>,
        cache_password: bool,
    ) -> AuthSession {
        stage_test_local_auth(resolver, cache_password, false).await
    }

    async fn stage_test_local_auth(
        resolver: &Resolver<OfflineFallbackProvider>,
        cache_password: bool,
        direct_totp: bool,
    ) -> AuthSession {
        resolver
            .client
            .user_get_error
            .store(if cache_password { 4 } else { 7 }, Ordering::Release);
        let (_shutdown_tx, shutdown_rx) = broadcast::channel(1);
        let (mut session, _) = resolver
            .pam_account_authenticate_init(
                "testuser@example.com",
                "sshd",
                false,
                false,
                shutdown_rx,
            )
            .await
            .unwrap();
        let response = resolver
            .pam_account_authenticate_step(
                &mut session,
                PamAuthRequest::Password {
                    cred: if direct_totp {
                        "direct-totp".to_string()
                    } else {
                        "staged-secret".to_string()
                    },
                },
            )
            .await
            .unwrap();
        if direct_totp {
            assert!(matches!(response, PamAuthResponse::HelloTOTP { .. }));
        } else {
            assert!(matches!(response, PamAuthResponse::SetupPin { .. }));
        }
        session
    }

    async fn complete_test_auth(
        resolver: &Resolver<OfflineFallbackProvider>,
        cache_password: bool,
    ) {
        resolver
            .client
            .user_get_error
            .store(if cache_password { 3 } else { 5 }, Ordering::Release);
        let (_shutdown_tx, shutdown_rx) = broadcast::channel(1);
        let (mut session, _) = resolver
            .pam_account_authenticate_init(
                "testuser@example.com",
                "sshd",
                false,
                false,
                shutdown_rx,
            )
            .await
            .unwrap();
        let response = resolver
            .pam_account_authenticate_step(
                &mut session,
                PamAuthRequest::Password {
                    cred: "new-secret".to_string(),
                },
            )
            .await
            .unwrap();
        assert!(matches!(response, PamAuthResponse::Success));
        assert!(matches!(session, AuthSession::Success(_)));
    }

    #[tokio::test]
    async fn stale_pin_cannot_restore_identity_replaced_through_any_cache_alias() {
        for collision in ["name-and-spn", "name", "spn", "tenant"] {
            for replacement in ["password", "failed-password", "passwordless", "refresh"] {
                let (resolver, conn) = setup_sql_resolver().await;
                resolver
                    .set_cache_userpassword(test_token().uuid, "old-secret")
                    .await
                    .unwrap();
                let mut older = stage_test_pin(&resolver, true).await;
                let mut newer_token = test_token();
                newer_token.uuid = uuid::Uuid::new_v4();
                newer_token.name = "replacement".to_string();
                newer_token.spn = "replacement@example.com".to_string();
                newer_token.gidnumber += 1;
                newer_token.displayname = "Replacement identity".to_string();
                newer_token.groups.clear();
                match collision {
                    "name-and-spn" => {
                        newer_token.name = test_token().name;
                        newer_token.spn = test_token().spn;
                    }
                    "name" => newer_token.name = test_token().name,
                    "spn" => newer_token.spn = test_token().spn,
                    "tenant" => {
                        newer_token.uuid = test_token().uuid;
                        newer_token.tenant_id = Some(uuid::Uuid::new_v4());
                    }
                    _ => unreachable!(),
                }
                *resolver.client.auth_token.write().unwrap() = newer_token.clone();
                if replacement == "failed-password" {
                    conn.execute_batch(
                        "CREATE TRIGGER fail_password_cache BEFORE UPDATE OF password ON account_t
                         WHEN NEW.password IS NOT NULL
                         BEGIN SELECT RAISE(ABORT, 'injected password cache failure'); END;",
                    )
                    .unwrap();
                }
                if replacement == "refresh" {
                    resolver.client.user_get_error.store(6, Ordering::Release);
                    let refreshed = resolver
                        .refresh_usertoken(&Id::Name(test_token().spn), Some(test_token()))
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(refreshed.uuid, newer_token.uuid);
                } else {
                    complete_test_auth(&resolver, replacement != "passwordless").await;
                }
                if replacement == "failed-password" {
                    conn.execute_batch("DROP TRIGGER fail_password_cache")
                        .unwrap();
                }

                *resolver.client.auth_token.write().unwrap() = test_token();
                resolver.client.user_get_error.store(4, Ordering::Release);
                let response = resolver
                    .pam_account_authenticate_step(
                        &mut older,
                        PamAuthRequest::SetupPin {
                            pin: "123456".to_string(),
                        },
                    )
                    .await
                    .unwrap();
                assert!(matches!(response, PamAuthResponse::Denied(_)));
                assert!(matches!(older, AuthSession::Denied));
                let cached = resolver.get_cached_usertokens().await.unwrap();
                assert_eq!(cached.len(), 1);
                assert_eq!(cached[0].uuid, newer_token.uuid);
                assert_eq!(cached[0].tenant_id, newer_token.tenant_id);
                assert_eq!(cached[0].displayname, newer_token.displayname);
                assert!(cached[0].groups.is_empty());
                for password in ["old-secret", "staged-secret"] {
                    assert!(!resolver
                        .check_cache_userpassword(newer_token.uuid, password)
                        .await
                        .unwrap());
                }
                assert_eq!(
                    resolver
                        .check_cache_userpassword(newer_token.uuid, "new-secret")
                        .await
                        .unwrap(),
                    replacement == "password"
                );
            }
        }
    }

    #[tokio::test]
    async fn passwordless_pin_setup_keeps_its_original_identity_generation() {
        let resolver = setup_resolver().await;
        let mut older = stage_test_pin(&resolver, false).await;
        let mut replacement = test_token();
        replacement.uuid = uuid::Uuid::new_v4();
        replacement.gidnumber += 1;
        *resolver.client.auth_token.write().unwrap() = replacement.clone();
        complete_test_auth(&resolver, false).await;
        *resolver.client.auth_token.write().unwrap() = test_token();
        resolver.client.user_get_error.store(7, Ordering::Release);
        let retry = resolver
            .pam_account_authenticate_step(
                &mut older,
                PamAuthRequest::SetupPin {
                    pin: "retry".to_string(),
                },
            )
            .await
            .unwrap();
        assert!(matches!(retry, PamAuthResponse::SetupPin { .. }));
        let response = resolver
            .pam_account_authenticate_step(
                &mut older,
                PamAuthRequest::SetupPin {
                    pin: "123456".to_string(),
                },
            )
            .await
            .unwrap();
        assert!(matches!(response, PamAuthResponse::Denied(_)));
        assert!(matches!(older, AuthSession::Denied));
        let cached = resolver.get_cached_usertokens().await.unwrap();
        assert_eq!(cached.len(), 1);
        assert_eq!(cached[0].uuid, replacement.uuid);
    }

    #[tokio::test]
    async fn local_totp_completion_cannot_refresh_a_stale_identity_generation() {
        for direct_totp in [false, true] {
            for final_password_update in [false, true] {
                let resolver = setup_resolver().await;
                let mut older = stage_test_local_auth(&resolver, false, direct_totp).await;
                if !direct_totp {
                    let response = resolver
                        .pam_account_authenticate_step(
                            &mut older,
                            PamAuthRequest::SetupPin {
                                pin: "totp".to_string(),
                            },
                        )
                        .await
                        .unwrap();
                    assert!(matches!(response, PamAuthResponse::HelloTOTP { .. }));
                }
                let mut replacement = test_token();
                replacement.uuid = uuid::Uuid::new_v4();
                replacement.gidnumber += 1;
                *resolver.client.auth_token.write().unwrap() = replacement.clone();
                complete_test_auth(&resolver, true).await;
                *resolver.client.auth_token.write().unwrap() = test_token();
                resolver.client.user_get_error.store(7, Ordering::Release);
                let response = resolver
                    .pam_account_authenticate_step(
                        &mut older,
                        PamAuthRequest::HelloTOTP {
                            cred: if final_password_update {
                                "cache-password".to_string()
                            } else {
                                "123456".to_string()
                            },
                        },
                    )
                    .await
                    .unwrap();
                assert!(matches!(response, PamAuthResponse::Denied(_)));
                assert!(matches!(older, AuthSession::Denied));
                let cached = resolver.get_cached_usertokens().await.unwrap();
                assert_eq!(cached.len(), 1);
                assert_eq!(cached[0].uuid, replacement.uuid);
                assert!(resolver
                    .check_cache_userpassword(replacement.uuid, "new-secret")
                    .await
                    .unwrap());
                assert!(!resolver
                    .check_cache_userpassword(replacement.uuid, "late-secret")
                    .await
                    .unwrap());
            }
        }
    }

    #[tokio::test]
    async fn same_identity_refresh_preserves_claims_without_suppressing_password_invalidation() {
        for refresh in [false, true] {
            let resolver = setup_resolver().await;
            resolver
                .set_cache_userpassword(test_token().uuid, "old-secret")
                .await
                .unwrap();
            let mut session = stage_test_pin(&resolver, true).await;
            let mut refreshed = test_token();
            refreshed.displayname = "Refreshed claims".to_string();
            refreshed.groups.clear();
            *resolver.client.auth_token.write().unwrap() = refreshed.clone();
            if refresh {
                resolver.client.user_get_error.store(6, Ordering::Release);
                resolver
                    .refresh_usertoken(&Id::Name(test_token().spn), Some(test_token()))
                    .await
                    .unwrap();
            } else {
                complete_test_auth(&resolver, false).await;
            }
            assert!(resolver
                .check_cache_userpassword(test_token().uuid, "old-secret")
                .await
                .unwrap());
            *resolver.client.auth_token.write().unwrap() = test_token();
            resolver.client.user_get_error.store(4, Ordering::Release);
            let response = resolver
                .pam_account_authenticate_step(
                    &mut session,
                    PamAuthRequest::SetupPin {
                        pin: "123456".to_string(),
                    },
                )
                .await
                .unwrap();
            assert!(matches!(response, PamAuthResponse::Success));
            let cached = resolver.get_cached_usertokens().await.unwrap();
            assert_eq!(cached[0].displayname, refreshed.displayname);
            assert!(cached[0].groups.is_empty());
            assert!(!resolver
                .check_cache_userpassword(test_token().uuid, "old-secret")
                .await
                .unwrap());
            assert!(resolver
                .check_cache_userpassword(test_token().uuid, "staged-secret")
                .await
                .unwrap());
        }
    }

    #[tokio::test]
    async fn stale_passwordless_cache_writer_cannot_replace_newer_identity() {
        let resolver = setup_resolver().await;
        let mut newer = test_token();
        newer.uuid = uuid::Uuid::new_v4();
        newer.gidnumber += 1;
        assert_eq!(
            resolver
                .set_cache_usertoken_guarded(&mut newer, 2, None)
                .await
                .unwrap(),
            CacheUpdateResult::Updated
        );
        assert_eq!(
            resolver
                .set_cache_usertoken_guarded(&mut test_token(), 1, None)
                .await
                .unwrap(),
            CacheUpdateResult::IdentityChanged
        );
        assert_eq!(
            resolver.get_cached_usertokens().await.unwrap()[0].uuid,
            newer.uuid
        );
    }

    #[tokio::test]
    async fn cache_generation_guard_does_not_block_unrelated_identities() {
        let resolver = setup_resolver().await;
        let mut unrelated = test_token();
        unrelated.uuid = uuid::Uuid::new_v4();
        unrelated.name = "unrelated".to_string();
        unrelated.spn = "unrelated@example.com".to_string();
        unrelated.gidnumber += 1;
        assert_eq!(
            resolver
                .set_cache_usertoken_guarded(&mut unrelated, 2, Some("other-secret"))
                .await
                .unwrap(),
            CacheUpdateResult::Updated
        );
        assert_eq!(
            resolver
                .set_cache_usertoken_guarded(&mut test_token(), 1, Some("original-secret"))
                .await
                .unwrap(),
            CacheUpdateResult::Updated
        );
        assert_eq!(resolver.get_cached_usertokens().await.unwrap().len(), 2);
        assert!(resolver
            .check_cache_userpassword(unrelated.uuid, "other-secret")
            .await
            .unwrap());
        assert!(resolver
            .check_cache_userpassword(test_token().uuid, "original-secret")
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn password_helpers_wait_for_hsm_before_acquiring_database() {
        let resolver = setup_resolver().await;
        for write in [true, false] {
            let hsm_guard = resolver.hsm.lock().await;
            let password_operation = async {
                if write {
                    resolver
                        .set_cache_userpassword(test_token().uuid, "secret")
                        .await
                        .unwrap();
                } else {
                    assert!(resolver
                        .check_cache_userpassword(test_token().uuid, "secret")
                        .await
                        .unwrap());
                }
            };
            tokio::pin!(password_operation);
            tokio::select! {
                biased;
                _ = &mut password_operation => panic!("password operation bypassed the HSM lock"),
                _ = tokio::task::yield_now() => {}
            }
            // The provider's HSM -> DB order must remain possible while the
            // password operation is waiting, rather than form a lock cycle.
            let dbtxn = tokio::time::timeout(Duration::from_secs(1), resolver.db.write())
                .await
                .expect("password operation held the database while waiting for the HSM");
            dbtxn.commit().unwrap();
            drop(hsm_guard);
            password_operation.await;
        }
    }

    #[tokio::test]
    async fn enumeration_and_reconciliation_ignore_expired_accounts() {
        let resolver = setup_resolver().await;
        let token = test_token();
        resolver
            .set_cache_userpassword(token.uuid, "secret")
            .await
            .unwrap();
        assert!(resolver.get_nssaccounts().await.unwrap().is_empty());
        assert!(resolver
            .get_unexpired_nssaccounts()
            .await
            .unwrap()
            .is_empty());

        let mut fresh_token = token.clone();
        fresh_token.uuid = uuid::Uuid::new_v4();
        fresh_token.name = "freshuser".to_string();
        fresh_token.spn = "freshuser@example.com".to_string();
        fresh_token.gidnumber += 1;
        resolver
            .set_cache_usertoken(&mut fresh_token, false)
            .await
            .unwrap();
        for users in [
            resolver.get_nssaccounts().await.unwrap(),
            resolver.get_unexpired_nssaccounts().await.unwrap(),
        ] {
            assert_eq!(users.len(), 1);
            assert_eq!(users[0].name, fresh_token.name);
            assert!(users[0].cacheable);
        }
        // Enumeration filters expired accounts without removing their offline
        // identity or password verifier from the database.
        assert_eq!(resolver.get_cached_usertokens().await.unwrap().len(), 2);
        let mut dbtxn = resolver.db.write().await;
        let (_, expiry) = dbtxn.get_account(&Id::Name(token.spn)).unwrap().unwrap();
        assert_eq!(expiry, 0);
        dbtxn.commit().unwrap();
        assert!(resolver
            .check_cache_userpassword(token.uuid, "secret")
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn reconciliation_refresh_requires_an_unexpired_cached_identity() {
        let resolver = setup_resolver().await;
        let token = test_token();
        // Even a trusted refresh must not revive an ineligible account for
        // reconciliation, or discover an account that was not already cached.
        resolver.client.user_get_error.store(6, Ordering::Release);
        assert!(resolver
            .refresh_cached_usertoken(&token.name)
            .await
            .unwrap()
            .is_none());
        let (expired, cached) = resolver
            .get_cached_usertoken(&Id::Name(token.name.clone()))
            .await
            .unwrap();
        assert!(expired);
        assert_eq!(cached.unwrap().uuid, token.uuid);

        resolver.delete_cache_usertoken(token.uuid).await.unwrap();
        assert!(resolver
            .refresh_cached_usertoken(&token.name)
            .await
            .unwrap()
            .is_none());
        resolver.set_nxcache(&Id::Name(token.name.clone())).await;
        assert!(resolver
            .refresh_cached_usertoken(&token.name)
            .await
            .unwrap()
            .is_none());
        assert_eq!(resolver.client.user_get_calls.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn reconciliation_refresh_rejects_lookup_only_and_replacement_identities() {
        let token = test_token();
        let other_uuid = uuid::Uuid::new_v4();
        let other_tenant = Some(uuid::Uuid::new_v4());
        for (mode, cached_uuid, cached_tenant) in [
            (3, token.uuid, token.tenant_id),
            (3, other_uuid, token.tenant_id),
            (3, token.uuid, other_tenant),
            (3, token.uuid, None),
            (6, other_uuid, token.tenant_id),
            (6, token.uuid, other_tenant),
            (6, token.uuid, None),
        ] {
            let mut cached = token.clone();
            cached.uuid = cached_uuid;
            cached.tenant_id = cached_tenant;
            let db = Db::new("").unwrap();
            let resolver =
                setup_resolver_with_db(db, 0, InitgroupsMode::Named, Vec::new(), cached.clone())
                    .await;
            cached.groups.clear();
            resolver
                .set_cache_usertoken(&mut cached, false)
                .await
                .unwrap();
            resolver
                .client
                .user_get_error
                .store(mode, Ordering::Release);

            let accounts = resolver.get_unexpired_nssaccounts().await.unwrap();
            assert_eq!(accounts.len(), 1);
            // Both provider modes return the same name and new group claims.
            // Lookup-only claims remain ineligible even for the same UUID;
            // trusted updates must still match both the UUID and tenant.
            assert!(resolver
                .refresh_cached_usertoken(&accounts[0].name)
                .await
                .unwrap()
                .is_none());
            assert_eq!(resolver.client.user_get_calls.load(Ordering::Acquire), 1);
            if mode == 3 {
                let (expired, cached) = resolver
                    .get_cached_usertoken(&Id::Name(token.name.clone()))
                    .await
                    .unwrap();
                let cached = cached.unwrap();
                assert!(!expired);
                assert_eq!(cached.uuid, cached_uuid);
                assert_eq!(cached.tenant_id, cached_tenant);
                assert!(cached.groups.is_empty());
            }
        }
    }

    #[tokio::test]
    async fn reconciliation_refresh_accepts_a_matching_trusted_update() {
        let resolver = setup_resolver().await;
        let mut cached = test_token();
        cached.groups.clear();
        resolver
            .set_cache_usertoken(&mut cached, false)
            .await
            .unwrap();
        resolver.client.user_get_error.store(6, Ordering::Release);

        let refreshed = resolver
            .refresh_cached_usertoken(&cached.name)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(refreshed.uuid, cached.uuid);
        assert_eq!(refreshed.tenant_id, cached.tenant_id);
        assert_eq!(refreshed.groups.len(), 1);
        assert_eq!(refreshed.groups[0].uuid, test_token().groups[0].uuid);
        assert_eq!(resolver.client.user_get_calls.load(Ordering::Acquire), 1);
    }

    #[tokio::test]
    async fn reconciliation_refresh_preserves_unexpired_cached_fallback() {
        let expiry = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600;
        for mode in [0, 1, 2] {
            let resolver = setup_resolver_with_expiry(expiry).await;
            let token = test_token();
            resolver
                .client
                .user_get_error
                .store(mode, Ordering::Release);
            let refreshed = resolver
                .refresh_cached_usertoken(&token.name)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(refreshed.uuid, token.uuid);
            assert_eq!(refreshed.tenant_id, token.tenant_id);
            assert_eq!(refreshed.groups[0].uuid, token.groups[0].uuid);
            assert_eq!(resolver.client.user_get_calls.load(Ordering::Acquire), 1);
            let mut dbtxn = resolver.db.write().await;
            let (_, cached_expiry) = dbtxn.get_account(&Id::Name(token.name)).unwrap().unwrap();
            assert_eq!(cached_expiry, expiry);
            dbtxn.commit().unwrap();
        }
    }

    #[tokio::test]
    async fn reconciliation_refresh_rechecks_cached_eligibility_after_wait() {
        let expiry = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600;
        for mode in [0, 1, 2] {
            for change in ["expire", "remove", "uuid", "tenant", "claims"] {
                let resolver = setup_resolver_with_expiry(expiry).await;
                let token = test_token();
                resolver
                    .client
                    .user_get_error
                    .store(mode, Ordering::Release);
                // Stop after the initial eligible snapshot, before provider
                // work resumes, without relying on wall-clock sleeps.
                let hsm_guard = resolver.hsm.lock().await;
                let refresh = resolver.refresh_cached_usertoken(&token.name);
                tokio::pin!(refresh);
                tokio::select! {
                    biased;
                    _ = &mut refresh => panic!("refresh bypassed the HSM lock"),
                    _ = tokio::task::yield_now() => {}
                }
                assert_eq!(resolver.client.user_get_calls.load(Ordering::Acquire), 0);
                match change {
                    "expire" => resolver.invalidate().await.unwrap(),
                    "remove" => resolver.delete_cache_usertoken(token.uuid).await.unwrap(),
                    _ => {
                        let mut current = token.clone();
                        current.groups.clear();
                        if change == "uuid" {
                            current.uuid = uuid::Uuid::new_v4();
                            current.gidnumber += 1;
                        } else if change == "tenant" {
                            current.tenant_id = Some(uuid::Uuid::new_v4());
                            current.gidnumber += 1;
                        }
                        resolver
                            .set_cache_usertoken(&mut current, false)
                            .await
                            .unwrap();
                    }
                }
                drop(hsm_guard);

                let refreshed = refresh.await.unwrap();
                if change == "claims" {
                    let refreshed = refreshed.unwrap();
                    assert_eq!(refreshed.uuid, token.uuid);
                    assert_eq!(refreshed.tenant_id, token.tenant_id);
                    assert!(refreshed.groups.is_empty());
                } else {
                    assert!(refreshed.is_none());
                }
                assert_eq!(resolver.client.user_get_calls.load(Ordering::Acquire), 1);
            }
        }
    }

    #[tokio::test]
    async fn abandoned_pin_setup_does_not_cache_identity_or_password() {
        let resolver = setup_resolver().await;
        resolver
            .delete_cache_usertoken(test_token().uuid)
            .await
            .unwrap();
        resolver.client.user_get_error.store(4, Ordering::Release);
        let (_shutdown_tx, shutdown_rx) = broadcast::channel(1);
        let (mut session, _) = resolver
            .pam_account_authenticate_init(
                "testuser@example.com",
                "sshd",
                false,
                false,
                shutdown_rx,
            )
            .await
            .unwrap();
        let response = resolver
            .pam_account_authenticate_step(
                &mut session,
                PamAuthRequest::Password {
                    cred: "secret".to_string(),
                },
            )
            .await
            .unwrap();
        assert!(matches!(response, PamAuthResponse::SetupPin { .. }));
        drop(session);
        assert!(resolver.get_cached_usertokens().await.unwrap().is_empty());
        assert!(!resolver
            .check_cache_userpassword(test_token().uuid, "secret")
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn refresh_usertoken_logs_not_found_at_debug_and_other_errors_at_error() {
        use std::sync::{Arc, Mutex};
        use tracing::instrument::WithSubscriber;
        use tracing::{Event, Level, Subscriber};
        use tracing_subscriber::layer::{Context, SubscriberExt};
        use tracing_subscriber::Layer;

        struct Events(Arc<Mutex<Vec<Level>>>);
        impl<S: Subscriber> Layer<S> for Events {
            fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
                if event.metadata().target() == "himmelblau_unix_common::resolver" {
                    self.0
                        .lock()
                        .expect("events lock poisoned")
                        .push(*event.metadata().level());
                }
            }
        }

        let resolver = setup_resolver().await;
        let id = Id::Name("testuser@example.com".to_string());
        for (error, level) in [(1, Level::DEBUG), (2, Level::ERROR)] {
            resolver
                .client
                .user_get_error
                .store(error, Ordering::Release);
            for token in [None, Some(test_token())] {
                let expected_spn = token.as_ref().map(|token| token.spn.clone());
                let events = Arc::new(Mutex::new(Vec::new()));
                let subscriber = tracing_subscriber::registry().with(Events(events.clone()));
                let result = resolver
                    .refresh_usertoken(&id, token)
                    .with_subscriber(subscriber)
                    .await
                    .expect("refresh failed");
                assert_eq!(result.map(|token| token.spn), expected_spn);
                assert_eq!(*events.lock().expect("events lock poisoned"), vec![level]);
            }
        }
    }

    #[tokio::test]
    async fn initgroups_named_omits_gid_with_no_nss_name() {
        let unnamed = GroupToken {
            name: "unnamed".to_string(),
            spn: "unnamed".to_string(),
            uuid: uuid::uuid!("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"),
            gidnumber: 299568524,
        };
        let named_resolver =
            setup_resolver_with(0, InitgroupsMode::Named, vec![unnamed.clone()]).await;
        let named = named_resolver
            .get_initgroups("testuser", OnExpiry::Refresh)
            .await
            .expect("named initgroups")
            .expect("cached user");
        assert_eq!(named, vec![2100]);

        let full_resolver = setup_resolver_with(0, InitgroupsMode::Full, vec![unnamed]).await;
        let full = full_resolver
            .get_initgroups("testuser", OnExpiry::Refresh)
            .await
            .expect("full initgroups")
            .expect("cached user");
        assert_eq!(full, vec![2100, 299568524]);
    }

    #[tokio::test]
    async fn initgroups_rejects_numeric_gid_owned_by_another_identity() {
        use crate::idprovider::himmelblau::synthetic_primary_group;

        for mode in [InitgroupsMode::Full, InitgroupsMode::Named] {
            for provider_first in [false, true] {
                let resolver = setup_resolver_with(0, mode, Vec::new()).await;
                let synthetic = synthetic_primary_group(2400);
                let provider_group = GroupToken {
                    uuid: uuid::uuid!("cccccccc-cccc-cccc-cccc-cccccccccccc"),
                    name: "generic-oidc-group".into(),
                    spn: "generic-oidc-group".into(),
                    gidnumber: synthetic.gidnumber,
                };
                let mut user = test_token();
                user.groups.push(synthetic.clone());
                if provider_first {
                    resolver
                        .set_cache_grouptoken(&provider_group)
                        .await
                        .unwrap();
                }
                resolver
                    .set_cache_usertoken(&mut user, false)
                    .await
                    .unwrap();
                if !provider_first {
                    // The valid synthetic membership initially works. A later
                    // provider arrival must invalidate it without refreshing
                    // the already-cached user token.
                    assert_eq!(
                        resolver
                            .get_initgroups(&user.spn, OnExpiry::RefreshIfReachable)
                            .await
                            .unwrap(),
                        Some(vec![2100, 2400])
                    );
                    resolver
                        .set_cache_grouptoken(&provider_group)
                        .await
                        .unwrap();
                }
                for refresh in [false, true] {
                    if refresh {
                        resolver
                            .set_cache_usertoken(&mut user, false)
                            .await
                            .unwrap();
                    }
                    assert_eq!(
                        resolver
                            .get_initgroups(&user.spn, OnExpiry::RefreshIfReachable)
                            .await
                            .unwrap(),
                        Some(vec![2100])
                    );
                }

                // A real claim for the occupying identity still grants its
                // GID, even alongside the rejected synthetic claim.
                user.groups.push(provider_group.clone());
                resolver
                    .set_cache_usertoken(&mut user, false)
                    .await
                    .unwrap();
                assert_eq!(
                    resolver
                        .get_initgroups(&user.spn, OnExpiry::RefreshIfReachable)
                        .await
                        .unwrap(),
                    Some(vec![2100, 2400])
                );

                // Neither provider claims nor synthetic-looking labels can
                // evade the ownership check by using a different UUID.
                let mut impostor = provider_group.clone();
                impostor.uuid = uuid::uuid!("dddddddd-dddd-dddd-dddd-dddddddddddd");
                impostor.name = synthetic.name.clone();
                impostor.spn = synthetic.spn.clone();
                user.groups = vec![test_token().groups[0].clone(), impostor];
                resolver
                    .set_cache_usertoken(&mut user, false)
                    .await
                    .unwrap();
                assert_eq!(
                    resolver
                        .get_initgroups(&user.spn, OnExpiry::RefreshIfReachable)
                        .await
                        .unwrap(),
                    Some(vec![2100])
                );
            }
        }
    }

    #[tokio::test]
    async fn local_user_mapping_refresh_removes_obsolete_primary_membership() {
        use crate::idprovider::himmelblau::{
            local_user_ids_and_groups_from_passwd, synthetic_primary_group,
        };
        for mode in [InitgroupsMode::Full, InitgroupsMode::Named] {
            let resolver = setup_resolver_with(0, mode, Vec::new()).await;
            let mut user = test_token();
            user.real_gidnumber = Some(2400);
            user.groups.push(synthetic_primary_group(2400));
            resolver
                .set_cache_usertoken(&mut user, false)
                .await
                .unwrap();
            assert_eq!(
                resolver
                    .get_initgroups(&user.spn, OnExpiry::RefreshIfReachable)
                    .await
                    .unwrap(),
                Some(vec![2100, 2400])
            );
            // This production helper runs after cached Graph fallback and before
            // publishing a user_map identity resolved from the local passwd file.
            let (uid, gid) = local_user_ids_and_groups_from_passwd(
                b"local:x:1000:1001:Local:/home/local:/bin/sh\n",
                "local",
                user.uuid,
                &mut user.groups,
            )
            .unwrap();
            user.gidnumber = uid;
            user.real_gidnumber = Some(gid);
            for _ in 0..2 {
                resolver
                    .set_cache_usertoken(&mut user, false)
                    .await
                    .unwrap();
                assert_eq!(
                    resolver
                        .get_initgroups(&user.spn, OnExpiry::RefreshIfReachable)
                        .await
                        .unwrap(),
                    Some(vec![2100])
                );
                assert!(resolver.get_nssgroup_gid(2400).await.unwrap().is_none());
                assert!(resolver.get_nssgroup_gid(1001).await.unwrap().is_none());
                let cached = resolver
                    .get_usertoken(Id::Name(user.spn.clone()))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(cached.gidnumber, 1000);
                assert_eq!(cached.real_gidnumber, Some(1001));
                assert_eq!(cached.groups.len(), 1);
                assert_eq!(cached.groups[0].gidnumber, 2100);
            }
        }
    }

    #[tokio::test]
    async fn obsolete_synthetic_rows_are_removed_after_last_member_moves() {
        use crate::idprovider::himmelblau::synthetic_primary_group;
        let resolver = setup_resolver().await;
        let mut first = test_token();
        first.real_gidnumber = Some(2400);
        first.groups = vec![synthetic_primary_group(2400)];
        resolver
            .set_cache_usertoken(&mut first, false)
            .await
            .expect("first old GID");
        let mut second = first.clone();
        second.uuid = uuid::uuid!("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa");
        second.name = "second".into();
        second.spn = "second@example.com".into();
        second.gidnumber = 3000;
        resolver
            .set_cache_usertoken(&mut second, false)
            .await
            .expect("second old GID");
        first.real_gidnumber = Some(2500);
        first.groups = vec![synthetic_primary_group(2500)];
        resolver
            .set_cache_usertoken(&mut first, false)
            .await
            .expect("first new GID");
        {
            let mut txn = resolver.db.write().await;
            assert!(txn
                .get_groups()
                .expect("enumerate")
                .iter()
                .any(|g| g.uuid == synthetic_primary_group(2400).uuid));
            assert_eq!(
                txn.get_group_members(synthetic_primary_group(2400).uuid)
                    .expect("remaining member")[0]
                    .uuid,
                second.uuid
            );
        }
        second.real_gidnumber = Some(2500);
        second.groups = vec![synthetic_primary_group(2500)];
        resolver
            .set_cache_usertoken(&mut second, false)
            .await
            .expect("second new GID");
        let mut txn = resolver.db.write().await;
        assert!(!txn
            .get_groups()
            .expect("enumerate")
            .iter()
            .any(|g| g.uuid == synthetic_primary_group(2400).uuid));
        assert_eq!(
            txn.get_group_members(synthetic_primary_group(2500).uuid)
                .expect("new members")
                .len(),
            2
        );
        assert!(txn
            .get_group(&Id::Gid(2100))
            .expect("ordinary group lookup")
            .is_some());
        txn.commit().expect("valid memberships");
    }

    #[tokio::test]
    async fn legacy_primary_group_migrates_to_canonical_synthetic_row() {
        use crate::idprovider::himmelblau::synthetic_primary_group;

        for target_gid in [2000, 2400] {
            let resolver = setup_resolver().await;
            let mut user = test_token();
            let legacy = GroupToken {
                name: user.spn.clone(),
                spn: user.spn.clone(),
                uuid: user.uuid,
                gidnumber: user.gidnumber,
            };
            user.groups = vec![legacy.clone()];
            resolver
                .set_cache_usertoken(&mut user, false)
                .await
                .expect("cache legacy fallback");

            let synthetic = synthetic_primary_group(target_gid);
            user.real_gidnumber = Some(target_gid);
            user.groups = vec![synthetic.clone()];
            resolver
                .set_cache_usertoken(&mut user, false)
                .await
                .expect("migrate legacy fallback");

            let mut txn = resolver.db.write().await;
            assert!(txn
                .get_group(&Id::Name(user.spn.clone()))
                .expect("legacy lookup")
                .is_none());
            let (cached, _) = txn
                .get_group(&Id::Gid(target_gid))
                .expect("GID lookup")
                .expect("canonical synthetic row");
            assert_eq!(cached.uuid, synthetic.uuid);
            assert_eq!(
                txn.get_group_members(synthetic.uuid)
                    .expect("canonical members")[0]
                    .uuid,
                user.uuid
            );
            assert!(!txn
                .get_groups()
                .expect("enumerate groups")
                .iter()
                .any(|group| group.uuid == legacy.uuid));
            txn.commit().expect("valid migration");
        }
    }

    #[tokio::test]
    async fn standalone_group_preserves_ambiguous_account_primary_group() {
        let resolver = setup_resolver().await;
        let mut user = test_token();
        let legacy = GroupToken {
            name: user.spn.clone(),
            spn: user.spn.clone(),
            uuid: user.uuid,
            gidnumber: 2400,
        };
        user.groups = vec![legacy.clone()];
        resolver
            .set_cache_usertoken(&mut user, false)
            .await
            .expect("cache legacy fallback");

        let real = GroupToken {
            name: "real-primary".into(),
            spn: "real-primary".into(),
            uuid: uuid::uuid!("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"),
            gidnumber: legacy.gidnumber,
        };
        resolver
            .set_cache_grouptoken(&real)
            .await
            .expect("preserve ambiguous GID owner");

        let mut txn = resolver.db.write().await;
        let (cached, _) = txn
            .get_group(&Id::Gid(real.gidnumber))
            .expect("GID lookup")
            .expect("account primary group");
        assert_eq!(cached.uuid, legacy.uuid);
        assert_eq!(
            txn.get_group_members(legacy.uuid)
                .expect("owner membership")[0]
                .uuid,
            user.uuid
        );
        assert!(txn
            .get_group(&Id::Name(real.name.clone()))
            .expect("incoming lookup")
            .is_none());
        txn.commit().expect("account identity remains consistent");
    }

    #[tokio::test]
    async fn same_owner_refresh_replaces_legacy_fallback_with_real_group() {
        let resolver = setup_resolver().await;
        let mut user = test_token();
        let legacy = GroupToken {
            name: user.spn.clone(),
            spn: user.spn.clone(),
            uuid: user.uuid,
            gidnumber: 2400,
        };
        user.groups = vec![legacy.clone()];
        resolver
            .set_cache_usertoken(&mut user, false)
            .await
            .expect("cache legacy fallback");

        let real = GroupToken {
            name: "real-primary".into(),
            spn: "real-primary".into(),
            uuid: uuid::uuid!("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"),
            gidnumber: legacy.gidnumber,
        };
        user.groups = vec![real.clone()];
        user.real_gidnumber = Some(real.gidnumber);
        resolver
            .set_cache_usertoken(&mut user, false)
            .await
            .expect("reconcile real primary group");

        let mut txn = resolver.db.write().await;
        let (cached, _) = txn
            .get_group(&Id::Gid(real.gidnumber))
            .expect("GID lookup")
            .expect("real primary group");
        assert_eq!(cached.uuid, real.uuid);
        assert_eq!(
            txn.get_group_members(real.uuid)
                .expect("real primary membership")[0]
                .uuid,
            user.uuid
        );
        assert!(txn
            .get_group(&Id::Name(legacy.name))
            .expect("legacy lookup")
            .is_none());
        txn.commit().expect("coordinated primary-group migration");
    }

    #[tokio::test]
    async fn upn_change_removes_old_legacy_primary_group() {
        use crate::idprovider::himmelblau::synthetic_primary_group;

        let resolver = setup_resolver().await;
        let mut user = test_token();
        let old_spn = user.spn.clone();
        let legacy = GroupToken {
            name: old_spn.clone(),
            spn: old_spn.clone(),
            uuid: user.uuid,
            gidnumber: user.gidnumber,
        };
        user.groups = vec![legacy];
        resolver
            .set_cache_usertoken(&mut user, false)
            .await
            .expect("cache old UPN fallback");

        user.spn = "renamed@example.com".into();
        user.real_gidnumber = Some(2400);
        user.groups = vec![synthetic_primary_group(2400)];
        resolver
            .set_cache_usertoken(&mut user, false)
            .await
            .expect("cache renamed user");

        let mut txn = resolver.db.write().await;
        assert!(txn
            .get_group(&Id::Name(old_spn))
            .expect("old fallback lookup")
            .is_none());
        assert_eq!(
            txn.get_group(&Id::Gid(2400))
                .expect("new primary GID lookup")
                .expect("new synthetic group")
                .0
                .uuid,
            synthetic_primary_group(2400).uuid
        );
        txn.commit().expect("valid UPN migration");
    }

    #[tokio::test]
    async fn deleting_account_removes_legacy_primary_group() {
        use crate::idprovider::himmelblau::synthetic_primary_group;

        let resolver = setup_resolver().await;
        let mut user = test_token();
        let legacy = GroupToken {
            name: user.spn.clone(),
            spn: user.spn.clone(),
            uuid: user.uuid,
            gidnumber: 2400,
        };
        user.groups = vec![legacy.clone()];
        resolver
            .set_cache_usertoken(&mut user, false)
            .await
            .expect("cache legacy fallback");
        resolver
            .delete_cache_usertoken(user.uuid)
            .await
            .expect("delete account");

        let mut replacement = test_token();
        replacement.uuid = uuid::uuid!("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa");
        replacement.name = "replacement".into();
        replacement.spn = "replacement@example.com".into();
        replacement.gidnumber = 3000;
        replacement.groups = vec![synthetic_primary_group(legacy.gidnumber)];
        resolver
            .set_cache_usertoken(&mut replacement, false)
            .await
            .expect("cache replacement user");

        let mut txn = resolver.db.write().await;
        assert!(txn
            .get_group(&Id::Name(user.spn.clone()))
            .expect("legacy lookup")
            .is_none());
        let (cached, _) = txn
            .get_group(&Id::Gid(legacy.gidnumber))
            .expect("replacement GID lookup")
            .expect("synthetic replacement");
        assert_eq!(cached.uuid, synthetic_primary_group(legacy.gidnumber).uuid);
        txn.commit().expect("valid replacement");
    }

    #[tokio::test]
    async fn reserved_group_name_is_cacheable_for_generic_provider() {
        use crate::idprovider::himmelblau::synthetic_primary_group;
        for reserved_spn in [false, true] {
            let resolver = setup_resolver().await;
            let mut user = test_token();
            let synthetic = synthetic_primary_group(2400);
            let mut conflicting = GroupToken {
                uuid: uuid::uuid!("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"),
                name: "directory-group".into(),
                spn: "directory-group".into(),
                gidnumber: 2500,
            };
            if reserved_spn {
                conflicting.spn = synthetic.name.clone();
            } else {
                conflicting.name = synthetic.name.clone();
            }
            user.groups = vec![conflicting.clone()];
            resolver
                .set_cache_usertoken(&mut user, false)
                .await
                .expect("cache generic claim using Entra-reserved name");
            assert_eq!(user.groups.len(), 1);
            let mut txn = resolver.db.write().await;
            let (cached, _) = txn
                .get_account(&Id::Name(user.spn.clone()))
                .expect("account lookup")
                .expect("user cached");
            assert!(cached.groups.iter().any(|g| g.uuid == conflicting.uuid));
            assert_eq!(
                txn.get_group(&Id::Gid(conflicting.gidnumber))
                    .expect("group lookup")
                    .expect("reserved claim cached")
                    .0
                    .uuid,
                conflicting.uuid
            );
            txn.commit().expect("memberships valid");
        }
    }

    #[tokio::test]
    async fn generic_reserved_labels_preserve_active_synthetic_group() {
        use crate::idprovider::himmelblau::synthetic_primary_group;

        // Exercise name-only, SPN-only, and both-label collisions through both
        // standalone group caching and user-token caching, then refresh each.
        for (name_collision, spn_collision) in [(true, false), (false, true), (true, true)] {
            for via_user in [false, true] {
                let resolver = setup_resolver().await;
                let synthetic = synthetic_primary_group(2400);
                let mut entra = test_token();
                entra.real_gidnumber = Some(synthetic.gidnumber);
                entra.groups = vec![synthetic.clone()];
                resolver
                    .set_cache_usertoken(&mut entra, false)
                    .await
                    .unwrap();
                let generic = GroupToken {
                    uuid: uuid::uuid!("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"),
                    name: if name_collision {
                        synthetic.name.clone()
                    } else {
                        "directory-group".into()
                    },
                    spn: if spn_collision {
                        synthetic.spn.clone()
                    } else {
                        "directory-group".into()
                    },
                    gidnumber: 2500,
                };
                let mut oidc = test_token();
                oidc.uuid = uuid::uuid!("cccccccc-cccc-cccc-cccc-cccccccccccc");
                oidc.name = "oidc-user".into();
                oidc.spn = "oidc-user@example.com".into();
                oidc.gidnumber = 3000;
                oidc.real_gidnumber = Some(generic.gidnumber);
                oidc.groups = vec![generic.clone()];
                let alias = format!("{}-synthetic", synthetic.name);
                for _ in 0..2 {
                    if via_user {
                        resolver
                            .set_cache_usertoken(&mut oidc, false)
                            .await
                            .unwrap();
                    } else {
                        resolver.set_cache_grouptoken(&generic).await.unwrap();
                    }
                    let nss = resolver.get_nssgroup_gid(2400).await.unwrap().unwrap();
                    assert_eq!(nss.name, alias);
                    assert_eq!(nss.members, vec![entra.name.clone()]);
                    let by_name = resolver.get_nssgroup_name(&alias).await.unwrap().unwrap();
                    assert_eq!(by_name.gid, 2400);
                    for name in [&generic.name, &generic.spn] {
                        assert_eq!(
                            resolver.get_nssgroup_name(name).await.unwrap().unwrap().gid,
                            2500
                        );
                    }
                    assert!(resolver
                        .get_nssgroups()
                        .await
                        .unwrap()
                        .iter()
                        .any(|g| g.gid == 2400 && g.name == alias));
                    let mut txn = resolver.db.write().await;
                    let cached = txn.get_group(&Id::Gid(2500)).unwrap().unwrap().0;
                    assert_eq!(cached.uuid, generic.uuid);
                    assert_eq!(cached.name, generic.name);
                    assert_eq!(cached.spn, generic.spn);
                    let members = txn.get_group_members(generic.uuid).unwrap();
                    assert_eq!(members.len(), usize::from(via_user));
                    assert!(!members.iter().any(|member| member.uuid == entra.uuid));
                    txn.commit().unwrap();
                    resolver
                        .set_cache_usertoken(&mut entra, false)
                        .await
                        .unwrap();
                }
            }
        }
    }

    #[tokio::test]
    async fn provider_claim_preserves_synthetic_alias_lookup_in_both_arrival_orders() {
        use crate::idprovider::himmelblau::{is_synthetic_primary_group, synthetic_primary_group};
        for provider_first in [false, true] {
            let resolver = setup_resolver().await;
            let synthetic = synthetic_primary_group(2400);
            let canonical_owner = GroupToken {
                uuid: uuid::uuid!("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"),
                name: synthetic.name.clone(),
                spn: synthetic.spn.clone(),
                gidnumber: 2500,
            };
            resolver
                .set_cache_grouptoken(&canonical_owner)
                .await
                .unwrap();
            let alias_claim = GroupToken {
                uuid: uuid::uuid!("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"),
                name: format!("{}-synthetic", synthetic.name),
                spn: format!("{}-synthetic", synthetic.name),
                gidnumber: 2600,
            };
            let mut entra = test_token();
            entra.real_gidnumber = Some(2400);
            entra.groups = vec![synthetic.clone()];
            let mut oidc = test_token();
            oidc.uuid = uuid::uuid!("cccccccc-cccc-cccc-cccc-cccccccccccc");
            oidc.name = "oidc-user".into();
            oidc.spn = "oidc-user@example.com".into();
            oidc.gidnumber = 3000;
            oidc.real_gidnumber = Some(2600);
            oidc.groups = vec![alias_claim.clone()];
            if provider_first {
                resolver
                    .set_cache_usertoken(&mut oidc, false)
                    .await
                    .unwrap();
            }
            resolver
                .set_cache_usertoken(&mut entra, false)
                .await
                .unwrap();
            resolver
                .set_cache_usertoken(&mut oidc, false)
                .await
                .unwrap();
            for _ in 0..3 {
                resolver
                    .set_cache_usertoken(&mut entra, false)
                    .await
                    .unwrap();
                resolver
                    .set_cache_usertoken(&mut oidc, false)
                    .await
                    .unwrap();
                let nss = resolver
                    .get_nssgroup_name(&alias_claim.name)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(nss.gid, 2600);
                assert_eq!(nss.name, alias_claim.name);
                assert_eq!(nss.members, vec![oidc.name.clone()]);
                let primary = resolver.get_nssgroup_gid(2400).await.unwrap().unwrap();
                assert_eq!(primary.name, format!("{}-1", alias_claim.name));
                assert_eq!(primary.members, vec![entra.name.clone()]);
                assert_eq!(
                    resolver
                        .get_nssgroup_name(&primary.name)
                        .await
                        .unwrap()
                        .unwrap()
                        .gid,
                    2400
                );
                assert_eq!(
                    resolver
                        .get_nssgroup_name(&canonical_owner.name)
                        .await
                        .unwrap()
                        .unwrap()
                        .gid,
                    2500
                );
                assert_eq!(
                    resolver
                        .get_initgroups(&entra.spn, OnExpiry::RefreshIfReachable)
                        .await
                        .unwrap(),
                    Some(vec![2400])
                );
                assert_eq!(
                    resolver
                        .get_initgroups(&oidc.spn, OnExpiry::RefreshIfReachable)
                        .await
                        .unwrap(),
                    Some(vec![2600])
                );
                let mut txn = resolver.db.write().await;
                let cached = txn.get_group(&Id::Gid(2400)).unwrap().unwrap().0;
                assert_eq!(cached.uuid, synthetic.uuid);
                assert!(is_synthetic_primary_group(&cached));
                assert_eq!(
                    txn.get_account(&Id::Name(oidc.spn.clone()))
                        .unwrap()
                        .unwrap()
                        .0
                        .groups[0]
                        .name,
                    alias_claim.name
                );
                txn.commit().unwrap();
            }
        }
    }

    #[tokio::test]
    async fn generic_reserved_group_replaces_stale_synthetic_and_resolves_by_name() {
        use crate::idprovider::himmelblau::synthetic_primary_group;

        let resolver = setup_resolver().await;
        let synthetic = synthetic_primary_group(2400);
        let mut old_user = test_token();
        old_user.groups = vec![synthetic.clone()];
        resolver
            .set_cache_usertoken(&mut old_user, false)
            .await
            .expect("cache stale Entra synthetic group");

        let generic = GroupToken {
            uuid: uuid::uuid!("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"),
            name: synthetic.name.clone(),
            spn: synthetic.spn.clone(),
            gidnumber: 2500,
        };
        resolver
            .set_cache_grouptoken(&generic)
            .await
            .expect("cache generic reserved-name claim");

        let group = resolver
            .get_nssgroup_name(&generic.name)
            .await
            .expect("generic group lookup")
            .expect("generic group remains resolvable");
        assert_eq!(group.name, generic.name);
        assert_eq!(group.gid, generic.gidnumber);
        let mut txn = resolver.db.write().await;
        assert!(txn
            .get_group(&Id::Gid(synthetic.gidnumber))
            .expect("stale synthetic lookup")
            .is_none());
        assert_eq!(
            txn.get_group(&Id::Name(generic.name.clone()))
                .expect("generic name lookup")
                .expect("generic group cached")
                .0
                .uuid,
            generic.uuid
        );
        txn.commit().expect("no dangling synthetic memberships");
    }

    #[tokio::test]
    async fn synthetic_primary_group_does_not_replace_real_group_or_grant_directory_claim() {
        use crate::idprovider::himmelblau::synthetic_primary_group;
        let resolver = setup_resolver().await;
        let mut other = test_token();
        other.uuid = uuid::uuid!("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa");
        other.name = "other".to_string();
        other.spn = "other@example.com".to_string();
        other.gidnumber = 3000;
        other.real_gidnumber = Some(2100);
        other.groups = vec![synthetic_primary_group(2100)];
        resolver
            .set_cache_usertoken(&mut other, false)
            .await
            .expect("cache other user");
        assert_eq!(other.groups.len(), 1);
        assert_eq!(other.groups[0].uuid, synthetic_primary_group(2100).uuid);
        let mut dbtxn = resolver.db.write().await;
        let real_uuid = test_token().groups[0].uuid;
        let (real, _) = dbtxn
            .get_group(&Id::Name(real_uuid.to_string()))
            .expect("lookup real group")
            .expect("real group was replaced");
        assert_eq!(real.name, "linux-users");
        let members = dbtxn.get_group_members(real_uuid).expect("group members");
        assert_eq!(members.len(), 1);
        assert!(members
            .iter()
            .any(|member| member.spn == "testuser@example.com"));
        assert!(!members
            .iter()
            .any(|member| member.spn == "other@example.com"));
    }

    #[tokio::test]
    async fn real_group_arrival_discards_synthetic_members_across_refreshes() {
        use crate::idprovider::himmelblau::synthetic_primary_group;
        for via_user in [false, true] {
            let resolver = setup_resolver().await;
            let mut first = test_token();
            first.real_gidnumber = Some(2400);
            first.groups = vec![synthetic_primary_group(2400)];
            resolver
                .set_cache_usertoken(&mut first, false)
                .await
                .expect("cache first");
            let mut second = first.clone();
            second.uuid = uuid::uuid!("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa");
            second.name = "second".to_string();
            second.spn = "second@example.com".to_string();
            second.gidnumber = 3000;
            resolver
                .set_cache_usertoken(&mut second, false)
                .await
                .expect("cache second");
            let real = GroupToken {
                uuid: uuid::uuid!("cccccccc-cccc-cccc-cccc-cccccccccccc"),
                name: "real-primary".to_string(),
                spn: "real-primary".to_string(),
                gidnumber: 2400,
            };
            if via_user {
                let mut third = first.clone();
                third.uuid = uuid::uuid!("dddddddd-dddd-dddd-dddd-dddddddddddd");
                third.name = "third".to_string();
                third.spn = "third@example.com".to_string();
                third.gidnumber = 4000;
                third.groups = vec![real.clone()];
                resolver
                    .set_cache_usertoken(&mut third, false)
                    .await
                    .expect("cache real member");
            } else {
                resolver
                    .set_cache_grouptoken(&real)
                    .await
                    .expect("cache real group");
            }
            // Both the GID and account update paths must commit without dangling FKs.
            resolver
                .set_cache_usertoken(&mut first, false)
                .await
                .expect("refresh first");
            resolver
                .set_cache_usertoken(&mut second, false)
                .await
                .expect("refresh second");
            let mut dbtxn = resolver.db.write().await;
            let members = dbtxn.get_group_members(real.uuid).expect("members");
            assert!(!members.iter().any(|m| m.uuid == first.uuid));
            assert!(!members.iter().any(|m| m.uuid == second.uuid));
            assert!(dbtxn
                .get_group_members(synthetic_primary_group(2400).uuid)
                .expect("old members")
                .is_empty());
            let (cached, _) = dbtxn
                .get_account(&Id::Name(second.spn.clone()))
                .expect("account")
                .expect("cached account");
            assert_eq!(cached.groups[0].uuid, synthetic_primary_group(2400).uuid);
            assert!(!cached.groups.iter().any(|group| group.uuid == real.uuid));
            dbtxn.commit().expect("no dangling memberships");
        }
    }

    #[tokio::test]
    async fn legacy_upn_named_primary_group_remains_resolvable() {
        let resolver = setup_resolver().await;
        let mut user = test_token();
        user.groups = vec![GroupToken {
            name: user.spn.clone(),
            spn: user.spn.clone(),
            uuid: user.uuid,
            gidnumber: user.gidnumber,
        }];
        resolver
            .set_cache_usertoken(&mut user, false)
            .await
            .expect("cache legacy fallback");
        let group = resolver
            .get_nssgroup_name(&user.spn)
            .await
            .expect("lookup legacy")
            .expect("legacy group");
        assert_eq!(group.gid, user.gidnumber);
        assert_eq!(group.name, user.spn);
    }

    #[tokio::test]
    async fn synthetic_primary_group_name_round_trips() {
        use crate::idprovider::himmelblau::synthetic_primary_group;
        let resolver = setup_resolver().await;
        let mut user = test_token();
        let group = synthetic_primary_group(2000);
        user.groups = vec![group.clone()];
        resolver
            .set_cache_usertoken(&mut user, false)
            .await
            .expect("cache synthetic group");
        let result = resolver
            .get_nssgroup_name(&group.name)
            .await
            .expect("lookup synthetic group")
            .expect("synthetic group missing");
        assert_eq!(result.name, group.name);
        assert_eq!(result.gid, group.gidnumber);

        let original = resolver
            .get_nssgroup_name(&group.name)
            .await
            .expect("lookup original")
            .expect("original synthetic group");
        assert_eq!(original.name, group.name);
        assert_eq!(original.gid, group.gidnumber);
        assert_eq!(
            super::synthetic_primary_group_gid("himmelblau-primary-group-02000"),
            None
        );
        assert_eq!(
            super::synthetic_primary_group_gid("himmelblau-primary-group-2000-synthetic"),
            Some(2000)
        );
        assert_eq!(
            super::synthetic_primary_group_gid("himmelblau-primary-group-2000-synthetic-3"),
            Some(2000)
        );
        for invalid in [
            "himmelblau-primary-group-2000-synthetic-0",
            "himmelblau-primary-group-2000-synthetic-03",
            "himmelblau-primary-group-2000-synthetic-extra",
        ] {
            assert_eq!(super::synthetic_primary_group_gid(invalid), None);
        }
        assert_eq!(
            super::synthetic_primary_group_gid("himmelblau-primary-group-4294967296"),
            None
        );
    }

    #[tokio::test]
    async fn online_auth_init_offline_fallback_does_not_reenter_db_lock() {
        let resolver = setup_resolver().await;
        let (_shutdown_tx, shutdown_rx) = broadcast::channel(1);

        let result = tokio::time::timeout(
            Duration::from_secs(5),
            resolver.pam_account_authenticate_init(
                "testuser@example.com",
                "gdm-password",
                false,
                false,
                shutdown_rx,
            ),
        )
        .await
        .expect("auth init deadlocked waiting for the db lock")
        .expect("auth init failed");

        assert!(matches!(result.0, AuthSession::InProgress { .. }));
        assert!(matches!(result.1, PamAuthResponse::Pin));
    }

    #[tokio::test]
    async fn try_unseal_refreshes_only_an_expired_user_token() {
        let resolver = setup_resolver().await;

        assert!(resolver
            .pam_try_unseal("testuser@example.com", "123456")
            .await
            .expect("try_unseal failed"));
        assert_eq!(resolver.client.try_unseal_calls.load(Ordering::Acquire), 1);
        assert!(resolver.client.try_unseal_online.load(Ordering::Acquire));
        assert_eq!(resolver.client.cache_state_calls.load(Ordering::Acquire), 1);
        assert_eq!(
            resolver.client.check_online_calls.load(Ordering::Acquire),
            0
        );
        assert_eq!(resolver.client.user_get_calls.load(Ordering::Acquire), 1);
        let (_expired, cached) = resolver
            .get_cached_usertoken(&Id::Name("testuser@example.com".to_string()))
            .await
            .expect("failed to reload cached user");
        let cached = cached.expect("cached user was removed");
        assert_eq!(cached.groups.len(), 1);
        assert_eq!(cached.groups[0].spn, "linux-users");
        assert_eq!(
            resolver
                .pam_account_allowed("testuser@example.com")
                .await
                .expect("allow-group check failed"),
            Some(true)
        );
    }

    #[tokio::test]
    async fn try_unseal_skips_refresh_for_a_valid_user_token() {
        let expiry = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("system clock predates UNIX epoch")
            .as_secs()
            + 3600;
        let resolver = setup_resolver_with_expiry(expiry).await;

        assert!(resolver
            .pam_try_unseal("testuser@example.com", "123456")
            .await
            .expect("try_unseal failed"));
        assert_eq!(resolver.client.try_unseal_calls.load(Ordering::Acquire), 1);
        assert!(resolver.client.try_unseal_online.load(Ordering::Acquire));
        assert_eq!(resolver.client.cache_state_calls.load(Ordering::Acquire), 1);
        assert_eq!(
            resolver.client.check_online_calls.load(Ordering::Acquire),
            0
        );
        assert_eq!(resolver.client.user_get_calls.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn try_unseal_passes_offline_state_to_provider() {
        let resolver = setup_resolver().await;
        resolver
            .client
            .set_cache_state(CacheState::OfflineNextCheck(
                SystemTime::now() + Duration::from_secs(60),
            ));

        assert!(resolver
            .pam_try_unseal("testuser@example.com", "123456")
            .await
            .expect("try_unseal failed"));
        assert_eq!(resolver.client.try_unseal_calls.load(Ordering::Acquire), 1);
        assert!(!resolver.client.try_unseal_online.load(Ordering::Acquire));
        assert_eq!(resolver.client.cache_state_calls.load(Ordering::Acquire), 1);
        assert_eq!(
            resolver.client.check_online_calls.load(Ordering::Acquire),
            0
        );
        assert_eq!(resolver.client.user_get_calls.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn try_unseal_does_not_probe_or_refresh_when_offline() {
        let resolver = setup_resolver().await;
        resolver.client.set_cache_state(CacheState::Offline);

        assert!(resolver
            .pam_try_unseal("testuser@example.com", "123456")
            .await
            .expect("try_unseal failed"));
        assert_eq!(resolver.client.try_unseal_calls.load(Ordering::Acquire), 1);
        assert!(!resolver.client.try_unseal_online.load(Ordering::Acquire));
        assert_eq!(resolver.client.cache_state_calls.load(Ordering::Acquire), 1);
        assert_eq!(
            resolver.client.check_online_calls.load(Ordering::Acquire),
            0
        );
        assert_eq!(resolver.client.user_get_calls.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn try_unseal_probes_and_refreshes_when_retry_is_due() {
        let resolver = setup_resolver().await;
        resolver
            .client
            .set_cache_state(CacheState::OfflineNextCheck(SystemTime::UNIX_EPOCH));

        assert!(resolver
            .pam_try_unseal("testuser@example.com", "123456")
            .await
            .expect("try_unseal failed"));
        assert_eq!(resolver.client.try_unseal_calls.load(Ordering::Acquire), 1);
        assert!(resolver.client.try_unseal_online.load(Ordering::Acquire));
        assert_eq!(resolver.client.cache_state_calls.load(Ordering::Acquire), 1);
        assert_eq!(
            resolver.client.check_online_calls.load(Ordering::Acquire),
            1
        );
        assert_eq!(resolver.client.user_get_calls.load(Ordering::Acquire), 1);
    }

    #[tokio::test]
    async fn try_unseal_does_not_refresh_when_due_probe_fails() {
        let resolver = setup_resolver().await;
        resolver
            .client
            .set_cache_state(CacheState::OfflineNextCheck(SystemTime::UNIX_EPOCH));
        resolver
            .client
            .check_online_result
            .store(false, Ordering::Release);

        assert!(resolver
            .pam_try_unseal("testuser@example.com", "123456")
            .await
            .expect("try_unseal failed"));
        assert_eq!(resolver.client.try_unseal_calls.load(Ordering::Acquire), 1);
        assert!(!resolver.client.try_unseal_online.load(Ordering::Acquire));
        assert_eq!(resolver.client.cache_state_calls.load(Ordering::Acquire), 1);
        assert_eq!(
            resolver.client.check_online_calls.load(Ordering::Acquire),
            1
        );
        assert_eq!(resolver.client.user_get_calls.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn hello_password_reauth_cannot_fall_back_to_offline_auth() {
        let resolver = setup_resolver().await;
        resolver
            .set_cache_userpassword(test_token().uuid, "cached-password")
            .await
            .expect("failed to seed cached password");
        resolver.client.set_cache_state(CacheState::Offline);
        let (_shutdown_tx, shutdown_rx) = broadcast::channel(1);
        let mut auth_session = AuthSession::InProgress {
            account_id: "testuser@example.com".to_string(),
            service: "gdm-password".to_string(),
            id: Id::Name("testuser@example.com".to_string()),
            token: Some(Box::new(test_token())),
            pending_password: None,
            cache_generation: 0,
            identity_staged: false,
            online_at_init: true,
            cred_handler: AuthCredHandler::ReauthPassword {
                reauth_hello_pin: "123456".to_string().into(),
            },
            shutdown_rx,
            no_hello_pin: false,
            force_reauth: false,
        };

        let result = resolver
            .pam_account_authenticate_step(
                &mut auth_session,
                PamAuthRequest::Password {
                    cred: "cached-password".to_string(),
                },
            )
            .await;

        assert!(result.is_err());
    }
    #[tokio::test]
    async fn hello_password_change_cannot_fall_back_to_offline_auth() {
        let resolver = setup_resolver().await;
        resolver
            .set_cache_userpassword(test_token().uuid, "cached-password")
            .await
            .expect("failed to seed cached password");
        resolver.client.set_cache_state(CacheState::Offline);
        let (_shutdown_tx, shutdown_rx) = broadcast::channel(1);
        let mut auth_session = AuthSession::InProgress {
            account_id: "testuser@example.com".to_string(),
            service: "gdm-password".to_string(),
            id: Id::Name("testuser@example.com".to_string()),
            token: Some(Box::new(test_token())),
            pending_password: None,
            cache_generation: 0,
            identity_staged: false,
            online_at_init: true,
            cred_handler: AuthCredHandler::ReauthChangePassword {
                old_cred: "old-password".to_string(),
                reauth_hello_pin: "123456".to_string().into(),
            },
            shutdown_rx,
            no_hello_pin: false,
            force_reauth: false,
        };

        let result = resolver
            .pam_account_authenticate_step(
                &mut auth_session,
                PamAuthRequest::Password {
                    cred: "cached-password".to_string(),
                },
            )
            .await;

        assert!(result.is_err());
    }
}

impl<I> Resolver<I>
where
    I: IdProvider + Sync,
{
    #[allow(clippy::too_many_arguments)]
    pub async fn new(
        db: Db,
        client: I,
        hsm: BoxedDynTpm,
        machine_key: MachineKey,
        // cache timeout
        timeout_seconds: u64,
        pam_allow_groups: Vec<String>,
        oidc_auth: bool,
        default_shell: String,
        home_prefix: String,
        home_attr: HomeAttr,
        home_alias: Option<HomeAttr>,
        uid_attr_map: UidAttr,
        gid_attr_map: UidAttr,
        initgroups_mode: InitgroupsMode,
        user_map: UserMap,
    ) -> ResolverResult<Self> {
        let hsm = Mutex::new(hsm);
        let mut hsm_lock = hsm.lock().await;

        // Setup our internal keys
        let mut dbtxn = db.write().await;

        let loadable_hmac_key = match dbtxn.get_hsm_hmac_key() {
            Ok(Some(hmk)) => hmk,
            Ok(None) => {
                // generate a new key.
                let loadable_hmac_key = hsm_lock.hmac_s256_create(&machine_key).map_err(|err| {
                    error!(?err, "Unable to create hmac key");
                })?;

                dbtxn
                    .insert_hsm_hmac_key(&loadable_hmac_key)
                    .map_err(|err| {
                        error!(?err, "Unable to persist hmac key");
                    })?;

                loadable_hmac_key
            }
            Err(err) => {
                error!(?err, "Unable to retrieve loadable hmac key from db");
                return Err(ResolverError);
            }
        };

        let hmac_key = hsm_lock
            .hmac_s256_load(&machine_key, &loadable_hmac_key)
            .map_err(|err| {
                error!(?err, "Unable to load hmac key");
            })?;

        // Ask the client what keys it wants the HSM to configure.
        // make a key store
        // let mut ks = KeyStore::new(&mut dbtxn);

        let result = client
            .configure_hsm_keys(&mut dbtxn, hsm_lock.deref_mut(), &machine_key)
            .await;

        // drop(ks);
        drop(hsm_lock);

        result.map_err(|err| {
            error!(?err, "Client was unable to configure hsm keys");
        })?;

        dbtxn.commit().map_err(|_| ())?;

        if pam_allow_groups.is_empty() {
            warn!("pam_allow_groups config is not configured, all users will be authorized!");
        }

        // We assume we are offline at start up, and we mark the next "online check" as
        // being valid from "now".
        Ok(Resolver {
            db,
            hsm,
            machine_key,
            hmac_key,
            client,
            timeout_seconds,
            pam_allow_groups: pam_allow_groups.into_iter().collect(),
            oidc_auth,
            default_shell,
            home_prefix,
            home_attr,
            home_alias,
            uid_attr_map,
            gid_attr_map,
            initgroups_mode,
            allow_id_overrides: user_map
                .get_id_overrides()
                .into_iter()
                .map(Id::Name)
                .collect(),
            user_map,
            nxset: Mutex::new(LocalIdentitySnapshot::default()),
            nxcache: Mutex::new(LruCache::new(NXCACHE_SIZE)),
            password_generation: AtomicU64::new(0),
            password_cache_generations: Mutex::new(HashMap::new()),
            identity_refreshes: Mutex::new(IdentityRefreshes::default()),
            identity_refresh_ready: Notify::new(),
        })
    }

    /// Export broker PRTs from the identity provider for fdstore
    /// persistence across daemon restarts.
    pub async fn export_broker_prts(&self) -> Result<Vec<u8>, serde_json::Error> {
        self.client.export_broker_prts().await
    }

    /// Import broker PRTs previously exported by [`Self::export_broker_prts`].
    pub async fn import_broker_prts(&self, data: &[u8]) -> Result<(), serde_json::Error> {
        self.client.import_broker_prts(data).await
    }

    async fn get_cachestate(&self, account_id: Option<&str>) -> CacheState {
        self.client.get_cachestate(account_id).await
    }

    pub async fn clear_cache(&self) -> ResolverResult<()> {
        let mut nxcache_txn = self.nxcache.lock().await;
        nxcache_txn.clear();
        let mut dbtxn = self.db.write().await;
        dbtxn
            .clear()
            .and_then(|_| dbtxn.clear_hello_keys())
            .and_then(|_| dbtxn.commit())
            .map_err(|_| ())?;
        *self.identity_refreshes.lock().await = IdentityRefreshes::default();

        // Also delete the generated himmelblau.conf. This unjoins the host!
        let path = Path::new(SERVER_CONFIG_PATH);
        if path.exists() {
            fs::remove_file(path).map_err(|_| ())?;
        }
        Ok(())
    }

    pub async fn invalidate(&self) -> ResolverResult<()> {
        let mut nxcache_txn = self.nxcache.lock().await;
        nxcache_txn.clear();
        let mut dbtxn = self.db.write().await;
        dbtxn
            .invalidate()
            .and_then(|_| dbtxn.commit())
            .map_err(|_| ResolverError)?;
        self.identity_refreshes.lock().await.next_allowed.clear();
        Ok(())
    }

    #[cfg(test)]
    async fn get_cached_usertokens(&self) -> ResolverResult<Vec<UserToken>> {
        let mut dbtxn = self.db.write().await;
        dbtxn.get_accounts().map_err(|_| ResolverError)
    }

    pub async fn refresh_cached_usertoken(
        &self,
        account_id: &str,
    ) -> ResolverResult<Option<UserToken>> {
        let id = Id::Name(account_id.to_string());
        let (false, Some(token)) = self.get_cached_usertoken(&id).await? else {
            return Ok(None);
        };
        let uuid = token.uuid;
        let tenant_id = token.tenant_id;
        // Reconciliation may use only the authenticated identity that made
        // this account eligible, never a lookup-only or replacement identity.
        let Some((refreshed, true)) = self
            .refresh_usertoken_with_cacheability(&id, Some((token, true)))
            .await?
        else {
            return Ok(None);
        };
        if refreshed.uuid != uuid || refreshed.tenant_id != tenant_id {
            return Ok(None);
        }
        // Provider work can yield while eligibility or memberships change.
        // Use current claims only if the same cached identity is still eligible.
        let (expired, current) = self.get_cached_usertoken(&id).await?;
        Ok(current.filter(|token| !expired && token.uuid == uuid && token.tenant_id == tenant_id))
    }

    async fn queue_identity_refresh(&self, spn: &str) {
        let now = SystemTime::now();
        let mut refreshes = self.identity_refreshes.lock().await;
        if refreshes
            .next_allowed
            .get(spn)
            .is_some_and(|next_allowed| now < *next_allowed)
        {
            return;
        }
        refreshes
            .next_allowed
            .retain(|_, next_allowed| now < *next_allowed);
        refreshes.next_allowed.insert(
            spn.to_string(),
            now + Duration::from_secs(self.timeout_seconds),
        );
        refreshes.queued.push(spn.to_string());
        drop(refreshes);
        self.identity_refresh_ready.notify_one();
    }

    /// Refresh identities that lookups answered from expired entries, until shutdown.
    pub async fn refresh_expired_identities<T: Clone>(
        &self,
        mut shutdown_rx: broadcast::Receiver<T>,
    ) {
        loop {
            tokio::select! {
                biased;
                _ = shutdown_rx.recv() => break,
                _ = self.identity_refresh_ready.notified() => {}
            }
            self.refresh_queued_identities(&shutdown_rx).await;
        }
    }

    // On shutdown, finish the refresh in progress but skip the rest of the batch.
    async fn refresh_queued_identities<T>(&self, shutdown_rx: &broadcast::Receiver<T>) {
        let queued = std::mem::take(&mut self.identity_refreshes.lock().await.queued);
        // Identities of one domain share a provider: probe once, until a refresh finds it offline.
        let mut reachable: HashMap<String, bool> = HashMap::new();
        for spn in queued {
            if !shutdown_rx.is_empty() {
                break;
            }
            let id = Id::Name(spn.clone());
            match self.lookup_cached_usertoken(&id).await {
                Ok((true, Some(_))) => {}
                Ok(_) => continue,
                Err(_) => {
                    warn!(account_id = %id, "Failed to read a queued identity");
                    continue;
                }
            }
            if !shutdown_rx.is_empty() {
                break;
            }
            let domain = spn
                .rsplit_once('@')
                .map_or(spn.as_str(), |(_, domain)| domain);
            // A refresh holds the HSM and database locks that sign-in needs, so probe first.
            let online = match reachable.get(domain) {
                Some(online) => *online,
                None => {
                    let online = self
                        .client
                        .probe_online(Some(&spn), SystemTime::now())
                        .await;
                    reachable.insert(domain.to_string(), online);
                    online
                }
            };
            if !online {
                debug!(
                    account_id = %id,
                    "Identity provider unreachable, keeping expired identities cached"
                );
                let retry = SystemTime::now() + UNREACHABLE_RETRY;
                self.identity_refreshes
                    .lock()
                    .await
                    .next_allowed
                    .insert(spn, retry);
                continue;
            }
            // The entry may have been cleared or refreshed while the probe ran.
            let Ok((true, Some(token))) = self.lookup_cached_usertoken(&id).await else {
                continue;
            };
            if self.refresh_usertoken(&id, Some(token)).await.is_err() {
                warn!(account_id = %id, "Failed to refresh an expired cached identity");
            }
            if !matches!(self.get_cachestate(Some(&spn)).await, CacheState::Online) {
                reachable.insert(domain.to_string(), false);
                let retry = SystemTime::now() + UNREACHABLE_RETRY;
                self.identity_refreshes
                    .lock()
                    .await
                    .next_allowed
                    .insert(spn, retry);
            }
        }
    }

    async fn get_cached_grouptokens(&self) -> ResolverResult<Vec<GroupToken>> {
        let mut dbtxn = self.db.read().await;
        dbtxn.get_groups().map_err(|_| ResolverError)
    }

    async fn set_nxcache(&self, id: &Id) {
        let mut nxcache_txn = self.nxcache.lock().await;
        let ex_time = SystemTime::now() + Duration::from_secs(self.timeout_seconds);
        nxcache_txn.put(id.clone(), ex_time);
    }

    pub async fn check_nxcache(&self, id: &Id) -> Option<SystemTime> {
        let mut nxcache_txn = self.nxcache.lock().await;
        nxcache_txn.get(id).copied()
    }

    pub async fn reload_nxset(
        &self,
        users: impl Iterator<Item = (String, u32, u32)>,
        groups: impl Iterator<Item = (String, u32)>,
    ) {
        let mut nxset = self.nxset.lock().await;
        nxset.identities.clear();
        nxset.groups.clear();
        nxset.mapped_primary_ids.clear();
        for (name, number, primary_gid) in users {
            if let Some(upn) = self.user_map.get_upn_from_local(&name) {
                nxset.mapped_primary_ids.insert(upn, (number, primary_gid));
            }
            // A mapped local username authorizes only that account's configured
            // UPN. Keep its primary GID reserved for every other remote user,
            // including when /etc/group has no corresponding row.
            nxset.groups.insert(Id::Gid(primary_gid));
            // Keep the existing shared name protection, but do not treat a
            // local UID as a local GID when filtering cloud groups.
            if !self.allow_id_overrides.contains(&Id::Name(name.clone()))
                && !self.allow_id_overrides.contains(&Id::Gid(number))
            {
                nxset.groups.insert(Id::Name(name.clone()));
            }
            Self::insert_exclusion(
                &mut nxset.identities,
                &self.allow_id_overrides,
                name,
                number,
            );
        }
        for (name, number) in groups {
            // A name override authorizes a user mapping, not every group
            // sharing that name. Keep every local numeric GID protected.
            nxset.groups.insert(Id::Gid(number));
            Self::insert_exclusion(
                &mut nxset.identities,
                &self.allow_id_overrides,
                name.clone(),
                number,
            );
            Self::insert_exclusion(&mut nxset.groups, &self.allow_id_overrides, name, number);
        }
    }

    fn insert_exclusion(
        entries: &mut HashSet<Id>,
        overrides: &HashSet<Id>,
        name: String,
        number: u32,
    ) {
        let name = Id::Name(name);
        let number = Id::Gid(number);
        if !(overrides.contains(&number) || overrides.contains(&name)) {
            entries.insert(name);
            entries.insert(number);
        }
    }

    async fn check_nxset(&self, name: Option<&str>, idnumber: Option<u32>) -> bool {
        let nxset = self.nxset.lock().await;
        Self::excluded(&nxset.identities, name, idnumber)
    }

    fn primary_gid_is_excluded(local: &LocalIdentitySnapshot, token: &UserToken) -> bool {
        let primary_gid = token.real_gidnumber.unwrap_or(token.gidnumber);
        if is_systemd_dynamic_id(primary_gid) {
            return true;
        }
        // The exception is derived from the host's user-map and passwd snapshot,
        // never from a directory-selected UID or GID alone. Noncolliding
        // provisional identities retain their existing admission behavior.
        let explicitly_mapped =
            local.mapped_primary_ids.get(&token.spn) == Some(&(token.gidnumber, primary_gid));
        local.groups.contains(&Id::Gid(primary_gid)) && !explicitly_mapped
    }

    async fn check_primary_gid(&self, token: &UserToken) -> bool {
        let nxset = self.nxset.lock().await;
        Self::primary_gid_is_excluded(&nxset, token)
    }

    fn excluded(entries: &HashSet<Id>, name: Option<&str>, idnumber: Option<u32>) -> bool {
        name.is_some_and(|name| entries.contains(&Id::Name(name.to_string())))
            || idnumber.is_some_and(|number| entries.contains(&Id::Gid(number)))
    }

    async fn get_cached_usertoken(
        &self,
        account_id: &Id,
    ) -> ResolverResult<(bool, Option<UserToken>)> {
        // Account_id could be:
        //  * gidnumber
        //  * name
        //  * spn
        //  * uuid
        //  Attempt to search these in the db.
        let r = self
            .db
            .write()
            .await
            .get_account(account_id)
            .map_err(|err| {
                trace!("get_cached_usertoken {:?}", err);
            })?;
        self.cached_usertoken_with_expiry(account_id, r).await
    }

    async fn lookup_cached_usertoken(
        &self,
        account_id: &Id,
    ) -> ResolverResult<(bool, Option<UserToken>)> {
        let r = self
            .db
            .read()
            .await
            .get_account(account_id)
            .map_err(|err| {
                trace!("lookup_cached_usertoken {:?}", err);
            })?;
        self.cached_usertoken_with_expiry(account_id, r).await
    }

    async fn cached_usertoken_with_expiry(
        &self,
        account_id: &Id,
        r: Option<(UserToken, u64)>,
    ) -> ResolverResult<(bool, Option<UserToken>)> {
        match r {
            Some((ut, ex)) => {
                // Old cache rows predate this policy, so enforce it again at
                // the read boundary before NSS, PAM, or provisioning can use
                // the directory-controlled primary GID.
                if self.check_primary_gid(&ut).await {
                    warn!(
                        user = %ut.spn,
                        gid = ut.real_gidnumber.unwrap_or(ut.gidnumber),
                        "Ignoring cached user with a local or reserved primary GID"
                    );
                    return Ok((true, None));
                }
                // Are we expired?
                let offset = Duration::from_secs(ex);
                let ex_time = SystemTime::UNIX_EPOCH + offset;
                let now = SystemTime::now();

                if now >= ex_time {
                    Ok((true, Some(ut)))
                } else {
                    Ok((false, Some(ut)))
                }
            }
            None => {
                // it wasn't in the DB - lets see if it's in the nxcache.
                match self.check_nxcache(account_id).await {
                    Some(ex_time) => {
                        let now = SystemTime::now();
                        if now >= ex_time {
                            // It's in the LRU, but we are past the expiry so
                            // lets attempt a refresh.
                            Ok((true, None))
                        } else {
                            // It's in the LRU and still valid, so return that
                            // no check is needed.
                            Ok((false, None))
                        }
                    }
                    None => {
                        // Not in the LRU. Return that this IS expired
                        // and we have no data.
                        Ok((true, None))
                    }
                }
            }
        } // end match r
    }

    async fn get_cached_grouptoken(
        &self,
        grp_id: &Id,
    ) -> ResolverResult<(bool, Option<GroupToken>)> {
        // grp_id could be:
        //  * gidnumber
        //  * name
        //  * spn
        //  * uuid
        //  Attempt to search these in the db.
        let r = self.db.read().await.get_group(grp_id).map_err(|_| ())?;

        match r {
            Some((ut, ex)) => {
                // Are we expired?
                let offset = Duration::from_secs(ex);
                let ex_time = SystemTime::UNIX_EPOCH + offset;
                let now = SystemTime::now();

                if now >= ex_time {
                    Ok((true, Some(ut)))
                } else {
                    Ok((false, Some(ut)))
                }
            }
            None => {
                // it wasn't in the DB - lets see if it's in the nxcache.
                match self.check_nxcache(grp_id).await {
                    Some(ex_time) => {
                        let now = SystemTime::now();
                        if now >= ex_time {
                            // It's in the LRU, but we are past the expiry so
                            // lets attempt a refresh.
                            Ok((true, None))
                        } else {
                            // It's in the LRU and still valid, so return that
                            // no check is needed.
                            Ok((false, None))
                        }
                    }
                    None => {
                        // Not in the LRU. Return that this IS expired
                        // and we have no data.
                        Ok((true, None))
                    }
                }
            }
        }
    }

    async fn set_cache_usertoken_guarded(
        &self,
        token: &mut UserToken,
        generation: u64,
        password: Option<&str>,
    ) -> ResolverResult<CacheUpdateResult> {
        if self.check_primary_gid(token).await {
            return Ok(CacheUpdateResult::PrimaryGidConflict);
        }
        let keys = [
            PasswordCacheKey::Uuid(token.uuid),
            PasswordCacheKey::Name(token.name.clone()),
            PasswordCacheKey::Spn(token.spn.clone()),
            PasswordCacheKey::Gid(token.gidnumber),
        ];
        let mut generations = self.password_cache_generations.lock().await;
        let same_identity = |latest: &&PasswordCacheGeneration| {
            latest.uuid == token.uuid && latest.tenant_id == token.tenant_id
        };
        if keys
            .iter()
            .filter_map(|key| generations.get(key))
            .any(|latest| latest.identity_generation > generation && !same_identity(&latest))
        {
            return Ok(CacheUpdateResult::IdentityChanged);
        }
        let latest_identity_generation = keys
            .iter()
            .filter_map(|key| generations.get(key))
            .filter(same_identity)
            .map(|latest| latest.identity_generation)
            .max();
        let latest_password_generation = keys
            .iter()
            .filter_map(|key| generations.get(key))
            .filter(same_identity)
            .filter_map(|latest| latest.password_generation)
            .max();
        if latest_password_generation.is_some_and(|latest| latest >= generation)
            || (password.is_none()
                && latest_identity_generation.is_some_and(|latest| latest > generation))
        {
            // Never restore stale identity claims or group memberships either.
            if self
                .db
                .read()
                .await
                .uid_conflicts(token)
                .map_err(|_| ResolverError)?
            {
                return Ok(CacheUpdateResult::UidConflict);
            }
            return Ok(CacheUpdateResult::Superseded);
        }

        if latest_identity_generation.is_some_and(|latest| latest > generation) {
            // A same-identity refresh must not suppress password invalidation,
            // but its newer identity claims and memberships must be preserved.
            let (_, current) = self
                .get_cached_usertoken(&Id::Name(token.uuid.hyphenated().to_string()))
                .await?;
            let Some(current) = current.filter(|current| {
                current.uuid == token.uuid && current.tenant_id == token.tenant_id
            }) else {
                return Ok(CacheUpdateResult::IdentityChanged);
            };
            *token = current;
        }
        match self.set_cache_usertoken(token, password.is_some()).await {
            Ok(()) => {}
            Err(CacheUserTokenError::Cache(CacheError::UidConflict)) => {
                return Ok(CacheUpdateResult::UidConflict)
            }
            Err(CacheUserTokenError::PrimaryGidConflict) => {
                return Ok(CacheUpdateResult::PrimaryGidConflict)
            }
            Err(CacheUserTokenError::Cache(_)) => return Err(ResolverError),
        }
        let keys = [
            PasswordCacheKey::Uuid(token.uuid),
            PasswordCacheKey::Name(token.name.clone()),
            PasswordCacheKey::Spn(token.spn.clone()),
            PasswordCacheKey::Gid(token.gidnumber),
        ];
        // Publish only after durable token storage/invalidation. A passwordless
        // refresh advances identity ordering without suppressing an accepted
        // password that still needs to invalidate the previous verifier.
        let latest = PasswordCacheGeneration {
            identity_generation: latest_identity_generation
                .map_or(generation, |latest| latest.max(generation)),
            password_generation: if password.is_some() {
                Some(generation)
            } else {
                latest_password_generation
            },
            uuid: token.uuid,
            tenant_id: token.tenant_id,
        };
        generations.extend(keys.into_iter().map(|key| (key, latest)));
        if let Some(password) = password {
            if self
                .set_cache_userpassword(token.uuid, password)
                .await
                .is_err()
            {
                error!("Failed to cache offline password after successful authentication");
            }
        }
        Ok(CacheUpdateResult::Updated)
    }

    async fn set_cache_usertoken(
        &self,
        token: &mut UserToken,
        clear_password: bool,
    ) -> Result<(), CacheUserTokenError> {
        // Set an expiry
        let ex_time = SystemTime::now() + Duration::from_secs(self.timeout_seconds);
        let offset = ex_time
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(|e| {
                error!("time conversion error - ex_time less than epoch? {:?}", e);
                CacheError::Parse
            })?;

        // Check if requested `shell` exists on the system, else use `default_shell`
        let requested_shell_exists: bool = token
            .shell
            .as_ref()
            .map(|shell| {
                let exists = Path::new(shell).exists();
                if !exists {
                    info!(
                        "User shell is not present on this system - {}. Check `/etc/shells` for valid shell options.",
                        shell
                    )
                }
                exists
            })
            .unwrap_or_else(|| {
                info!("User has not specified a shell, using default");
                false
            });

        if !requested_shell_exists {
            token.shell = Some(self.default_shell.clone())
        }

        // Filter excluded groups. Provider-specific group namespaces must be
        // handled by the provider; generic OIDC group claims are otherwise
        // allowed to use any safe claim value accepted by its parser.
        {
            let nxset_txn = self.nxset.lock().await;
            if Self::primary_gid_is_excluded(&nxset_txn, token) {
                return Err(CacheUserTokenError::PrimaryGidConflict);
            }
            token.groups.retain(|g| {
                !(nxset_txn.groups.contains(&Id::Gid(g.gidnumber))
                    || nxset_txn.groups.contains(&Id::Name(g.name.clone())))
            });
        }

        let mut dbtxn = self.db.write().await;
        let clear_password = clear_password
            || dbtxn
                .get_account(&Id::Name(token.uuid.hyphenated().to_string()))?
                .is_some_and(|(cached, _)| {
                    cached.uuid == token.uuid && cached.tenant_id != token.tenant_id
                });
        // Keep synthetic membership in the user token (not a real Entra
        // object-id claim). update_group preserves a genuine directory row at
        // the GID, but replaces the obsolete UPN-named fallback representation.
        for group in &token.groups {
            dbtxn.update_group_with_owner(group, offset.as_secs(), Some(token.uuid))?;
        }
        dbtxn
            .update_account(token, offset.as_secs())
            .and_then(|_| {
                if clear_password {
                    // Commit invalidation with the authenticated identity so
                    // a failed replacement cannot retain the old verifier.
                    dbtxn.clear_account_password(token.uuid)
                } else {
                    Ok(())
                }
            })
            .and_then(|_| dbtxn.commit())
            .map_err(CacheUserTokenError::Cache)
    }

    async fn set_cache_grouptoken(&self, token: &GroupToken) -> ResolverResult<()> {
        // Set an expiry
        let ex_time = SystemTime::now() + Duration::from_secs(self.timeout_seconds);
        let offset = ex_time
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(|e| {
                error!("time conversion error - ex_time less than epoch? {:?}", e);
            })?;

        let mut dbtxn = self.db.write().await;
        dbtxn
            .update_group(token, offset.as_secs())
            .and_then(|_| dbtxn.commit())
            .map_err(|_| ResolverError)
    }

    async fn delete_cache_usertoken(&self, a_uuid: Uuid) -> ResolverResult<()> {
        let mut dbtxn = self.db.write().await;
        dbtxn
            .delete_account(a_uuid)
            .and_then(|_| dbtxn.commit())
            .map_err(|_| ResolverError)
    }

    async fn delete_cache_grouptoken(&self, g_uuid: Uuid) -> ResolverResult<()> {
        let mut dbtxn = self.db.write().await;
        dbtxn
            .delete_group(g_uuid)
            .and_then(|_| dbtxn.commit())
            .map_err(|_| ResolverError)
    }

    async fn set_cache_userpassword(&self, a_uuid: Uuid, cred: &str) -> ResolverResult<()> {
        let mut hsm_txn = self.hsm.lock().await;
        let mut dbtxn = self.db.write().await;
        dbtxn
            .update_account_password(a_uuid, cred, hsm_txn.deref_mut(), &self.hmac_key)
            .and_then(|x| dbtxn.commit().map(|_| x))
            .map_err(|_| ResolverError)
    }

    async fn check_cache_userpassword(&self, a_uuid: Uuid, cred: &str) -> ResolverResult<bool> {
        let mut hsm_txn = self.hsm.lock().await;
        let mut dbtxn = self.db.write().await;
        dbtxn
            .check_account_password(a_uuid, cred, hsm_txn.deref_mut(), &self.hmac_key)
            .and_then(|x| dbtxn.commit().map(|_| x))
            .map_err(|_| ResolverError)
    }

    async fn refresh_usertoken(
        &self,
        account_id: &Id,
        token: Option<UserToken>,
    ) -> ResolverResult<Option<UserToken>> {
        self.refresh_usertoken_with_cacheability(account_id, token.map(|token| (token, false)))
            .await
            .map(|result| result.map(|(token, _)| token))
    }

    async fn refresh_usertoken_with_cacheability(
        &self,
        account_id: &Id,
        token: Option<(UserToken, bool)>,
    ) -> ResolverResult<Option<(UserToken, bool)>> {
        let mut hsm_lock = self.hsm.lock().await;
        let mut dbtxn = self.db.write().await;

        let user_get_result = self
            .client
            .unix_user_get(
                account_id,
                token.as_ref().map(|(token, _)| token),
                &mut dbtxn,
                hsm_lock.deref_mut(),
                &self.machine_key,
            )
            .await;
        let lookup_uid_conflicts = match &user_get_result {
            Ok(UserTokenState::LookupOnly(token)) => dbtxn.uid_conflicts(token, false),
            // A placeholder for the owning SPN is still needed to start PAM
            // authentication after eviction. Only the authenticated UUID can
            // claim the UID when the login completes.
            Ok(UserTokenState::Provisional(token)) => dbtxn.uid_conflicts(token, true),
            _ => Ok(false),
        }
        .map_err(|_| ResolverError)?;

        // Order this provider observation before another request can replace it.
        let generation = self.password_generation.fetch_add(1, Ordering::Relaxed);
        drop(hsm_lock);
        dbtxn.commit().map_err(|_| ())?;

        match user_get_result {
            Ok(UserTokenState::Update(mut n_tok)) => {
                match self
                    .set_cache_usertoken_guarded(&mut n_tok, generation, None)
                    .await?
                {
                    CacheUpdateResult::Updated => Ok(Some((n_tok, true))),
                    CacheUpdateResult::UidConflict | CacheUpdateResult::PrimaryGidConflict => {
                        Ok(None)
                    }
                    CacheUpdateResult::Superseded | CacheUpdateResult::IdentityChanged => {
                        // A newer observation won. Never return the stale token
                        // as authenticated/cacheable after discarding its write.
                        self.get_cached_usertoken(account_id)
                            .await
                            .map(|(expired, token)| token.map(|token| (token, !expired)))
                    }
                }
            }
            Ok(UserTokenState::LookupOnly(n_tok) | UserTokenState::Provisional(n_tok)) => {
                let primary_gid_conflicts = self.check_primary_gid(&n_tok).await;
                Ok((!lookup_uid_conflicts && !primary_gid_conflicts).then_some((n_tok, false)))
            }
            Ok(UserTokenState::NotFound) => {
                // It previously existed, so now purge it.
                if let Some((tok, _)) = token {
                    self.delete_cache_usertoken(tok.uuid).await?;
                };
                // Cache the NX here.
                self.set_nxcache(account_id).await;
                Ok(None)
            }
            Ok(UserTokenState::UseCached) => Ok(token),
            Err(err @ IdpError::NotFound { .. }) => {
                // NSS may ask for local or unknown identities outside the provider.
                debug!(?err, "User lookup did not match an identity provider");
                Ok(token)
            }
            Err(err) => {
                // Something went wrong, we don't know what, but lets return the token
                // anyway.
                error!(?err);
                Ok(token)
            }
        }
    }

    async fn refresh_grouptoken(
        &self,
        grp_id: &Id,
        token: Option<GroupToken>,
    ) -> ResolverResult<Option<GroupToken>> {
        let mut hsm_lock = self.hsm.lock().await;

        let group_get_result = self
            .client
            .unix_group_get(grp_id, hsm_lock.deref_mut())
            .await;

        drop(hsm_lock);

        match group_get_result {
            Ok(n_tok) => {
                if Self::excluded(
                    &self.nxset.lock().await.groups,
                    Some(&n_tok.name),
                    Some(n_tok.gidnumber),
                ) {
                    // Refuse to release the token, it's in the denied set.
                    self.delete_cache_grouptoken(n_tok.uuid).await?;
                    Ok(None)
                } else {
                    // We have the token!
                    self.set_cache_grouptoken(&n_tok).await?;
                    Ok(Some(n_tok))
                }
            }
            Err(e) => {
                // Some other transient error, continue with the token.
                error!(?e);
                Ok(token)
            }
        }
    }

    pub async fn get_user_accesstoken(
        &self,
        account_id: Id,
        scopes: Vec<String>,
        client_id: Option<String>,
        redirect_uri: Option<String>,
        req_cnf: Option<String>,
    ) -> Option<UnixUserToken> {
        // Validate the user isn't in the nxset (aka, it's a local user or group).
        let (name, idnumber) = match account_id.clone() {
            Id::Name(name) => (Some(name), None),
            Id::Gid(idnumber) => (None, Some(idnumber)),
        };
        if self.check_nxset(name.as_deref(), idnumber).await {
            return None;
        }

        let token = match self.get_usertoken(account_id.clone()).await {
            Ok(Some(token)) => token,
            _ => {
                error!("Failed to fetch unix user token during access token request!");
                return None;
            }
        };

        let mut hsm_lock = self.hsm.lock().await;
        let mut dbtxn = self.db.write().await;

        let user_get_result = self
            .client
            .unix_user_access(
                &account_id,
                scopes,
                Some(&token),
                client_id,
                redirect_uri,
                req_cnf,
                &mut dbtxn,
                hsm_lock.deref_mut(),
                &self.machine_key,
            )
            .await;

        drop(hsm_lock);
        if dbtxn.commit().is_err() {
            error!("Failed to commit user token DB transaction");
            return None;
        }

        match user_get_result {
            Ok(token) => Some(token),
            Err(e) => {
                error!("Failed to fetch access token: {:?}", e);
                None
            }
        }
    }

    pub async fn get_user_tgts(
        &self,
        account_id: Id,
    ) -> Option<(
        uid_t,
        uid_t,
        Option<Box<KerberosCredentials>>,
        Option<Box<KerberosCredentials>>,
        Option<String>,
        Option<String>,
    )> {
        // Validate the user isn't in the nxset (aka, it's a local user or group).
        let (name, idnumber) = match account_id.clone() {
            Id::Name(name) => (Some(name), None),
            Id::Gid(idnumber) => (None, Some(idnumber)),
        };
        if self.check_nxset(name.as_deref(), idnumber).await {
            return None;
        }

        let token = match self.get_usertoken(account_id.clone()).await {
            Ok(Some(token)) => token,
            _ => {
                error!("Failed to fetch unix user token during access token request!");
                return None;
            }
        };

        let mut hsm_lock = self.hsm.lock().await;
        let mut dbtxn = self.db.write().await;

        let (cloud_ccache, ad_ccache, top_level_names, tenant_id) = self
            .client
            .unix_user_tgts(
                &account_id,
                Some(&token),
                &mut dbtxn,
                hsm_lock.deref_mut(),
                &self.machine_key,
            )
            .await;

        drop(hsm_lock);
        if dbtxn.commit().is_err() {
            error!("Failed to commit user token DB transaction");
            return None;
        }

        Some((
            token.gidnumber,
            token.real_gidnumber.unwrap_or(token.gidnumber),
            cloud_ccache,
            ad_ccache,
            top_level_names,
            tenant_id,
        ))
    }

    pub async fn get_user_prt_cookie(
        &self,
        account_id: Id,
        sso_nonce: Option<&str>,
    ) -> Option<String> {
        // Validate the user isn't in the nxset (aka, it's a local user or group).
        let (name, idnumber) = match account_id.clone() {
            Id::Name(name) => (Some(name), None),
            Id::Gid(idnumber) => (None, Some(idnumber)),
        };
        if self.check_nxset(name.as_deref(), idnumber).await {
            return None;
        }

        let token = match self.get_usertoken(account_id.clone()).await {
            Ok(Some(token)) => token,
            _ => {
                error!("Failed to fetch unix user token during access token request!");
                return None;
            }
        };

        let mut hsm_lock = self.hsm.lock().await;
        let mut dbtxn = self.db.write().await;

        let cookie = self
            .client
            .unix_user_prt_cookie(
                &account_id,
                Some(&token),
                sso_nonce,
                &mut dbtxn,
                hsm_lock.deref_mut(),
                &self.machine_key,
            )
            .await;

        drop(hsm_lock);
        if dbtxn.commit().is_err() {
            error!("Failed to commit user token DB transaction");
            return None;
        }

        match cookie {
            Ok(cookie) => Some(cookie),
            Err(e) => {
                error!("Failed to fetch prt sso cookie: {:?}", e);
                None
            }
        }
    }

    pub async fn change_auth_token(
        &self,
        account_id: &str,
        token: &UnixUserToken,
        new_tok: &str,
    ) -> ResolverResult<bool> {
        // Validate the user isn't in the nxset (aka, it's a local user or group).
        if self.check_nxset(Some(account_id), None).await {
            return Ok(false);
        }

        let mut hsm_lock = self.hsm.lock().await;
        let mut dbtxn = self.db.write().await;

        let res = self
            .client
            .change_auth_token(
                account_id,
                token,
                new_tok,
                &mut dbtxn,
                hsm_lock.deref_mut(),
                &self.machine_key,
            )
            .await;

        drop(hsm_lock);

        match res {
            Ok(res) => {
                dbtxn.commit().map_err(|_| ())?;
                Ok(res)
            }
            Err(e) => {
                trace!("change_auth_token error -> {:?}", e);
                Err(ResolverError)
            }
        }
    }

    pub async fn offline_break_glass(&self, ttl: Option<u64>) -> ResolverResult<()> {
        let res = self.client.offline_break_glass(ttl).await;

        res.map_err(|e| {
            trace!("offline_break_glass error -> {:?}", e);
            ResolverError
        })
    }

    pub async fn get_usertoken(&self, account_id: Id) -> ResolverResult<Option<UserToken>> {
        let Some((token, cacheable)) = self
            .get_usertoken_with_cacheability(account_id, OnExpiry::Refresh)
            .await?
        else {
            return Ok(None);
        };
        // NSS and PAM initialization can use a placeholder to discover an
        // account. Authorization for a reserved UID requires the owning UUID.
        if !cacheable
            && self
                .db
                .read()
                .await
                .uid_conflicts(&token)
                .map_err(|_| ResolverError)?
        {
            return Ok(None);
        }
        Ok(Some(token))
    }

    // Keep the result's persistence eligibility alongside the token so a
    // lookup-only response cannot inherit eligibility from an old database row.
    async fn get_usertoken_with_cacheability(
        &self,
        account_id: Id,
        on_expiry: OnExpiry,
    ) -> ResolverResult<Option<(UserToken, bool)>> {
        // Validate the user isn't in the nxset (aka, it's a local user or group).
        let (name, idnumber) = match account_id.clone() {
            Id::Name(name) => (Some(name), None),
            Id::Gid(idnumber) => (None, Some(idnumber)),
        };
        if self.check_nxset(name.as_deref(), idnumber).await {
            return Ok(None);
        }

        trace!("get_usertoken");
        // get the item from the cache
        let (expired, item) = match on_expiry {
            OnExpiry::Refresh => self.get_cached_usertoken(&account_id).await,
            OnExpiry::RefreshIfReachable | OnExpiry::RefreshInBackground => {
                self.lookup_cached_usertoken(&account_id).await
            }
        }
        .map_err(|e| {
            trace!("get_usertoken error -> {:?}", e);
        })?;

        let state = match account_id {
            Id::Name(ref name) => self.get_cachestate(Some(name)).await,
            Id::Gid(_) => match &item {
                Some(token) => self.get_cachestate(Some(&token.spn)).await,
                None => self.get_cachestate(None).await,
            },
        };

        // Expired records remain available for offline use, but must not
        // repopulate persistent NSS caches without a trusted refresh.
        let item = item.map(|token| (token, !expired));

        if expired && refresh_due(&state) {
            if let Some((token, _)) = &item {
                match on_expiry {
                    OnExpiry::Refresh => {}
                    OnExpiry::RefreshIfReachable => {
                        if !self
                            .client
                            .probe_online(Some(&token.spn), SystemTime::now())
                            .await
                        {
                            trace!("expired, provider unreachable, returning cached item");
                            return Ok(item);
                        }
                        return self
                            .refresh_usertoken_with_cacheability(&account_id, item)
                            .await;
                    }
                    OnExpiry::RefreshInBackground => {
                        trace!(
                            "expired, returning cached item and refreshing it in the background"
                        );
                        self.queue_identity_refresh(&token.spn).await;
                        return Ok(item);
                    }
                }
            }
        }

        match (expired, state) {
            (_, CacheState::Offline) => {
                trace!("offline, returning cached item");
                Ok(item)
            }
            (false, CacheState::OfflineNextCheck(time)) => {
                trace!(
                    "offline valid, next check {:?}, returning cached item",
                    time
                );
                // Still valid within lifetime, return.
                Ok(item)
            }
            (false, CacheState::Online) => {
                trace!("online valid, returning cached item");
                // Still valid within lifetime, return.
                Ok(item)
            }
            (true, CacheState::OfflineNextCheck(time)) => {
                trace!("offline expired, next check {:?}, refresh cache", time);
                // Attempt to refresh the item
                // Return it.
                if SystemTime::now() >= time && self.test_connection().await {
                    // We brought ourselves online, lets go
                    self.refresh_usertoken_with_cacheability(&account_id, item)
                        .await
                } else {
                    // Unable to bring up connection, return cache.
                    Ok(item)
                }
            }
            (true, CacheState::Online) => {
                trace!("online expired, refresh cache");
                // Attempt to refresh the item
                // Return it.
                self.refresh_usertoken_with_cacheability(&account_id, item)
                    .await
            }
        }
        .map(|t| {
            trace!("token -> {:?}", t);
            t
        })
    }

    async fn get_grouptoken(&self, grp_id: Id) -> ResolverResult<Option<GroupToken>> {
        trace!("get_grouptoken");
        let (expired, item) = self.get_cached_grouptoken(&grp_id).await.map_err(|e| {
            trace!("get_grouptoken error -> {:?}", e);
        })?;

        // In Himmelblau, we only ever utilize cached group tokens
        let state = CacheState::Offline;

        match (expired, state) {
            (_, CacheState::Offline) => {
                trace!("offline, returning cached item");
                Ok(item)
            }
            (false, CacheState::OfflineNextCheck(time)) => {
                trace!(
                    "offline valid, next check {:?}, returning cached item",
                    time
                );
                // Still valid within lifetime, return.
                Ok(item)
            }
            (false, CacheState::Online) => {
                trace!("online valid, returning cached item");
                // Still valid within lifetime, return.
                Ok(item)
            }
            (true, CacheState::OfflineNextCheck(time)) => {
                trace!("offline expired, next check {:?}, refresh cache", time);
                // Attempt to refresh the item
                // Return it.
                if SystemTime::now() >= time && self.test_connection().await {
                    // We brought ourselves online, lets go
                    self.refresh_grouptoken(&grp_id, item).await
                } else {
                    // Unable to bring up connection, return cache.
                    Ok(item)
                }
            }
            (true, CacheState::Online) => {
                trace!("online expired, refresh cache");
                // Attempt to refresh the item
                // Return it.
                self.refresh_grouptoken(&grp_id, item).await
            }
        }
    }

    pub async fn get_groupmembers(&self, g_uuid: Uuid) -> Vec<String> {
        let mut dbtxn = self.db.read().await;

        dbtxn
            .get_group_members(g_uuid)
            .unwrap_or_else(|_| Vec::new())
            .into_iter()
            .map(|ut| self.token_uidattr(&ut))
            .collect()
    }

    #[inline(always)]
    fn token_homedirectory_alias(&self, token: &UserToken) -> Option<String> {
        self.home_alias.map(|t| match t {
            // If we have an alias. use it.
            HomeAttr::Uuid => token.uuid.hyphenated().to_string(),
            HomeAttr::Spn => token.spn.as_str().to_string(),
            HomeAttr::Name => token.name.as_str().to_string(),
            HomeAttr::Cn => token.spn.split('@').collect::<Vec<&str>>()[0].to_string(),
        })
    }

    #[inline(always)]
    fn token_homedirectory_attr(&self, token: &UserToken) -> String {
        match self.home_attr {
            HomeAttr::Uuid => token.uuid.hyphenated().to_string(),
            HomeAttr::Spn => token.spn.as_str().to_string(),
            HomeAttr::Name => token.name.as_str().to_string(),
            HomeAttr::Cn => token.spn.split('@').collect::<Vec<&str>>()[0].to_string(),
        }
    }

    #[inline(always)]
    fn token_homedirectory(&self, token: &UserToken) -> String {
        self.token_homedirectory_alias(token)
            .unwrap_or_else(|| self.token_homedirectory_attr(token))
    }

    #[inline(always)]
    fn token_abs_homedirectory(&self, token: &UserToken) -> String {
        format!("{}{}", self.home_prefix, self.token_homedirectory(token))
    }

    #[inline(always)]
    fn token_uidattr(&self, token: &UserToken) -> String {
        match self.uid_attr_map {
            UidAttr::Spn => token.spn.as_str(),
            UidAttr::Name => token.name.as_str(),
        }
        .to_string()
    }

    pub async fn get_nssaccounts(&self) -> ResolverResult<Vec<NssUser>> {
        self.get_unexpired_nssaccounts().await
    }

    pub async fn get_unexpired_nssaccounts(&self) -> ResolverResult<Vec<NssUser>> {
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(|_| ResolverError)?
            .as_secs();
        let local = self.nxset.lock().await.clone();
        let mut dbtxn = self.db.read().await;
        dbtxn
            .get_unexpired_accounts(now)
            .map(|l| {
                l.into_iter()
                    .filter(|tok| !Self::primary_gid_is_excluded(&local, tok))
                    .map(|tok| self.nss_user_from_token(tok, true))
                    .collect()
            })
            .map_err(|_| ResolverError)
    }

    async fn get_nssaccount(
        &self,
        account_id: Id,
        on_expiry: OnExpiry,
    ) -> ResolverResult<Option<NssUser>> {
        self.get_usertoken_with_cacheability(account_id, on_expiry)
            .await
            .map(|result| result.map(|(tok, cacheable)| self.nss_user_from_token(tok, cacheable)))
    }

    fn nss_user_from_token(&self, tok: UserToken, cacheable: bool) -> NssUser {
        NssUser {
            homedir: self.token_abs_homedirectory(&tok),
            name: self.token_uidattr(&tok),
            uid: tok.gidnumber,
            gid: tok.real_gidnumber.unwrap_or(tok.gidnumber),
            gecos: tok.displayname,
            shell: tok.shell.unwrap_or_else(|| self.default_shell.clone()),
            cacheable,
        }
    }

    pub async fn get_nssaccount_name(
        &self,
        account_id: &str,
        on_expiry: OnExpiry,
    ) -> ResolverResult<Option<NssUser>> {
        self.get_nssaccount(Id::Name(account_id.to_string()), on_expiry)
            .await
    }

    pub async fn get_nssaccount_gid(
        &self,
        gid: u32,
        on_expiry: OnExpiry,
    ) -> ResolverResult<Option<NssUser>> {
        self.get_nssaccount(Id::Gid(gid), on_expiry).await
    }

    #[inline(always)]
    fn token_gidattr(&self, token: &GroupToken) -> String {
        match self.gid_attr_map {
            UidAttr::Spn => token.spn.as_str(),
            UidAttr::Name => token.name.as_str(),
        }
        .to_string()
    }

    pub async fn get_nssgroups(&self) -> ResolverResult<Vec<NssGroup>> {
        let l = self.get_cached_grouptokens().await?;
        let mut r: Vec<_> = Vec::with_capacity(l.len());
        for tok in l.into_iter() {
            let members = self.get_groupmembers(tok.uuid).await;
            r.push(NssGroup {
                name: self.token_gidattr(&tok),
                gid: tok.gidnumber,
                members,
            })
        }
        Ok(r)
    }

    async fn get_nssgroup(&self, grp_id: Id) -> ResolverResult<Option<NssGroup>> {
        let token = self.get_grouptoken(grp_id).await?;
        // Get members set.
        match token {
            Some(tok) => {
                let members = self.get_groupmembers(tok.uuid).await;
                Ok(Some(NssGroup {
                    name: self.token_gidattr(&tok),
                    gid: tok.gidnumber,
                    members,
                }))
            }
            None => Ok(None),
        }
    }

    pub async fn get_nssgroup_name(&self, grp_id: &str) -> ResolverResult<Option<NssGroup>> {
        if let Some(gid) = synthetic_primary_group_gid(grp_id) {
            let token = self.get_grouptoken(Id::Gid(gid)).await?;
            // Checking the full deterministic token, including UUID, prevents
            // an Entra group with a synthetic-looking name from using this path.
            if let Some(token) = token
                .filter(is_synthetic_primary_group)
                .filter(|token| token.name == grp_id)
            {
                return Ok(Some(NssGroup {
                    members: self.get_groupmembers(token.uuid).await,
                    name: token.name,
                    gid: token.gidnumber,
                }));
            }
            // The textual form is valid for generic OIDC claims too. If no
            // canonical synthetic token owns this name, use the normal lookup.
        }
        self.get_nssgroup(Id::Name(grp_id.to_string())).await
    }

    pub async fn get_nssgroup_gid(&self, gid: u32) -> ResolverResult<Option<NssGroup>> {
        self.get_nssgroup(Id::Gid(gid)).await
    }

    pub async fn get_initgroups(
        &self,
        account_id: &str,
        on_expiry: OnExpiry,
    ) -> ResolverResult<Option<Vec<u32>>> {
        let token = self
            .get_usertoken_with_cacheability(Id::Name(account_id.to_string()), on_expiry)
            .await?;
        let Some((tok, _)) = token else {
            return Ok(None);
        };
        let requested: Vec<_> = tok.groups.iter().map(|group| group.gidnumber).collect();
        let owners: HashMap<_, _> = {
            let mut txn = self.db.write().await;
            txn.get_groups_by_gids(&requested)
                .map_err(|_| ResolverError)?
                .into_iter()
                .map(|group| (group.gidnumber, group))
                .collect()
        };
        let mut gids = Vec::with_capacity(tok.groups.len());
        for group in &tok.groups {
            // A raw claim is not proof of ownership of a cached numeric GID.
            // In particular, a real provider group can replace a synthetic
            // primary group after the user token was cached. Check at lookup
            // time in both modes, rather than relying on memberof_t alone.
            match owners.get(&group.gidnumber) {
                Some(cached) if cached.uuid != group.uuid => {
                    debug!(
                        gid = group.gidnumber,
                        "skipping supplementary group owned by another identity"
                    );
                }
                Some(cached)
                    if self.initgroups_mode == InitgroupsMode::Full
                        || !self.token_gidattr(&cached).is_empty() =>
                {
                    gids.push(group.gidnumber);
                }
                // Full mode intentionally permits claims without an NSS row,
                // but never claims whose GID has a different known owner.
                None if self.initgroups_mode == InitgroupsMode::Full => {
                    gids.push(group.gidnumber);
                }
                Some(_) | None => {
                    debug!(
                        gid = group.gidnumber,
                        "skipping supplementary group with no verified NSS identity"
                    );
                }
            }
        }
        Ok(Some(gids))
    }

    /// Checks PAM account access, applying the configured group allow list.
    ///
    /// Without an allow list, a cached identity is allowed without a provider refresh, even if
    /// it has expired. An uncached account is resolved through the provider and allowed if found.
    pub async fn pam_account_allowed(&self, account_id: &str) -> ResolverResult<Option<bool>> {
        if self.pam_allow_groups.is_empty() {
            if self.check_nxset(Some(account_id), None).await {
                return Ok(None);
            }
            let id = Id::Name(account_id.to_string());
            if let (_, Some(_)) = self.lookup_cached_usertoken(&id).await? {
                return Ok(Some(true));
            }
            return Ok(self.get_usertoken(id).await?.map(|_| true));
        }

        let token = self.get_usertoken(Id::Name(account_id.to_string())).await?;
        Ok(token.map(|tok| {
            // Never ever EVER list Entra group names in the allowed groups
            // set. This is a SECURITY RISK! See CVE-2025-49012. Group
            // names ARE NOT unique in Entra Id. Only group Object Ids may
            // be listed here. Generic OIDC group claim values are accepted
            // only when OIDC authentication is configured, not for Entra
            // object-id groups.
            let user_set: BTreeSet<_> = tok
                .groups
                .iter()
                .flat_map(|g| {
                    let mut ids = vec![g.uuid.hyphenated().to_string()];
                    if self.oidc_auth {
                        ids.push(g.spn.clone());
                    }
                    ids
                })
                .chain(std::iter::once(account_id.to_string()))
                .collect();

            debug!(
                "Checking if user is in allowed groups ({:?}) -> {:?}",
                self.pam_allow_groups,
                user_set
                    .iter()
                    .filter(|s| s.as_str() != account_id)
                    .cloned(),
            );
            let intersection_count = user_set.intersection(&self.pam_allow_groups).count();
            debug!("Number of intersecting groups: {}", intersection_count);
            debug!("User has valid token: {}", tok.valid);

            intersection_count > 0 && tok.valid
        }))
    }

    pub async fn pam_account_authenticate_init(
        &self,
        account_id: &str,
        service: &str,
        no_hello_pin: bool,
        force_reauth: bool,
        shutdown_rx: broadcast::Receiver<()>,
    ) -> ResolverResult<(AuthSession, PamAuthResponse)> {
        self.pam_account_authenticate_init_with_browser(
            account_id,
            service,
            no_hello_pin,
            force_reauth,
            false,
            shutdown_rx,
        )
        .await
    }

    pub async fn pam_account_authenticate_init_with_browser(
        &self,
        account_id: &str,
        service: &str,
        no_hello_pin: bool,
        force_reauth: bool,
        gdm_browser: bool,
        shutdown_rx: broadcast::Receiver<()>,
    ) -> ResolverResult<(AuthSession, PamAuthResponse)> {
        // Setup an auth session. If possible bring the resolver online.
        // Further steps won't attempt to bring the cache online to prevent
        // weird interactions - they should assume online/offline only for
        // the duration of their operation. A failure of connectivity during
        // an online operation will take the cache offline however.

        // Skip the whole auth dance if this user is in the nxset (aka, it's a
        // local user or group).
        if self.check_nxset(Some(account_id), None).await {
            return Ok((AuthSession::Denied, PamAuthResponse::Unknown));
        }

        // An offline session must not overwrite an identity replaced after its lookup.
        let cache_generation = self.password_generation.fetch_add(1, Ordering::Relaxed);
        let id = Id::Name(account_id.to_string());
        let (_expired, token) = self.get_cached_usertoken(&id).await?;
        // If we don't have a token here, then NSS has yet to be called. Failing
        // to request a token now will result in an auth failure in pam_account_authenticate_step.
        let token = match token {
            Some(token) => Some(token),
            None => self.refresh_usertoken(&id, None).await?,
        };
        let state = self.get_cachestate(Some(account_id)).await;

        let online_at_init = if !matches!(state, CacheState::Online) {
            // Attempt a cache online.
            self.test_connection().await
        } else {
            true
        };

        let maybe_err = if online_at_init {
            let online_result = {
                let mut hsm_lock = self.hsm.lock().await;
                let mut dbtxn = self.db.write().await;

                self.client
                    .unix_user_online_auth_init(
                        account_id,
                        token.as_ref(),
                        service,
                        no_hello_pin,
                        force_reauth,
                        gdm_browser,
                        &mut dbtxn,
                        hsm_lock.deref_mut(),
                        &self.machine_key,
                        &shutdown_rx,
                    )
                    .await
            };

            match online_result {
                Ok(res) => Ok(res),
                Err(e) => {
                    if force_reauth {
                        // force_reauth requires online auth, do not fall back
                        // to offline, as that cannot satisfy Entra sign-in
                        // frequency policy.
                        Err(e)
                    } else {
                        // Check if the failure is because we went offline
                        match self.get_cachestate(Some(account_id)).await {
                            CacheState::Offline | CacheState::OfflineNextCheck(_) => {
                                // Attempt to proceed offline
                                let mut dbtxn = self.db.write().await;
                                self.client
                                    .unix_user_offline_auth_init(
                                        account_id,
                                        token.as_ref(),
                                        service,
                                        no_hello_pin,
                                        &mut dbtxn,
                                    )
                                    .await
                            }
                            _ => Err(e),
                        }
                    }
                }
            }
        } else if force_reauth {
            // force_reauth requires online connectivity, so refuse to proceed
            // offline since cached auth cannot satisfy Entra sign-in frequency.
            return Ok((
                AuthSession::Denied,
                PamAuthResponse::InitDenied {
                    msg: "Re-authentication requires network connectivity.".to_string(),
                },
            ));
        } else {
            let mut dbtxn = self.db.write().await;

            // Can the auth proceed offline?
            self.client
                .unix_user_offline_auth_init(
                    account_id,
                    token.as_ref(),
                    service,
                    no_hello_pin,
                    &mut dbtxn,
                )
                .await
        };

        match maybe_err {
            Ok((next_req, cred_handler)) => {
                let auth_session = AuthSession::InProgress {
                    account_id: account_id.to_string(),
                    service: service.to_string(),
                    id,
                    token: token.map(Box::new),
                    pending_password: None,
                    cache_generation,
                    identity_staged: false,
                    online_at_init,
                    cred_handler,
                    shutdown_rx,
                    no_hello_pin,
                    force_reauth,
                };

                // Now identify what credentials are needed next. The auth session tells
                // us this.

                Ok((auth_session, next_req.into()))
            }
            Err(IdpError::NotFound { what, where_ }) => Ok((
                AuthSession::Denied,
                PamAuthResponse::InitDenied {
                    msg: format!("NotFound: {} in {}", what, where_),
                },
            )),
            Err(e) => {
                error!("{:?}", e);
                Err(ResolverError)
            }
        }
    }

    pub async fn pam_account_authenticate_step(
        &self,
        auth_session: &mut AuthSession,
        pam_next_req: PamAuthRequest,
    ) -> ResolverResult<PamAuthResponse> {
        let state = match auth_session {
            AuthSession::InProgress {
                account_id,
                service: _,
                id: _,
                token: _,
                pending_password: _,
                cache_generation: _,
                identity_staged: _,
                online_at_init: _,
                cred_handler: _,
                shutdown_rx: _,
                no_hello_pin: _,
                force_reauth: _,
            } => self.get_cachestate(Some(account_id)).await,
            _ => self.get_cachestate(None).await,
        };

        let maybe_err = match (&mut *auth_session, state) {
            (
                &mut AuthSession::InProgress {
                    ref account_id,
                    ref service,
                    id: _,
                    token: Some(ref token),
                    ref mut pending_password,
                    ref mut cache_generation,
                    ref mut identity_staged,
                    online_at_init: true,
                    ref mut cred_handler,
                    ref shutdown_rx,
                    no_hello_pin,
                    force_reauth: _,
                },
                CacheState::Online,
            ) => {
                let mut hsm_lock = self.hsm.lock().await;
                let mut dbtxn = self.db.write().await;

                let maybe_cache_action = self
                    .client
                    .unix_user_online_auth_step(
                        account_id,
                        token,
                        service,
                        no_hello_pin,
                        cred_handler,
                        pam_next_req,
                        &mut dbtxn,
                        hsm_lock.deref_mut(),
                        &self.machine_key,
                        shutdown_rx,
                    )
                    .await;

                // Order accepted credentials before releasing the provider locks.
                // A password staged for PIN setup retains this generation, so
                // completing an older session cannot restore a revoked verifier.
                let observation = self.password_generation.fetch_add(1, Ordering::Relaxed);
                // Local PIN/TOTP setup may take several steps and retries. None
                // of them re-authenticates the staged remote identity or password.
                let generation = if *identity_staged {
                    *cache_generation
                } else {
                    observation
                };
                if matches!(
                    &maybe_cache_action,
                    Ok((
                        AuthResult::Success { .. }
                            | AuthResult::Next(
                                AuthRequest::SetupPin { .. } | AuthRequest::HelloTOTP { .. }
                            ),
                        _
                    ))
                ) {
                    *cache_generation = generation;
                }
                if matches!(
                    &maybe_cache_action,
                    Ok((
                        AuthResult::Next(
                            AuthRequest::SetupPin { .. } | AuthRequest::HelloTOTP { .. }
                        ),
                        _
                    ))
                ) {
                    *identity_staged = true;
                }
                drop(hsm_lock);
                dbtxn.commit().map_err(|_| ())?;

                match maybe_cache_action {
                    Ok((res, AuthCacheAction::None)) => Ok(res),
                    Ok((
                        AuthResult::Success { token },
                        AuthCacheAction::PasswordHashUpdate { cred },
                    )) => {
                        *pending_password = Some((generation, Zeroizing::new(cred)));
                        Ok(AuthResult::Success { token })
                    }
                    Ok((
                        next @ AuthResult::Next(AuthRequest::SetupPin { .. }),
                        AuthCacheAction::PasswordHashUpdate { cred },
                    )) => {
                        // Wait until the PIN setup completes before caching credentials.
                        *pending_password = Some((generation, Zeroizing::new(cred)));
                        Ok(next)
                    }
                    // Password verifiers may only be persisted after the complete
                    // remote authentication flow succeeds. Other `Next` variants
                    // still represent an authentication step such as MFA.
                    Ok((_, AuthCacheAction::PasswordHashUpdate { .. })) => {
                        error!("provider gave back illogical password hash update with a nonsuccess condition");
                        Err(IdpError::BadRequest)
                    }
                    Err(e) => Err(e),
                }
            }
            /*
            (
                &mut AuthSession::InProgress {
                    account_id: _,
                    id: _,
                    token: _,
                    online_at_init: true,
                    cred_handler: _,
                },
                _,
            ) => {
                // Fail, we went offline.
                error!("Unable to proceed with authentication, resolver has gone offline");
                Err(IdpError::Transport)
            }
            */
            (
                &mut AuthSession::InProgress {
                    ref account_id,
                    service: _,
                    id: _,
                    token: Some(ref token),
                    pending_password: _,
                    cache_generation: _,
                    identity_staged: _,
                    online_at_init,
                    ref mut cred_handler,
                    // Only need in online auth.
                    shutdown_rx: _,
                    no_hello_pin: _,
                    force_reauth,
                },
                _,
            ) => {
                // force_reauth requires online auth, refuse offline fallback.
                if force_reauth {
                    return Ok(PamAuthResponse::Denied(
                        "Re-authentication requires network connectivity.".to_string(),
                    ));
                }

                // We are offline, continue. Remember, authsession should have
                // *everything you need* to proceed here!
                //
                // Rather than calling client, should this actually be self
                // contained to the resolver so that it has generic offline-paths
                // that are possible?
                match (&cred_handler, &pam_next_req) {
                    (AuthCredHandler::InteractionCode(..), _) => {
                        // A partially completed native flow must finish online.
                        // This guard must precede the cached Password arm.
                        return Err(ResolverError);
                    }
                    (AuthCredHandler::OidcPinTotp { .. }, PamAuthRequest::Password { .. }) => {
                        // A pending native PIN second factor cannot be replaced
                        // by a cached password when connectivity changes.
                        return Err(ResolverError);
                    }
                    (AuthCredHandler::EntraBrowser(_) | AuthCredHandler::OidcBrowser(_), _)
                    | (_, PamAuthRequest::BrowserSignIn(_) | PamAuthRequest::BrowserUnavailable) => {
                        return Err(ResolverError);
                    }
                    (
                        AuthCredHandler::ReauthPassword { .. }
                        | AuthCredHandler::ReauthChangePassword { .. },
                        _,
                    ) => {
                        // Password-based Hello reauthentication must complete online so
                        // that the provider can enforce the remaining MFA requirements.
                        return Err(ResolverError);
                    }
                    (AuthCredHandler::MFA { .. }, _) => {
                        // A pending MFA flow must complete online.
                        return Err(ResolverError);
                    }
                    (_, PamAuthRequest::Password { cred }) => {
                        match self.check_cache_userpassword(token.uuid, cred).await {
                            Ok(true) => Ok(AuthResult::Success {
                                token: *token.clone(),
                            }),
                            Ok(false) => Ok(AuthResult::Denied("Offline auth failed".to_string())),
                            Err(_) => {
                                // We had a genuine backend error of some description.
                                return Err(ResolverError);
                            }
                        }
                    }
                    (AuthCredHandler::SetupPin { .. }, _) => {
                        // AuthCredHandler::SetupPin is invalid for offline auth
                        return Err(ResolverError);
                    }
                    (AuthCredHandler::ChangePassword { .. }, _) => {
                        // AuthCredHandler::ChangePassword is invalid for offline auth
                        return Err(ResolverError);
                    }
                    (_, PamAuthRequest::Pin { .. }) | (_, PamAuthRequest::HelloTOTP { .. }) => {
                        // The Pin acts as a single device password, and can be
                        // used to unlock the TPM to validate the authentication.
                        let mut hsm_lock = self.hsm.lock().await;
                        let mut dbtxn = self.db.write().await;

                        let auth_result = self
                            .client
                            .unix_user_offline_auth_step(
                                account_id,
                                token,
                                cred_handler,
                                pam_next_req,
                                &mut dbtxn,
                                hsm_lock.deref_mut(),
                                &self.machine_key,
                                online_at_init,
                            )
                            .await;

                        drop(hsm_lock);
                        dbtxn.commit().map_err(|_| ())?;

                        auth_result
                    }
                    (AuthCredHandler::HelloTOTP { .. }, _) => {
                        // AuthCredHandler::HelloTOTP with anything other than HelloTOTP is invalid
                        return Err(ResolverError);
                    }
                    (AuthCredHandler::OidcPinTotp { .. }, _) => {
                        return Err(ResolverError);
                    }
                    (AuthCredHandler::GdmBrowserPin, _) => return Err(ResolverError),
                    (AuthCredHandler::None, PamAuthRequest::Input { .. }) => {
                        // AuthCredHandler::None is invalid with Input
                        return Err(ResolverError);
                    }
                    (AuthCredHandler::None, PamAuthRequest::MFAPoll { .. }) => {
                        // AuthCredHandler::None is invalid with MFAPoll
                        return Err(ResolverError);
                    }
                    (AuthCredHandler::None, PamAuthRequest::SetupPin { .. }) => {
                        // AuthCredHandler::None is invalid with SetupPin
                        return Err(ResolverError);
                    }
                    (AuthCredHandler::None, PamAuthRequest::Fido { .. }) => {
                        // AuthCredHandler::None is invalid with Fido
                        return Err(ResolverError);
                    }
                    (AuthCredHandler::None, PamAuthRequest::FidoUnavailable) => {
                        return Err(ResolverError);
                    }
                    (_, PamAuthRequest::WebAuthn { .. } | PamAuthRequest::WebAuthnUnavailable) => {
                        return Err(ResolverError);
                    }
                    (AuthCredHandler::PasswordFirst { .. }, _) => {
                        // AuthCredHandler::PasswordFirst with anything other than
                        // PamAuthRequest::Password is invalid.
                        return Err(ResolverError);
                    }
                }
            }
            (&mut AuthSession::InProgress { token: None, .. }, state) => {
                // Can't do much with online/offline auth when there is no token ...
                match state {
                    CacheState::Online => {
                        warn!("Unable to proceed with online auth, no token available");
                    }
                    CacheState::Offline | CacheState::OfflineNextCheck(_) => {
                        warn!("Unable to proceed with offline auth, no token available");
                    }
                }
                Err(IdpError::NotFound {
                    what: "token".to_string(),
                    where_: "AuthSession".to_string(),
                })
            }
            (&mut AuthSession::Success(_), _) | (&mut AuthSession::Denied, _) => {
                Err(IdpError::BadRequest)
            }
        };

        match maybe_err {
            // What did the provider direct us to do next?
            Ok(AuthResult::Success { mut token }) => {
                if self
                    .check_nxset(Some(&token.name), Some(token.gidnumber))
                    .await
                {
                    // Refuse to release the token, it's in the denied set.
                    self.delete_cache_usertoken(token.uuid).await?;
                    *auth_session = AuthSession::Denied;

                    Ok(PamAuthResponse::Unknown)
                } else {
                    trace!("provider authentication success.");
                    let (generation, pending_password) = match &*auth_session {
                        AuthSession::InProgress {
                            cache_generation,
                            pending_password,
                            ..
                        } => (
                            pending_password
                                .as_ref()
                                .map_or(*cache_generation, |(generation, _)| *generation),
                            pending_password.as_ref().map(|(_, cred)| cred.as_str()),
                        ),
                        _ => return Err(ResolverError),
                    };
                    let result = self
                        .set_cache_usertoken_guarded(&mut token, generation, pending_password)
                        .await?;
                    let denial = match result {
                        CacheUpdateResult::UidConflict => {
                            Some("Account UID belongs to another identity.")
                        }
                        CacheUpdateResult::PrimaryGidConflict => {
                            Some("Account primary GID belongs to a local or reserved group.")
                        }
                        // Success(name) would let the old session sign in as the
                        // replacement identity even if no cache write occurred.
                        CacheUpdateResult::IdentityChanged => {
                            Some("Account identity changed during authentication; sign in again.")
                        }
                        CacheUpdateResult::Updated | CacheUpdateResult::Superseded => None,
                    };
                    if let Some(message) = denial {
                        *auth_session = AuthSession::Denied;
                        return Ok(PamAuthResponse::Denied(message.to_string()));
                    }
                    *auth_session = AuthSession::Success(token.spn);

                    Ok(PamAuthResponse::Success)
                }
            }
            Ok(AuthResult::Denied(msg)) => {
                *auth_session = AuthSession::Denied;
                Ok(PamAuthResponse::Denied(msg))
            }
            Ok(AuthResult::Next(req)) => Ok(req.into()),
            Err(IdpError::NotFound { what, where_ }) => Ok(PamAuthResponse::InitDenied {
                msg: format!("NotFound: {} in {}", what, where_),
            }),
            Err(e) => {
                error!("{:?}", e);
                Err(ResolverError)
            }
        }
    }

    /// One-shot PIN-based unseal. Every invocation validates the PIN and
    /// restores valid cached SSO material through a dedicated provider path.
    /// An expired Entra PRT is renewed with the Hello key when the provider is
    /// online. A cached user record is refreshed online only when cache_timeout
    /// has elapsed.
    pub async fn pam_try_unseal(&self, account_id: &str, cred: &str) -> ResolverResult<bool> {
        let id = Id::Name(account_id.to_string());
        let (expired, token) = self.get_cached_usertoken(&id).await?;
        let Some(token) = token else {
            debug!("pam_try_unseal: no cached user token");
            return Ok(false);
        };

        let state = self.get_cachestate(Some(account_id)).await;
        let online_at_init = self.test_connection_for_state(state).await;

        let mut hsm_lock = self.hsm.lock().await;
        let mut dbtxn = self.db.write().await;
        let unseal_result = self
            .client
            .unix_user_try_unseal(
                account_id,
                cred,
                &mut dbtxn,
                hsm_lock.deref_mut(),
                &self.machine_key,
                online_at_init,
            )
            .await;

        drop(hsm_lock);
        dbtxn.commit().map_err(|_| ())?;

        match unseal_result {
            Ok(true) => {
                if expired && online_at_init {
                    // This consumes the PRT restored above. Provider failures
                    // fall back to the cached user without extending its
                    // cache_timeout, so a later invocation can retry.
                    if self.refresh_usertoken(&id, Some(token)).await.is_err() {
                        debug!("pam_try_unseal: timed online refresh failed");
                    }
                }
                Ok(true)
            }
            Ok(false) => {
                debug!("pam_try_unseal: PIN auth denied");
                Ok(false)
            }
            Err(e) => {
                debug!("pam_try_unseal: local unseal failed: {:?}", e);
                Ok(false)
            }
        }
    }

    pub async fn pam_account_beginsession(
        &self,
        account_id: &str,
    ) -> ResolverResult<Option<HomeDirectoryInfo>> {
        let token = self.get_usertoken(Id::Name(account_id.to_string())).await?;
        Ok(token.as_ref().map(|tok| HomeDirectoryInfo {
            uid: tok.gidnumber,
            gid: tok.real_gidnumber.unwrap_or(tok.gidnumber),
            name: self.token_homedirectory_attr(tok),
            aliases: self
                .token_homedirectory_alias(tok)
                .map(|s| vec![s])
                .unwrap_or_default(),
        }))
    }

    pub async fn test_connection(&self) -> bool {
        let state = self.get_cachestate(None).await;
        self.test_connection_for_state(state).await
    }

    async fn test_connection_for_state(&self, state: CacheState) -> bool {
        match state {
            CacheState::Offline => {
                trace!("Offline -> no change");
                false
            }
            CacheState::OfflineNextCheck(time) => {
                let now = SystemTime::now();
                if now < time {
                    trace!(?time, "Offline -> next check not due");
                    return false;
                }

                let mut hsm_lock = self.hsm.lock().await;

                let res = self.client.check_online(hsm_lock.deref_mut(), now).await;

                drop(hsm_lock);

                res
            }
            CacheState::Online => {
                trace!("Online, no change");
                true
            }
        }
    }
}
