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
use crate::config::{split_username, HimmelblauConfig};
use crate::db::KeyStoreTxn;
use crate::idprovider::himmelblau::HimmelblauProvider;
use crate::idprovider::interface::{
    tpm, AuthCacheAction, AuthCredHandler, AuthRequest, AuthResult, CacheState, GroupToken, Id,
    IdProvider, IdpError, UserToken, UserTokenState,
};
use crate::idprovider::oidc_router::OidcRouter;
use crate::unix_proto::PamAuthRequest;
use ::himmelblau::auth::UserToken as UnixUserToken;
use ::himmelblau::graph::Graph;
use ::himmelblau::BrokerClientApplication;
use anyhow::{anyhow, Result};
use async_trait::async_trait;
use idmap::Idmap;
use libkrimes::proto::KerberosCredentials;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::sync::{broadcast, Mutex};

pub(crate) mod common;
pub mod himmelblau;
pub(crate) mod oidc_router;
pub mod okta;
pub mod openidconnect;

pub mod interface;

#[allow(clippy::large_enum_variant)]
enum Providers {
    Oidc(OidcRouter),
    Himmelblau(HimmelblauProvider),
}

pub struct IdProviderProxy {
    config: Arc<Mutex<HimmelblauConfig>>,
    providers: Arc<HashMap<String, Providers>>,
}

impl IdProviderProxy {
    pub async fn new<D: KeyStoreTxn + Send>(
        config_filename: &str,
        keystore: &mut D,
    ) -> Result<Self> {
        let config = match HimmelblauConfig::new(Some(config_filename)) {
            Ok(config) => Arc::new(Mutex::new(config)),
            Err(e) => return Err(anyhow!("{}", e)),
        };
        let idmap = match Idmap::new() {
            Ok(idmap) => Arc::new(Mutex::new(idmap)),
            Err(e) => return Err(anyhow!("{:?}", e)),
        };

        let mut providers = HashMap::new();
        let domains = config.lock().await.get_configured_entra_domains();
        let oidc_issuer_url = config.lock().await.get_oidc_issuer_url();
        if oidc_issuer_url.is_some() {
            if !domains.is_empty() {
                warn!("Both OIDC and Entra ID domains are configured, the domains are ignored");
            }
            let provider = OidcRouter::new(&config, "oidc", &idmap)
                .await
                .map_err(|e| {
                    error!("Failed initializing OIDC provider: {:?}", e);
                    anyhow!("{:?}", e)
                })?;
            providers.insert("oidc".to_string(), Providers::Oidc(provider));
        } else {
            for domain in domains {
                debug!("Adding provider for domain {}", domain);
                let (authority_host, tenant_id, graph_url, odc_provider, app_id, ip_versions) = {
                    let cfg = config.lock().await;
                    (
                        cfg.get_authority_host(&domain),
                        cfg.get_tenant_id(&domain),
                        cfg.get_graph_url(&domain),
                        cfg.get_odc_provider(&domain),
                        cfg.get_app_id(&domain),
                        cfg.get_ip_versions(),
                    )
                };
                let request_timeout = config.lock().await.get_request_timeout();
                let graph = match Graph::new(
                    &odc_provider,
                    &domain,
                    Some(&authority_host),
                    tenant_id.as_deref(),
                    graph_url.as_deref(),
                    Duration::from_secs(request_timeout),
                    &ip_versions,
                )
                .await
                {
                    Ok(graph) => graph,
                    Err(e) => {
                        error!("Failed initializing provider for {}: {:?}", domain, e);
                        continue;
                    }
                };
                let app = BrokerClientApplication::new(
                    None,
                    app_id.as_deref(),
                    None,
                    None,
                    Duration::from_secs(request_timeout),
                    &ip_versions,
                )
                .map_err(|e| {
                    error!("Failed initializing provider: {:?}", e);
                    anyhow!("{:?}", e)
                })?;
                let provider = HimmelblauProvider::new(app, &config, &domain, graph, &idmap)
                    .map_err(|e| {
                        error!("Failed to initialize the provider: {:?}", e);
                        anyhow!("Failed to initialize the provider")
                    })?;
                {
                    // A client write lock is required here.
                    let mut client = provider.client().lock().await;
                    if let Ok(transport_key) =
                        provider.fetch_loadable_transport_key_from_keystore(keystore)
                    {
                        client.set_transport_key(transport_key);
                    }
                    if let Ok(cert_key) = provider.fetch_loadable_cert_key_from_keystore(keystore) {
                        client.set_cert_key(cert_key);
                    }
                }
                providers.insert(domain, Providers::Himmelblau(provider));
            }
        }
        if providers.is_empty() {
            return Err(anyhow!("No provider was configured!"));
        }

        let proxy = IdProviderProxy {
            config: config.clone(),
            providers: Arc::new(providers),
        };

        // Spawn periodic cookie clearing loop (Fixes bugs #591 and #491)
        // FIXME: The client should spawn its own cookie clearing task
        let providers_ref = proxy.providers.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(12 * 60 * 60)).await;
                for provider in providers_ref.values() {
                    if let Providers::Himmelblau(provider) = provider {
                        let app = provider.client().lock().await;
                        app.clear_cookies();
                    }
                }
            }
        });

        Ok(proxy)
    }
    async fn find_provider(&self, domain: Option<&str>) -> Result<&Providers, IdpError> {
        if let Some(provider) = self.providers.get("oidc") {
            return Ok(provider);
        }
        if let Some(domain) = domain {
            if let Some(provider) = self.providers.get(domain) {
                return Ok(provider);
            }
            let primary = self
                .config
                .lock()
                .await
                .get_primary_domain_from_alias(domain)
                .await;
            // NEVER introduce a new tenant here: Advisory GHSA-q746-m2wv-qh4v.
            if let Some(provider) = primary.and_then(|d| self.providers.get(&d)) {
                return Ok(provider);
            }
        }
        Err(IdpError::NotFound {
            what: format!("domain: {}", domain.unwrap_or("<empty>")),
            where_: "providers".to_string(),
        })
    }
}

fn upn_domain(account_id: &str) -> Option<&str> {
    split_username(account_id).map(|(_, domain)| domain)
}

fn account_domain<'a>(id: &'a Id, old_token: Option<&'a UserToken>) -> Option<&'a str> {
    match (old_token, id) {
        (Some(token), _) => upn_domain(token.spn.as_str()),
        (None, Id::Name(name)) => upn_domain(name),
        (None, Id::Gid(_)) => None,
    }
}

#[async_trait]
impl IdProvider for IdProviderProxy {
    async fn offline_break_glass(&self, ttl: Option<u64>) -> Result<(), IdpError> {
        for provider in self.providers.values() {
            match provider {
                Providers::Oidc(provider) => provider.offline_break_glass(ttl).await?,
                Providers::Himmelblau(provider) => provider.offline_break_glass(ttl).await?,
            }
        }
        Ok(())
    }

    async fn check_online(&self, tpm: &mut tpm::provider::BoxedDynTpm, now: SystemTime) -> bool {
        for provider in self.providers.values() {
            let online = match provider {
                Providers::Oidc(provider) => provider.check_online(tpm, now).await,
                Providers::Himmelblau(provider) => provider.check_online(tpm, now).await,
            };
            if !online {
                return false;
            }
        }
        true
    }

    async fn probe_online(&self, account_id: Option<&str>, now: SystemTime) -> bool {
        let providers = match account_id {
            Some(id) => match self.find_provider(upn_domain(id)).await {
                Ok(provider) => vec![provider],
                Err(_) => return false,
            },
            None => self.providers.values().collect(),
        };
        for provider in providers {
            let online = match provider {
                Providers::Oidc(provider) => provider.probe_online(account_id, now).await,
                Providers::Himmelblau(provider) => provider.probe_online(account_id, now).await,
            };
            if !online {
                return false;
            }
        }
        true
    }

    async fn unix_user_access<D: KeyStoreTxn + Send>(
        &self,
        id: &Id,
        scopes: Vec<String>,
        old_token: Option<&UserToken>,
        client_id: Option<String>,
        redirect_uri: Option<String>,
        req_cnf: Option<String>,
        keystore: &mut D,
        tpm: &mut tpm::provider::BoxedDynTpm,
        machine_key: &tpm::structures::StorageKey,
    ) -> Result<UnixUserToken, IdpError> {
        let domain = account_domain(id, old_token);
        let provider = self.find_provider(domain).await?;
        match provider {
            Providers::Oidc(provider) => {
                provider
                    .unix_user_access(
                        id,
                        scopes,
                        old_token,
                        client_id,
                        redirect_uri,
                        req_cnf,
                        keystore,
                        tpm,
                        machine_key,
                    )
                    .await
            }
            Providers::Himmelblau(provider) => {
                provider
                    .unix_user_access(
                        id,
                        scopes,
                        old_token,
                        client_id,
                        redirect_uri,
                        req_cnf,
                        keystore,
                        tpm,
                        machine_key,
                    )
                    .await
            }
        }
    }

    async fn unix_user_tgts<D: KeyStoreTxn + Send>(
        &self,
        id: &Id,
        old_token: Option<&UserToken>,
        keystore: &mut D,
        tpm: &mut tpm::provider::BoxedDynTpm,
        machine_key: &tpm::structures::StorageKey,
    ) -> (
        Option<Box<KerberosCredentials>>,
        Option<Box<KerberosCredentials>>,
        Option<String>,
        Option<String>,
    ) {
        let domain = account_domain(id, old_token);
        let Ok(provider) = self.find_provider(domain).await else {
            return (None, None, None, None);
        };
        match provider {
            Providers::Oidc(provider) => {
                provider
                    .unix_user_tgts(id, old_token, keystore, tpm, machine_key)
                    .await
            }
            Providers::Himmelblau(provider) => {
                provider
                    .unix_user_tgts(id, old_token, keystore, tpm, machine_key)
                    .await
            }
        }
    }

    async fn unix_user_prt_cookie<D: KeyStoreTxn + Send>(
        &self,
        id: &Id,
        old_token: Option<&UserToken>,
        sso_nonce: Option<&str>,
        keystore: &mut D,
        tpm: &mut tpm::provider::BoxedDynTpm,
        machine_key: &tpm::structures::StorageKey,
    ) -> Result<String, IdpError> {
        let domain = account_domain(id, old_token);
        let provider = self.find_provider(domain).await?;
        match provider {
            Providers::Oidc(provider) => {
                provider
                    .unix_user_prt_cookie(id, old_token, sso_nonce, keystore, tpm, machine_key)
                    .await
            }
            Providers::Himmelblau(provider) => {
                provider
                    .unix_user_prt_cookie(id, old_token, sso_nonce, keystore, tpm, machine_key)
                    .await
            }
        }
    }

    async fn change_auth_token<D: KeyStoreTxn + Send>(
        &self,
        account_id: &str,
        token: &UnixUserToken,
        new_tok: &str,
        keystore: &mut D,
        tpm: &mut tpm::provider::BoxedDynTpm,
        machine_key: &tpm::structures::StorageKey,
    ) -> Result<bool, IdpError> {
        let domain = upn_domain(account_id);
        let provider = self.find_provider(domain).await?;
        match provider {
            Providers::Oidc(provider) => {
                provider
                    .change_auth_token(account_id, token, new_tok, keystore, tpm, machine_key)
                    .await
            }
            Providers::Himmelblau(provider) => {
                provider
                    .change_auth_token(account_id, token, new_tok, keystore, tpm, machine_key)
                    .await
            }
        }
    }

    async fn unix_user_get<D: KeyStoreTxn + Send>(
        &self,
        id: &Id,
        old_token: Option<&UserToken>,
        keystore: &mut D,
        tpm: &mut tpm::provider::BoxedDynTpm,
        machine_key: &tpm::structures::StorageKey,
    ) -> Result<UserTokenState, IdpError> {
        /* AAD doesn't permit user listing (must use cache entries from auth) */
        let domain = account_domain(id, old_token);
        let provider = self.find_provider(domain).await?;
        match provider {
            Providers::Oidc(provider) => {
                provider
                    .unix_user_get(id, old_token, keystore, tpm, machine_key)
                    .await
            }
            Providers::Himmelblau(provider) => {
                provider
                    .unix_user_get(id, old_token, keystore, tpm, machine_key)
                    .await
            }
        }
    }

    async fn unix_user_online_auth_init<D: KeyStoreTxn + Send>(
        &self,
        account_id: &str,
        token: Option<&UserToken>,
        service: &str,
        no_hello_pin: bool,
        force_reauth: bool,
        gdm_browser: bool,
        keystore: &mut D,
        tpm: &mut tpm::provider::BoxedDynTpm,
        machine_key: &tpm::structures::StorageKey,
        shutdown_rx: &broadcast::Receiver<()>,
    ) -> Result<(AuthRequest, AuthCredHandler), IdpError> {
        let domain = upn_domain(account_id);
        let provider = self.find_provider(domain).await?;
        match provider {
            Providers::Oidc(provider) => {
                provider
                    .unix_user_online_auth_init(
                        account_id,
                        token,
                        service,
                        no_hello_pin,
                        force_reauth,
                        gdm_browser,
                        keystore,
                        tpm,
                        machine_key,
                        shutdown_rx,
                    )
                    .await
            }
            Providers::Himmelblau(provider) => {
                provider
                    .unix_user_online_auth_init(
                        account_id,
                        token,
                        service,
                        no_hello_pin,
                        force_reauth,
                        gdm_browser,
                        keystore,
                        tpm,
                        machine_key,
                        shutdown_rx,
                    )
                    .await
            }
        }
    }

    async fn unix_user_online_auth_step<D: KeyStoreTxn + Send>(
        &self,
        account_id: &str,
        old_token: &UserToken,
        service: &str,
        no_hello_pin: bool,
        cred_handler: &mut AuthCredHandler,
        pam_next_req: PamAuthRequest,
        keystore: &mut D,
        tpm: &mut tpm::provider::BoxedDynTpm,
        machine_key: &tpm::structures::StorageKey,
        shutdown_rx: &broadcast::Receiver<()>,
    ) -> Result<(AuthResult, AuthCacheAction), IdpError> {
        let domain = upn_domain(account_id);
        let provider = self.find_provider(domain).await?;
        match provider {
            Providers::Oidc(provider) => {
                provider
                    .unix_user_online_auth_step(
                        account_id,
                        old_token,
                        service,
                        no_hello_pin,
                        cred_handler,
                        pam_next_req,
                        keystore,
                        tpm,
                        machine_key,
                        shutdown_rx,
                    )
                    .await
            }
            Providers::Himmelblau(provider) => {
                provider
                    .unix_user_online_auth_step(
                        account_id,
                        old_token,
                        service,
                        no_hello_pin,
                        cred_handler,
                        pam_next_req,
                        keystore,
                        tpm,
                        machine_key,
                        shutdown_rx,
                    )
                    .await
            }
        }
    }

    async fn unix_user_offline_auth_init<D: KeyStoreTxn + Send>(
        &self,
        account_id: &str,
        token: Option<&UserToken>,
        service: &str,
        no_hello_pin: bool,
        keystore: &mut D,
    ) -> Result<(AuthRequest, AuthCredHandler), IdpError> {
        let domain = upn_domain(account_id);
        let provider = self.find_provider(domain).await?;
        match provider {
            Providers::Oidc(provider) => {
                provider
                    .unix_user_offline_auth_init(account_id, token, service, no_hello_pin, keystore)
                    .await
            }
            Providers::Himmelblau(provider) => {
                provider
                    .unix_user_offline_auth_init(account_id, token, service, no_hello_pin, keystore)
                    .await
            }
        }
    }

    async fn unix_user_offline_auth_step<D: KeyStoreTxn + Send>(
        &self,
        account_id: &str,
        token: &UserToken,
        cred_handler: &mut AuthCredHandler,
        pam_next_req: PamAuthRequest,
        keystore: &mut D,
        tpm: &mut tpm::provider::BoxedDynTpm,
        machine_key: &tpm::structures::StorageKey,
        online_at_init: bool,
    ) -> Result<AuthResult, IdpError> {
        let domain = upn_domain(account_id);
        let provider = self.find_provider(domain).await?;
        match provider {
            Providers::Oidc(provider) => {
                provider
                    .unix_user_offline_auth_step(
                        account_id,
                        token,
                        cred_handler,
                        pam_next_req,
                        keystore,
                        tpm,
                        machine_key,
                        online_at_init,
                    )
                    .await
            }
            Providers::Himmelblau(provider) => {
                provider
                    .unix_user_offline_auth_step(
                        account_id,
                        token,
                        cred_handler,
                        pam_next_req,
                        keystore,
                        tpm,
                        machine_key,
                        online_at_init,
                    )
                    .await
            }
        }
    }

    async fn unix_user_try_unseal<D: KeyStoreTxn + Send>(
        &self,
        account_id: &str,
        cred: &str,
        keystore: &mut D,
        tpm: &mut tpm::provider::BoxedDynTpm,
        machine_key: &tpm::structures::StorageKey,
        online: bool,
    ) -> Result<bool, IdpError> {
        let domain = upn_domain(account_id);
        let provider = self.find_provider(domain).await?;
        match provider {
            Providers::Oidc(provider) => {
                provider
                    .unix_user_try_unseal(account_id, cred, keystore, tpm, machine_key, online)
                    .await
            }
            Providers::Himmelblau(provider) => {
                provider
                    .unix_user_try_unseal(account_id, cred, keystore, tpm, machine_key, online)
                    .await
            }
        }
    }

    async fn unix_group_get(
        &self,
        _id: &Id,
        _tpm: &mut tpm::provider::BoxedDynTpm,
    ) -> Result<GroupToken, IdpError> {
        /* AAD doesn't permit group listing (must use cache entries from auth) */
        debug!("Group fetching not supported");
        Err(IdpError::BadRequest)
    }

    async fn get_cachestate(&self, account_id: Option<&str>) -> CacheState {
        let providers = match account_id {
            Some(id) => match self.find_provider(upn_domain(id)).await {
                Ok(provider) => vec![provider],
                Err(_) => return CacheState::Offline,
            },
            None => self.providers.values().collect(),
        };
        for provider in providers {
            let state = match provider {
                Providers::Oidc(provider) => provider.get_cachestate(account_id).await,
                Providers::Himmelblau(provider) => provider.get_cachestate(account_id).await,
            };
            if !matches!(state, CacheState::Online) {
                return state;
            }
        }
        CacheState::Online
    }

    async fn export_broker_prts(&self) -> Result<Vec<u8>, serde_json::Error> {
        let mut all: HashMap<String, Vec<u8>> = HashMap::new();
        for (domain, provider) in self.providers.iter() {
            if let Providers::Himmelblau(provider) = provider {
                all.insert(domain.clone(), provider.export_broker_prts().await?);
            }
        }
        serde_json::to_vec(&all)
    }

    async fn import_broker_prts(&self, data: &[u8]) -> Result<(), serde_json::Error> {
        let all: HashMap<String, Vec<u8>> = serde_json::from_slice(data)?;
        for (domain, blob) in &all {
            if let Some(Providers::Himmelblau(provider)) = self.providers.get(domain) {
                if let Err(e) = provider.import_broker_prts(blob).await {
                    tracing::warn!("Failed to import PRTs for domain {}: {:?}", domain, e);
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)] // Fixture failures should fail the test immediately.
mod tests {
    use super::*;
    use crate::db::Cache;

    async fn proxy(global: &str) -> IdProviderProxy {
        let path =
            std::env::temp_dir().join(format!("himmelblau-providers-{}", uuid::Uuid::new_v4()));
        std::fs::write(
            &path,
            format!(
                r#"
[global]
{global}
request_timeout = 1
[example.com]
tenant_id = 11111111-1111-1111-1111-111111111111
authority_host = login.microsoftonline.com
graph_url = https://graph.microsoft.com
idmap_range = 5000000-5999999
domain_aliases = alias.example.com
[example.org]
tenant_id = 22222222-2222-2222-2222-222222222222
authority_host = login.microsoftonline.com
graph_url = https://graph.microsoft.com
idmap_range = 6000000-6999999
domain_aliases = alias.example.org
[offline_breakglass]
enabled = true
"#
            ),
        )
        .unwrap();
        let db = crate::db::Db::new("").unwrap();
        let mut txn = db.write().await;
        let result = IdProviderProxy::new(path.to_str().unwrap(), &mut txn).await;
        std::fs::remove_file(path).unwrap();
        result.unwrap()
    }

    #[tokio::test]
    async fn configured_sections_and_aliases_select_their_own_entra_provider() {
        let proxy = proxy("domain = example.com").await;
        assert_eq!(proxy.providers.len(), 2);
        for (domain, expected) in [
            ("example.com", "example.com"),
            ("example.org", "example.org"),
            ("ALIAS.EXAMPLE.COM", "example.com"),
            ("alias.example.org", "example.org"),
        ] {
            match proxy.find_provider(Some(domain)).await.unwrap() {
                Providers::Himmelblau(provider) => assert_eq!(provider.domain(), expected),
                Providers::Oidc(_) => panic!("expected Entra provider"),
            }
        }
        assert!(proxy.find_provider(None).await.is_err());
        // A recognized config alias must never create an uninitialized provider.
        proxy
            .config
            .lock()
            .await
            .set("unconfigured.example", "domain_aliases", "unknown.example");
        assert!(proxy.find_provider(Some("unknown.example")).await.is_err());
        assert_eq!(proxy.providers.len(), 2);
    }

    #[tokio::test]
    async fn legacy_domain_lists_still_initialize_both_providers() {
        for global in [
            "domain = example.com,example.org",
            "domains = example.com,example.org",
        ] {
            let proxy = proxy(global).await;
            assert!(proxy.providers.contains_key("example.com"));
            assert!(proxy.providers.contains_key("example.org"));
        }
    }

    #[tokio::test]
    async fn oidc_remains_one_provider_regardless_of_entra_sections_or_account_suffix() {
        let proxy = proxy(
            "domain = example.com\noidc_issuer_url = https://127.0.0.1:9\napp_id = test-client",
        )
        .await;
        assert_eq!(proxy.providers.len(), 1);
        for domain in [None, Some("example.com"), Some("unconfigured.example")] {
            assert!(matches!(
                proxy.find_provider(domain).await.unwrap(),
                Providers::Oidc(_)
            ));
        }
    }

    #[tokio::test]
    async fn break_glass_and_unscoped_state_cover_both_tenants() {
        let proxy = proxy("domain = example.com").await;
        let now = SystemTime::now();
        proxy.offline_break_glass(Some(3600)).await.unwrap();
        for account in [None, Some("alice@example.com"), Some("bob@example.org")] {
            assert!(matches!(proxy.get_cachestate(account).await,
                CacheState::OfflineNextCheck(deadline) if deadline >= now + Duration::from_secs(3600)));
            assert!(!proxy.probe_online(account, now).await);
        }
    }

    #[tokio::test]
    async fn broker_prts_round_trip_for_each_configured_tenant_only() {
        use tpm::structures::SealedData;
        let proxy = proxy("domain = example.com").await;
        let mut expected = HashMap::new();
        for (domain, byte) in [
            ("example.com", 1),
            ("example.org", 2),
            ("unknown.example", 3),
        ] {
            let prt = SealedData::SoftV1 {
                data: zeroize::Zeroizing::new(vec![byte]),
                tag: [byte; 16],
                iv: [byte; 16],
            };
            let entries = HashMap::from([(format!("alice@{domain}"), (prt, 123_u64))]);
            expected.insert(domain.to_string(), serde_json::to_vec(&entries).unwrap());
        }
        proxy
            .import_broker_prts(&serde_json::to_vec(&expected).unwrap())
            .await
            .unwrap();
        expected.remove("unknown.example");
        let exported: HashMap<String, Vec<u8>> =
            serde_json::from_slice(&proxy.export_broker_prts().await.unwrap()).unwrap();
        assert_eq!(exported.len(), 2);
        for (domain, blob) in exported {
            let actual: serde_json::Value = serde_json::from_slice(&blob).unwrap();
            let expected: serde_json::Value = serde_json::from_slice(&expected[&domain]).unwrap();
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn upn_domain_requires_a_single_at() {
        assert_eq!(upn_domain("alice@example.com"), Some("example.com"));
        assert_eq!(upn_domain("alice"), None);
        assert_eq!(upn_domain("alice@example.com@evil.com"), None);
    }

    #[test]
    fn account_domain_from_id() {
        let id = Id::Name("alice@example.com".to_string());
        assert_eq!(account_domain(&id, None), Some("example.com"));
        let id = Id::Name("alice".to_string());
        assert_eq!(account_domain(&id, None), None);
        assert_eq!(account_domain(&Id::Gid(1000), None), None);
    }
}
