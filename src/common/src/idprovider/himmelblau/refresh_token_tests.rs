#![allow(clippy::unwrap_used)]

use super::password_first_tests::{
    run_provider_test, token, token_error, Fixture, ACCOUNT, DOMAIN,
};
use super::test_client::{assert_public_refreshes_finished, script_public_refreshes, AuthStep};
use super::{is_refresh_token_rejected, CacheState};
use crate::db::KeyStoreTxn;
use crate::idprovider::common::{cache_refresh_token_with_loaded_hello_key, RefreshCacheEntry};
use crate::idprovider::interface::{AuthCredHandler, AuthResult, Id, IdProvider, UserTokenState};
use crate::unix_proto::PamAuthRequest;
use himmelblau::auth::LoadedMsHelloKey;
use himmelblau::error::MsalError;
use kanidm_hsm_crypto::{
    provider::{Tpm, TpmMsExtensions},
    structures::SealedData,
    PinValue,
};
use zeroize::Zeroizing;

const CACHED: &str = "cached-refresh-token";
const CONSUMER_TENANTS: [&str; 2] = [
    "9188040d-6c67-4c5b-b112-36a304b66dad",
    "9188040D-6C67-4C5B-B112-36A304B66DAD",
];
const PIN: &str = "482913";

fn offline() -> MsalError {
    MsalError::RequestFailed("test network failure".to_string())
}

impl Fixture {
    async fn with_cached_refresh_token() -> Self {
        let fixture = Self::new().await;
        *fixture.provider.state.lock().await = CacheState::Online;
        fixture.cache(CACHED).await;
        fixture
    }

    async fn cache(&self, refresh_token: &str) {
        let entry = RefreshCacheEntry::RefreshToken(refresh_token.to_string());
        self.provider.refresh_cache.add(ACCOUNT, &entry).await;
    }

    async fn cache_prt(&mut self) {
        let prt: SealedData = self
            .tpm
            .seal_data(&self.machine_key, Zeroizing::new(b"test-prt".to_vec()))
            .unwrap();
        let entry = RefreshCacheEntry::Prt(prt);
        self.provider.refresh_cache.add(ACCOUNT, &entry).await;
    }

    async fn cached(&self) -> Option<String> {
        match self.provider.refresh_cache.refresh_token(ACCOUNT).await {
            Ok(RefreshCacheEntry::RefreshToken(token)) => Some(token),
            Ok(RefreshCacheEntry::Prt(_)) => Some("prt".to_string()),
            Err(_) => None,
        }
    }

    async fn lookup(&mut self) -> Option<UserTokenState> {
        self.provider
            .unix_user_get(
                &Id::Name(ACCOUNT.to_string()),
                Some(&self.old_token),
                &mut self.keystore,
                &mut self.tpm,
                &self.machine_key,
            )
            .await
            .ok()
    }

    async fn lookup_uses_cached_user(&mut self) {
        assert!(matches!(
            self.lookup().await,
            Some(UserTokenState::UseCached)
        ));
    }

    async fn silent_token_fails(&mut self) {
        let result = self
            .provider
            .unix_user_access(
                &Id::Name(ACCOUNT.to_string()),
                vec!["https://example.com/.default".to_string()],
                Some(&self.old_token),
                None,
                None,
                None,
                &mut self.keystore,
                &mut self.tpm,
                &self.machine_key,
            )
            .await;
        assert!(result.is_err());
    }

    fn seal_with_pin(&mut self, refresh_token: &str) {
        let pin = PinValue::new(PIN).unwrap();
        let hello_key = self
            .tpm
            .ms_hello_key_create(&self.machine_key, &pin)
            .unwrap();
        let loaded =
            LoadedMsHelloKey::load(&hello_key, PIN, &mut self.tpm, &self.machine_key).unwrap();
        let key_tag = self.provider.fetch_hello_key_tag(ACCOUNT, false);
        self.keystore
            .insert_tagged_hsm_key(&key_tag, &hello_key)
            .unwrap();
        cache_refresh_token_with_loaded_hello_key(
            &mut self.keystore,
            &mut self.tpm,
            loaded.storage_key(),
            refresh_token,
            ACCOUNT,
            &self.provider.fetch_hello_refresh_token_key_tag(ACCOUNT),
        );
        assert!(self.has_sealed_token());
    }

    fn has_sealed_token(&mut self) -> bool {
        let tag = self.provider.fetch_hello_refresh_token_key_tag(ACCOUNT);
        let sealed: Option<SealedData> = self.keystore.get_tagged_hsm_key(&tag).unwrap();
        sealed.is_some()
    }

    async fn sign_in_with_pin(&mut self) {
        let request = PamAuthRequest::Pin {
            cred: PIN.to_string(),
        };
        let (result, _) = self.step(&mut AuthCredHandler::None, request).await;
        assert!(!matches!(result, AuthResult::Success { .. }));
    }

    async fn try_unseal(&mut self) {
        let unsealed = self
            .provider
            .unix_user_try_unseal(
                ACCOUNT,
                PIN,
                &mut self.keystore,
                &mut self.tpm,
                &self.machine_key,
                true,
            )
            .await;
        assert!(matches!(unsealed, Ok(true)));
    }

    async fn unlock_offline(&mut self) {
        let request = PamAuthRequest::Pin {
            cred: PIN.to_string(),
        };
        let result = self
            .provider
            .unix_user_offline_auth_step(
                ACCOUNT,
                &self.old_token,
                &mut AuthCredHandler::None,
                request,
                &mut self.keystore,
                &mut self.tpm,
                &self.machine_key,
                false,
            )
            .await;
        assert!(matches!(result, Ok(AuthResult::Success { .. })));
    }
}

#[test]
fn only_permanent_rejections_are_classified_as_rejected() {
    for codes in [vec![70000], vec![70008], vec![700082], vec![50173, 70000]] {
        assert!(is_refresh_token_rejected(&token_error(codes), false));
    }
    for codes in [
        vec![],
        vec![50076],
        vec![53003],
        vec![65001],
        vec![70043],
        vec![70044],
        vec![50196],
        vec![90055],
        vec![135011],
        vec![70000, 50076],
    ] {
        assert!(!is_refresh_token_rejected(&token_error(codes), false));
    }
    assert!(!is_refresh_token_rejected(&offline(), false));
    let unreadable = MsalError::InvalidJson("test".to_string());
    assert!(!is_refresh_token_rejected(&unreadable, false));

    assert!(!is_refresh_token_rejected(&token_error(vec![70000]), true));
    assert!(is_refresh_token_rejected(&token_error(vec![70008]), true));
}

#[test]
fn lookup_redeems_a_rejected_token_once() {
    run_provider_test(|| async {
        let mut fixture = Fixture::with_cached_refresh_token().await;
        fixture.cache_prt().await;
        fixture.provider.refresh_cache.remove_prt(ACCOUNT).await;
        script_public_refreshes(vec![(CACHED, Err(token_error(vec![70000])))]);

        fixture.lookup_uses_cached_user().await;
        assert_eq!(fixture.cached().await, None);
        fixture.lookup_uses_cached_user().await;
        assert_public_refreshes_finished();
    });
}

#[test]
fn lookup_drops_a_token_rejected_after_a_network_retry() {
    run_provider_test(|| async {
        let mut fixture = Fixture::with_cached_refresh_token().await;
        script_public_refreshes(vec![
            (CACHED, Err(offline())),
            (CACHED, Err(token_error(vec![70000]))),
        ]);

        fixture.lookup_uses_cached_user().await;
        assert_eq!(fixture.cached().await, None);
        assert_public_refreshes_finished();
    });
}

#[test]
fn lookup_keeps_the_token_on_other_failures() {
    run_provider_test(|| async {
        let mut fixture = Fixture::with_cached_refresh_token().await;
        script_public_refreshes(vec![
            (CACHED, Err(token_error(vec![70043]))),
            (CACHED, Err(offline())),
            (CACHED, Err(offline())),
        ]);

        fixture.lookup_uses_cached_user().await;
        assert_eq!(fixture.cached().await.as_deref(), Some(CACHED));
        fixture.lookup_uses_cached_user().await;
        assert_eq!(fixture.cached().await.as_deref(), Some(CACHED));
        assert_public_refreshes_finished();
    });
}

#[test]
fn lookup_caches_a_rotated_token() {
    run_provider_test(|| async {
        let mut fixture = Fixture::with_cached_refresh_token().await;
        let mut rotated = token();
        rotated.id_token.preferred_username = Some(ACCOUNT.to_string());
        rotated.refresh_token = "rotated".to_string();
        script_public_refreshes(vec![(CACHED, Ok(rotated))]);

        fixture.lookup().await;
        assert_eq!(fixture.cached().await.as_deref(), Some("rotated"));
        assert_public_refreshes_finished();
    });
}

#[test]
fn silent_requests_redeem_a_rejected_token_once() {
    run_provider_test(|| async {
        let mut fixture = Fixture::with_cached_refresh_token().await;
        script_public_refreshes(vec![(CACHED, Err(token_error(vec![70000])))]);

        fixture.silent_token_fails().await;
        assert_eq!(fixture.cached().await, None);
        fixture.silent_token_fails().await;
        assert_public_refreshes_finished();
    });
}

#[test]
fn personal_account_keeps_its_token_when_a_scope_is_refused() {
    for tenant in CONSUMER_TENANTS {
        run_provider_test(move || async move {
            let mut fixture = Fixture::with_cached_refresh_token().await;
            fixture
                .provider
                .config
                .lock()
                .await
                .set(DOMAIN, "tenant_id", tenant);
            script_public_refreshes(vec![
                (CACHED, Err(token_error(vec![70000]))),
                (CACHED, Err(token_error(vec![70008]))),
            ]);

            fixture.silent_token_fails().await;
            assert_eq!(fixture.cached().await.as_deref(), Some(CACHED));
            fixture.silent_token_fails().await;
            assert_eq!(fixture.cached().await, None);
            assert_public_refreshes_finished();
        });
    }
}

#[test]
fn rejected_prt_exchange_keeps_both_credentials() {
    run_provider_test(|| async {
        let mut fixture = Fixture::with_cached_refresh_token().await;
        fixture.cache_prt().await;
        script_public_refreshes(vec![]);
        fixture
            .script(vec![AuthStep::PrtExchange(Err(token_error(vec![70000])))])
            .await;

        fixture.silent_token_fails().await;
        fixture.provider.client.lock().await.assert_finished();
        assert_eq!(fixture.cached().await.as_deref(), Some("prt"));
        fixture.provider.refresh_cache.remove_prt(ACCOUNT).await;
        assert_eq!(fixture.cached().await.as_deref(), Some(CACHED));
    });
}

#[test]
fn pin_sign_in_redeems_a_rejected_token_once() {
    run_provider_test(|| async {
        let mut fixture = Fixture::with_cached_refresh_token().await;
        fixture.seal_with_pin(CACHED);
        script_public_refreshes(vec![(CACHED, Err(token_error(vec![70000])))]);

        fixture.sign_in_with_pin().await;
        assert!(!fixture.has_sealed_token());
        assert_eq!(fixture.cached().await, None);
        fixture.sign_in_with_pin().await;
        assert_public_refreshes_finished();
    });
}

#[test]
fn pin_sign_in_keeps_a_newer_token_when_the_sealed_one_is_rejected() {
    run_provider_test(|| async {
        let mut fixture = Fixture::with_cached_refresh_token().await;
        fixture.seal_with_pin("older");
        script_public_refreshes(vec![("older", Err(token_error(vec![70000])))]);

        fixture.sign_in_with_pin().await;
        assert!(!fixture.has_sealed_token());
        assert_eq!(fixture.cached().await.as_deref(), Some(CACHED));
        assert_public_refreshes_finished();
    });
}

#[test]
fn unlock_does_not_restore_a_rejected_sealed_token() {
    run_provider_test(|| async {
        let mut fixture = Fixture::with_cached_refresh_token().await;
        fixture.seal_with_pin(CACHED);
        script_public_refreshes(vec![(CACHED, Err(token_error(vec![70000])))]);
        fixture.lookup_uses_cached_user().await;

        fixture.try_unseal().await;
        assert_eq!(fixture.cached().await, None);
        fixture.unlock_offline().await;
        assert_eq!(fixture.cached().await, None);
        fixture.lookup_uses_cached_user().await;
        assert_public_refreshes_finished();
    });
}

#[test]
fn unlock_restores_a_sealed_token_that_was_not_rejected() {
    run_provider_test(|| async {
        let mut fixture = Fixture::with_cached_refresh_token().await;
        fixture.seal_with_pin("sealed");
        script_public_refreshes(vec![(CACHED, Err(token_error(vec![70000])))]);
        fixture.lookup_uses_cached_user().await;

        fixture.try_unseal().await;
        assert_eq!(fixture.cached().await.as_deref(), Some("sealed"));
        fixture
            .provider
            .refresh_cache
            .remove_refresh_token(ACCOUNT)
            .await;
        fixture.unlock_offline().await;
        assert_eq!(fixture.cached().await.as_deref(), Some("sealed"));
        assert_public_refreshes_finished();
    });
}

#[test]
fn pin_sign_in_skips_a_sealed_token_that_a_lookup_saw_rejected() {
    run_provider_test(|| async {
        let mut fixture = Fixture::with_cached_refresh_token().await;
        fixture.seal_with_pin(CACHED);
        script_public_refreshes(vec![(CACHED, Err(token_error(vec![70000])))]);
        fixture.lookup_uses_cached_user().await;
        assert_public_refreshes_finished();

        fixture.sign_in_with_pin().await;
        assert!(!fixture.has_sealed_token());
        assert_public_refreshes_finished();
    });
}

#[test]
fn pin_sign_in_uses_a_newer_token_instead_of_a_rejected_sealed_one() {
    run_provider_test(|| async {
        let mut fixture = Fixture::with_cached_refresh_token().await;
        fixture.seal_with_pin(CACHED);
        script_public_refreshes(vec![
            (CACHED, Err(token_error(vec![70000]))),
            ("newer", Err(token_error(vec![50076]))),
        ]);
        fixture.lookup_uses_cached_user().await;

        fixture.cache("newer").await;
        fixture.sign_in_with_pin().await;
        assert!(!fixture.has_sealed_token());
        assert_eq!(fixture.cached().await.as_deref(), Some("newer"));
        assert_public_refreshes_finished();
    });
}
