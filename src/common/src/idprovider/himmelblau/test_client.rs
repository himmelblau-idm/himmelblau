// Script only the external broker calls, keeping the provider's authentication
// state machine and cache-action selection under test. This module is compiled
// only for unit tests; unscripted clients delegate to the real broker.
// Box delegated futures so the test wrapper does not embed the broker's large
// network state machines in every branch of the provider's debug-build future.
#![allow(clippy::panic, clippy::too_many_arguments, clippy::unwrap_used)]

use himmelblau::auth::{
    AuthInit, BrokerClientApplication, IpVersion, PublicClientApplication, UserToken,
};
use himmelblau::error::MsalError;
use himmelblau::{AuthOption, MFAAuthContinue};
use kanidm_hsm_crypto::{
    provider::BoxedDynTpm,
    structures::{SealedData, StorageKey},
};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::ops::{Deref, DerefMut};
use std::sync::Mutex;
use std::time::Duration;

#[allow(clippy::large_enum_variant)]
pub(super) enum AuthStep {
    Password(Result<UserToken, MsalError>),
    Refresh {
        client_id: Option<&'static str>,
        response: Result<UserToken, MsalError>,
    },
    Initiate {
        options: Vec<AuthOption>,
        response: Result<MFAAuthContinue, MsalError>,
    },
    Complete(Result<UserToken, MsalError>),
    PrtExchange(Result<UserToken, MsalError>),
}

type PublicRefresh = (&'static str, Result<UserToken, MsalError>);

thread_local! {
    static PUBLIC_REFRESHES: RefCell<Option<VecDeque<PublicRefresh>>> = const { RefCell::new(None) };
}

pub(super) fn script_public_refreshes(steps: Vec<PublicRefresh>) {
    PUBLIC_REFRESHES.set(Some(steps.into()));
}

pub(super) fn assert_public_refreshes_finished() {
    PUBLIC_REFRESHES.with_borrow(|steps| assert!(steps.as_ref().unwrap().is_empty()));
}

pub(in crate::idprovider) struct TestPublicClient(PublicClientApplication);

impl TestPublicClient {
    pub(in crate::idprovider) fn new(
        client_id: &str,
        authority: Option<&str>,
        timeout: Duration,
        ip_versions: &[IpVersion],
    ) -> Result<Self, MsalError> {
        PublicClientApplication::new(client_id, authority, timeout, ip_versions).map(Self)
    }

    pub(in crate::idprovider) async fn acquire_token_by_refresh_token(
        &self,
        refresh_token: &str,
        scopes: Vec<&str>,
    ) -> Result<UserToken, MsalError> {
        let step = PUBLIC_REFRESHES.with_borrow_mut(|steps| {
            steps.as_mut().map(|steps| {
                steps
                    .pop_front()
                    .unwrap_or_else(|| panic!("Unexpected redemption of {refresh_token}"))
            })
        });
        match step {
            Some((expected, response)) => {
                assert_eq!(refresh_token, expected);
                response
            }
            None => {
                self.0
                    .acquire_token_by_refresh_token(refresh_token, scopes)
                    .await
            }
        }
    }
}

struct Script {
    account_id: &'static str,
    password: String,
    steps: VecDeque<AuthStep>,
}

pub(in crate::idprovider) struct TestBrokerClient {
    inner: BrokerClientApplication,
    script: Mutex<Option<Script>>,
}

impl From<BrokerClientApplication> for TestBrokerClient {
    fn from(inner: BrokerClientApplication) -> Self {
        Self {
            inner,
            script: Mutex::new(None),
        }
    }
}

impl Deref for TestBrokerClient {
    type Target = BrokerClientApplication;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl DerefMut for TestBrokerClient {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

impl TestBrokerClient {
    pub(super) fn set_steps(&self, account_id: &'static str, password: &str, steps: Vec<AuthStep>) {
        *self.script.lock().unwrap() = Some(Script {
            account_id,
            password: password.to_string(),
            steps: steps.into(),
        });
    }

    pub(super) fn assert_finished(&self) {
        let script = self.script.lock().unwrap();
        assert!(script.as_ref().unwrap().steps.is_empty());
    }

    fn next_step(&self, account_id: Option<&str>, password: Option<&str>) -> Option<AuthStep> {
        let mut script = self.script.lock().unwrap();
        let script = script.as_mut()?;
        if let Some(account_id) = account_id {
            assert_eq!(account_id, script.account_id);
        }
        if let Some(password) = password {
            assert_eq!(password, script.password);
        }
        Some(
            script
                .steps
                .pop_front()
                .unwrap_or_else(|| panic!("Unexpected broker call after authentication script")),
        )
    }

    pub(super) async fn acquire_token_by_username_password(
        &self,
        username: &str,
        password: &str,
        scopes: Vec<&str>,
        request_resource: Option<String>,
        client_id: Option<&str>,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
    ) -> Result<UserToken, MsalError> {
        match self.next_step(Some(username), Some(password)) {
            Some(AuthStep::Password(response)) => response,
            Some(_) => panic!("Expected a different broker call, got password authentication"),
            None => {
                Box::pin(self.inner.acquire_token_by_username_password(
                    username,
                    password,
                    scopes,
                    request_resource,
                    client_id,
                    tpm,
                    storage_key,
                ))
                .await
            }
        }
    }

    pub(super) async fn exchange_prt_for_access_token(
        &self,
        prt: &SealedData,
        scopes: Vec<&str>,
        request_resource: Option<String>,
        client_id: Option<&str>,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
        redirect_uri: Option<&str>,
        req_cnf: Option<&str>,
    ) -> Result<UserToken, MsalError> {
        match self.next_step(None, None) {
            Some(AuthStep::PrtExchange(response)) => response,
            Some(_) => panic!("Expected a different broker call, got PRT exchange"),
            None => {
                Box::pin(self.inner.exchange_prt_for_access_token(
                    prt,
                    scopes,
                    request_resource,
                    client_id,
                    tpm,
                    storage_key,
                    redirect_uri,
                    req_cnf,
                ))
                .await
            }
        }
    }

    pub(super) async fn acquire_token_by_refresh_token(
        &self,
        refresh_token: &str,
        scopes: Vec<&str>,
        request_resource: Option<String>,
        client_id: Option<&str>,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
    ) -> Result<UserToken, MsalError> {
        match self.next_step(None, None) {
            Some(AuthStep::Refresh {
                client_id: expected_client,
                response,
            }) => {
                assert_eq!(client_id, expected_client);
                response
            }
            Some(_) => panic!("Expected a different broker call, got token refresh"),
            None => {
                Box::pin(self.inner.acquire_token_by_refresh_token(
                    refresh_token,
                    scopes,
                    request_resource,
                    client_id,
                    tpm,
                    storage_key,
                ))
                .await
            }
        }
    }

    pub(super) async fn initiate_acquire_token_by_mfa_flow_for_device_enrollment(
        &self,
        username: &str,
        password: Option<&str>,
        options: &[AuthOption],
        auth_init: Option<AuthInit>,
        selected_method: Option<&str>,
    ) -> Result<MFAAuthContinue, MsalError> {
        match self.next_step(Some(username), password) {
            Some(AuthStep::Initiate {
                options: expected_options,
                response,
            }) => {
                assert!(password.is_some());
                assert!(options == expected_options);
                assert!(
                    auth_init.is_none(),
                    "MFA must use a fresh auth configuration"
                );
                response
            }
            Some(_) => panic!("Expected a different broker call, got MFA initiation"),
            None => {
                Box::pin(
                    self.inner
                        .initiate_acquire_token_by_mfa_flow_for_device_enrollment(
                            username,
                            password,
                            options,
                            auth_init,
                            selected_method,
                        ),
                )
                .await
            }
        }
    }

    pub(super) async fn acquire_token_by_mfa_flow(
        &self,
        username: &str,
        auth_data: Option<&str>,
        poll_attempt: Option<u32>,
        flow: &mut MFAAuthContinue,
    ) -> Result<UserToken, MsalError> {
        match self.next_step(Some(username), None) {
            Some(AuthStep::Complete(response)) => response,
            Some(_) => panic!("Expected a different broker call, got MFA completion"),
            None => {
                Box::pin(self.inner.acquire_token_by_mfa_flow(
                    username,
                    auth_data,
                    poll_attempt,
                    flow,
                ))
                .await
            }
        }
    }
}
