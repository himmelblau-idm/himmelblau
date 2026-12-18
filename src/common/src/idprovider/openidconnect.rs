/*
   Unix Azure Entra ID implementation
   Copyright (C) David Mulder <dmulder@samba.org> 2025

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

use crate::config::HimmelblauConfig;
use crate::constants::ID_MAP_CACHE;
use crate::db::KeyStoreTxn;
use crate::i18n::{tr, tr_fmt};
use crate::idmap_cache::StaticIdCache;
use crate::idprovider::common::flip_displayname_comma;
use crate::idprovider::common::should_block_hello_pin_attempts;
use crate::idprovider::common::KeyType;
use crate::idprovider::common::TotpEnrollmentRecord;
use crate::idprovider::common::{
    build_online_probe_client, oidc_group_claims_from_value, oidc_user_token_from_claims,
    OidcUserInfoClaims,
};
use crate::idprovider::common::{BadPinCounter, RefreshCache, RefreshCacheEntry};
use crate::idprovider::interface::{
    tpm, AuthCacheAction, AuthCredHandler, AuthRequest, AuthResult, CacheState, GroupToken, Id,
    IdProvider, IdpError, UserToken, UserTokenState,
};
use crate::unix_proto::PamAuthRequest;
use crate::{
    check_hello_totp_enabled, check_hello_totp_setup, extract_base_url, handle_hello_bad_pin_count,
    impl_change_auth_token, impl_check_online, impl_create_decoupled_hello_key,
    impl_handle_hello_pin_totp_auth, impl_himmelblau_hello_key_helpers,
    impl_himmelblau_offline_auth_init, impl_himmelblau_offline_auth_step,
    impl_himmelblau_try_unseal, impl_offline_break_glass, impl_probe_online, impl_setup_hello_totp,
    impl_unix_user_access, load_cached_prt_for_try_unseal_no_op, load_cached_prt_no_op,
    no_op_prt_token_fetch, oidc_refresh_token_token_fetch,
};
use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use bytes::{BufMut, BytesMut};
use futures::{SinkExt, StreamExt};
use himmelblau::{
    error::{ErrorResponse, MsalError},
    MFAAuthContinue, UserToken as UnixUserToken,
};
use himmelblau::{ClientInfo, IdToken};
use idmap::Idmap;
use kanidm_hsm_crypto::structures::LoadableMsHelloKey;
use kanidm_hsm_crypto::structures::SealedData;
use kanidm_hsm_crypto::PinValue;
use oauth2::basic::BasicTokenType;
use oauth2::{
    DeviceAuthorizationResponse as OauthDeviceAuthResponse, EmptyExtraTokenFields,
    RequestTokenError, ResourceOwnerPassword, ResourceOwnerUsername, StandardTokenResponse,
};
use openidconnect::core::{
    CoreAuthDisplay, CoreAuthenticationFlow, CoreClaimName, CoreClaimType, CoreClient,
    CoreClientAuthMethod, CoreGenderClaim, CoreGrantType, CoreJsonWebKey,
    CoreJweContentEncryptionAlgorithm, CoreJweKeyManagementAlgorithm, CoreJwsSigningAlgorithm,
    CoreResponseMode, CoreResponseType, CoreSubjectIdentifierType,
};
use openidconnect::TokenResponse as _;
use openidconnect::{
    AdditionalProviderMetadata, AuthType, AuthorizationCode, ClientId, CsrfToken,
    DeviceAuthorizationResponse, DeviceAuthorizationUrl, EmptyAdditionalClaims,
    EmptyExtraDeviceAuthorizationFields, EndpointMaybeSet, EndpointNotSet, EndpointSet,
    IdTokenFields, IssuerUrl, Nonce, OAuth2TokenResponse, PkceCodeChallenge, PkceCodeVerifier,
    ProviderMetadata, RedirectUrl, Scope, SubjectIdentifier,
};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use tokio::net::UnixStream;
use tokio::sync::{broadcast, Mutex};
use tokio::time::timeout;
use tokio_util::codec::{Decoder, Encoder, Framed};
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

#[instrument(level = "debug", skip_all)]
pub fn mfa_from_oidc_device(
    details: &OauthDeviceAuthResponse<EmptyExtraDeviceAuthorizationFields>,
) -> Result<(MFAAuthContinue, String), IdpError> {
    let polling_interval = details.interval().as_secs() as u32;
    let expires_in = details.expires_in().as_secs() as u32;

    let msg = match details.verification_uri_complete() {
        Some(complete) => tr_fmt(
            "Scan the QR code to continue sign-in, or open this link on another device:\n{complete}\nIf you cannot scan, visit:\n{verification_uri}\nAnd enter the code:\n{user_code}",
            &[
                ("complete", complete.secret().to_string()),
                ("verification_uri", details.verification_uri().to_string()),
                ("user_code", details.user_code().secret().to_string())
            ],
        ),
        None => tr_fmt(
            "Using a browser on another device, visit:\n{verification_uri}\nAnd enter the code:\n{user_code}",
            &[
                ("verification_uri", details.verification_uri().to_string()),
                ("user_code", details.user_code().secret().to_string()),
            ],
        ),
    };

    /* Allowing this pattern, since the clippy recommendation makes this
     * construct far _less_ clear. */
    #[allow(clippy::manual_checked_ops)]
    let max_poll_attempts = if polling_interval == 0 {
        0
    } else {
        expires_in / polling_interval
    };

    Ok((
        MFAAuthContinue {
            msg,
            max_poll_attempts: Some(max_poll_attempts),
            polling_interval: Some(polling_interval * 1000),
            ..Default::default()
        },
        serde_json::to_string(&details).map_err(|e| {
            error!(?e, "Failed to serialize OIDC DAG");
            IdpError::BadRequest
        })?,
    ))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum OrchestratorInputType {
    Text,
    Password,
    Otp,
    Confirmation,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OrchestratorProvidedInput {
    name: String,
    value: String,
}

impl Drop for OrchestratorProvidedInput {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OrchestratorRequiredInput {
    name: String,
    #[serde(rename = "type")]
    input_type: OrchestratorInputType,
    #[serde(default)]
    prompt: Option<String>,
    #[serde(default)]
    long_prompt: Option<String>,
    #[serde(default)]
    optional: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct OrchestratorTokenBundle {
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    id_token: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    authorization_code: Option<String>,
}

impl Drop for OrchestratorTokenBundle {
    fn drop(&mut self) {
        if let Some(value) = &mut self.access_token {
            value.zeroize();
        }
        if let Some(value) = &mut self.id_token {
            value.zeroize();
        }
        if let Some(value) = &mut self.refresh_token {
            value.zeroize();
        }
        if let Some(value) = &mut self.authorization_code {
            value.zeroize();
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
enum OrchestratorCommand {
    StartSession {
        session_id: String,
        #[serde(default)]
        provider: Option<String>,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        issuer_url: Option<String>,
        #[serde(default)]
        dag_auth_url: Option<String>,
        #[serde(default)]
        dag_user_code: Option<String>,
    },
    NextStep {
        session_id: String,
        #[serde(default)]
        provided_inputs: Vec<OrchestratorProvidedInput>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
enum OrchestratorResponse {
    NextStep {
        session_id: String,
        required_inputs: Vec<OrchestratorRequiredInput>,
        #[serde(default)]
        message: Option<String>,
    },
    SessionComplete {
        session_id: String,
        success: bool,
        tokens: OrchestratorTokenBundle,
    },
    SessionError {
        session_id: String,
        error: String,
    },
    Error {
        error: String,
    },
    Ack {
        #[serde(default)]
        session_id: Option<String>,
        message: String,
    },
    SessionStatus {
        session_id: String,
        provider: String,
        state: String,
        #[serde(default)]
        detail: Option<String>,
    },
    Pong {
        protocol_version: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OrchestratorFlowState {
    session_id: String,
    required_inputs: Vec<OrchestratorRequiredInput>,
    #[serde(default)]
    dag_json: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum OidcMfaExtraData {
    DeviceFlow { dag_json: String },
    Orchestrator { state: OrchestratorFlowState },
}

#[derive(Debug, Clone)]
struct OidcOrchestratorConfig {
    enabled: bool,
    socket_path: String,
    provider: Option<String>,
    timeout: Duration,
    poll_interval_secs: u32,
}

fn orchestrator_input_type_label(input_type: &OrchestratorInputType) -> &'static str {
    match input_type {
        OrchestratorInputType::Text => "text",
        OrchestratorInputType::Password => "password",
        OrchestratorInputType::Otp => "otp",
        OrchestratorInputType::Confirmation => "confirmation",
    }
}

fn orchestrator_required_inputs_summary(
    required_inputs: &[OrchestratorRequiredInput],
) -> Vec<String> {
    required_inputs
        .iter()
        .map(|input| {
            format!(
                "{}:{}:{}",
                input.name,
                orchestrator_input_type_label(&input.input_type),
                if input.optional {
                    "optional"
                } else {
                    "required"
                }
            )
        })
        .collect()
}

fn orchestrator_provided_input_names(provided_inputs: &[OrchestratorProvidedInput]) -> Vec<String> {
    provided_inputs
        .iter()
        .map(|input| input.name.clone())
        .collect()
}

fn pam_auth_request_kind(pam_next_req: &PamAuthRequest) -> &'static str {
    match pam_next_req {
        PamAuthRequest::BrowserSignIn(_) | PamAuthRequest::BrowserUnavailable => "browser_sign_in",
        PamAuthRequest::Password { .. } => "password",
        PamAuthRequest::Input { .. } => "input",
        PamAuthRequest::MFAPoll { .. } => "mfa_poll",
        PamAuthRequest::Pin { .. } => "pin",
        PamAuthRequest::SetupPin { .. } => "setup_pin",
        PamAuthRequest::HelloTOTP { .. } => "hello_totp",
        PamAuthRequest::Fido { .. } => "fido",
        PamAuthRequest::FidoUnavailable => "fido_unavailable",
        PamAuthRequest::WebAuthn { .. } => "webauthn",
        PamAuthRequest::WebAuthnUnavailable => "webauthn_unavailable",
    }
}

fn auth_request_kind(auth_req: &AuthRequest) -> &'static str {
    match auth_req {
        AuthRequest::BrowserSignIn(_) => "browser_sign_in",
        AuthRequest::Password { .. } => "password",
        AuthRequest::Input { .. } => "input",
        AuthRequest::HelloTOTP { .. } => "hello_totp",
        AuthRequest::MFAPoll { .. } => "mfa_poll",
        AuthRequest::MFAPollWait => "mfa_poll_wait",
        AuthRequest::SetupPin { .. } => "setup_pin",
        AuthRequest::Pin => "pin",
        AuthRequest::Fido { .. } => "fido",
        AuthRequest::WebAuthn { .. } => "webauthn",
        AuthRequest::ChangePassword { .. } => "change_password",
        AuthRequest::InitDenied { .. } => "init_denied",
    }
}

fn orchestrator_response_kind(response: &OrchestratorResponse) -> &'static str {
    match response {
        OrchestratorResponse::NextStep { .. } => "next_step",
        OrchestratorResponse::SessionComplete { .. } => "session_complete",
        OrchestratorResponse::SessionError { .. } => "session_error",
        OrchestratorResponse::Error { .. } => "error",
        OrchestratorResponse::Ack { .. } => "ack",
        OrchestratorResponse::SessionStatus { .. } => "session_status",
        OrchestratorResponse::Pong { .. } => "pong",
    }
}

fn orchestrator_command_kind(command: &OrchestratorCommand) -> &'static str {
    match command {
        OrchestratorCommand::StartSession { .. } => "start_session",
        OrchestratorCommand::NextStep { .. } => "next_step",
    }
}

#[derive(Default)]
struct OrchestratorCodec;

// Protocol allows up to 32 provided inputs with values up to 8192 bytes each,
// plus extensive token bundles (multiple JWTs @ ~8KB each), session logs (64 entries
// @ ~512 bytes), and metadata. Server enforces 384KB limit; client matches to avoid
// rejecting valid responses. This limit prevents DoS while allowing legitimate large
// responses during complex authentication flows.
const MAX_ORCHESTRATOR_RESPONSE_BYTES: usize = 384 * 1024;

impl Decoder for OrchestratorCodec {
    type Error = std::io::Error;
    type Item = OrchestratorResponse;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        if src.len() > MAX_ORCHESTRATOR_RESPONSE_BYTES {
            let frame_len = src.len();
            src.as_mut().zeroize();
            src.clear();
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "orchestrator response exceeds {} bytes (got {})",
                    MAX_ORCHESTRATOR_RESPONSE_BYTES, frame_len
                ),
            ));
        }

        match serde_json::from_slice::<OrchestratorResponse>(src) {
            Ok(message) => {
                src.as_mut().zeroize();
                src.clear();
                Ok(Some(message))
            }
            Err(err) if err.is_eof() => Ok(None),
            Err(err) => {
                src.as_mut().zeroize();
                src.clear();
                Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("failed to decode orchestrator response: {err}"),
                ))
            }
        }
    }
}

impl Encoder<OrchestratorCommand> for OrchestratorCodec {
    type Error = std::io::Error;

    fn encode(&mut self, msg: OrchestratorCommand, dst: &mut BytesMut) -> Result<(), Self::Error> {
        let data = Zeroizing::new(serde_json::to_vec(&msg).map_err(|err| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("failed encoding orchestrator command: {err}"),
            )
        })?);
        dst.put(data.as_slice());
        Ok(())
    }
}

async fn orchestrator_send_command(
    cfg: &OidcOrchestratorConfig,
    command: OrchestratorCommand,
) -> Result<OrchestratorResponse, IdpError> {
    let command_kind = orchestrator_command_kind(&command);
    match &command {
        OrchestratorCommand::StartSession {
            provider,
            username,
            issuer_url,
            dag_auth_url,
            dag_user_code,
            ..
        } => {
            debug!(
                socket = %cfg.socket_path,
                command = command_kind,
                provider = ?provider,
                has_username = username.is_some(),
                has_issuer_url = issuer_url.is_some(),
                has_dag_auth_url = dag_auth_url.is_some(),
                has_dag_user_code = dag_user_code.is_some(),
                timeout = ?cfg.timeout,
                "Sending orchestrator start session command"
            );
        }
        OrchestratorCommand::NextStep {
            provided_inputs, ..
        } => {
            debug!(
                socket = %cfg.socket_path,
                command = command_kind,
                provided_input_count = provided_inputs.len(),
                provided_input_names = ?orchestrator_provided_input_names(provided_inputs),
                timeout = ?cfg.timeout,
                "Sending orchestrator next step command"
            );
        }
    }

    let stream = timeout(cfg.timeout, UnixStream::connect(&cfg.socket_path))
        .await
        .map_err(|_| {
            error!(
                socket = %cfg.socket_path,
                command = command_kind,
                timeout = ?cfg.timeout,
                "Timed out connecting to orchestrator socket"
            );
            IdpError::BadRequest
        })?
        .map_err(|err| {
            debug!(
                ?err,
                socket = %cfg.socket_path,
                command = command_kind,
                "Orchestrator socket unavailable"
            );
            IdpError::BadRequest
        })?;

    let mut framed = Framed::new(stream, OrchestratorCodec);
    timeout(cfg.timeout, framed.send(command))
        .await
        .map_err(|_| {
            error!(
                command = command_kind,
                timeout = ?cfg.timeout,
                "Timed out sending orchestrator command"
            );
            IdpError::BadRequest
        })?
        .map_err(|err| {
            error!(
                ?err,
                command = command_kind,
                "Failed sending orchestrator command"
            );
            IdpError::BadRequest
        })?;

    let response = timeout(cfg.timeout, framed.next()).await.map_err(|_| {
        error!(
            command = command_kind,
            timeout = ?cfg.timeout,
            "Timed out waiting orchestrator response"
        );
        IdpError::BadRequest
    })?;

    match response {
        Some(Ok(message)) => {
            debug!(
                command = command_kind,
                response = orchestrator_response_kind(&message),
                "Received orchestrator response"
            );
            Ok(message)
        }
        Some(Err(err)) => {
            error!(
                ?err,
                command = command_kind,
                "Failed decoding orchestrator response"
            );
            Err(IdpError::BadRequest)
        }
        None => {
            error!(
                command = command_kind,
                "Orchestrator closed connection before response"
            );
            Err(IdpError::BadRequest)
        }
    }
}

async fn orchestrator_try_start(
    cfg: &OidcOrchestratorConfig,
    account_id: &str,
    issuer_url: Option<String>,
    dag_auth_url: Option<String>,
    dag_user_code: Option<String>,
    dag_json: Option<String>,
) -> Result<Option<OidcMfaExtraData>, IdpError> {
    let session_id = Uuid::new_v4().to_string();
    debug!(
        %session_id,
        provider = ?cfg.provider,
        account_id = %account_id,
        has_issuer_url = issuer_url.is_some(),
        has_dag_auth_url = dag_auth_url.is_some(),
        has_dag_user_code = dag_user_code.is_some(),
        has_dag_json = dag_json.is_some(),
        "Attempting orchestrator session start"
    );

    let response = match orchestrator_send_command(
        cfg,
        OrchestratorCommand::StartSession {
            session_id,
            provider: cfg.provider.clone(),
            username: Some(account_id.to_string()),
            issuer_url,
            dag_auth_url,
            dag_user_code,
        },
    )
    .await
    {
        Ok(response) => response,
        Err(_) => {
            debug!(
                provider = ?cfg.provider,
                account_id = %account_id,
                "Orchestrator start failed; falling back to direct OIDC device flow"
            );
            return Ok(None);
        }
    };

    match response {
        OrchestratorResponse::NextStep {
            session_id,
            required_inputs,
            message,
        } => {
            if let Some(msg) = message {
                debug!(%session_id, %msg, "Orchestrator start response message");
            }
            debug!(
                %session_id,
                required_input_count = required_inputs.len(),
                required_inputs = ?orchestrator_required_inputs_summary(&required_inputs),
                has_dag_json = dag_json.is_some(),
                "Orchestrator start returned next step"
            );
            Ok(Some(OidcMfaExtraData::Orchestrator {
                state: OrchestratorFlowState {
                    session_id,
                    required_inputs,
                    dag_json,
                },
            }))
        }
        OrchestratorResponse::SessionComplete {
            session_id,
            success,
            tokens,
        } => {
            debug!(
                %session_id,
                success,
                has_access = tokens.access_token.is_some(),
                has_id = tokens.id_token.is_some(),
                has_refresh = tokens.refresh_token.is_some(),
                has_authorization_code = tokens.authorization_code.is_some(),
                "Orchestrator completed at session start"
            );
            if success {
                info!(
                    %session_id,
                    has_access = tokens.access_token.is_some(),
                    has_id = tokens.id_token.is_some(),
                    has_refresh = tokens.refresh_token.is_some(),
                    "Orchestrator completed during session start"
                );
            } else {
                warn!(%session_id, "Orchestrator reported unsuccessful completion");
            }
            Ok(None)
        }
        OrchestratorResponse::SessionError { session_id, error } => {
            warn!(%session_id, %error, "Orchestrator rejected start request");
            Ok(None)
        }
        OrchestratorResponse::Error { error } => {
            warn!(%error, "Orchestrator returned error response");
            Ok(None)
        }
        other => {
            warn!(
                response = orchestrator_response_kind(&other),
                ?other,
                "Unexpected orchestrator start response; falling back"
            );
            Ok(None)
        }
    }
}

async fn orchestrator_continue(
    cfg: &OidcOrchestratorConfig,
    state: &OrchestratorFlowState,
    provided_inputs: Vec<OrchestratorProvidedInput>,
) -> Result<OrchestratorResponse, IdpError> {
    debug!(
        session_id = %state.session_id,
        required_input_count = state.required_inputs.len(),
        required_inputs = ?orchestrator_required_inputs_summary(&state.required_inputs),
        provided_input_count = provided_inputs.len(),
        provided_input_names = ?orchestrator_provided_input_names(&provided_inputs),
        has_dag_json = state.dag_json.is_some(),
        "Continuing orchestrator session"
    );

    orchestrator_send_command(
        cfg,
        OrchestratorCommand::NextStep {
            session_id: state.session_id.clone(),
            provided_inputs,
        },
    )
    .await
}

fn parse_oidc_mfa_extra_data(raw: &str) -> Result<OidcMfaExtraData, IdpError> {
    match serde_json::from_str::<OidcMfaExtraData>(raw) {
        Ok(extra) => Ok(extra),
        Err(_) => Ok(OidcMfaExtraData::DeviceFlow {
            dag_json: raw.to_string(),
        }),
    }
}

fn serialize_oidc_mfa_extra_data(extra: &OidcMfaExtraData) -> Result<String, IdpError> {
    serde_json::to_string(extra).map_err(|err| {
        error!(?err, "Failed serializing OIDC MFA state");
        IdpError::BadRequest
    })
}

fn auth_request_from_orchestrator_inputs(
    required_inputs: &[OrchestratorRequiredInput],
    poll_interval_secs: u32,
) -> AuthRequest {
    debug!(
        required_input_count = required_inputs.len(),
        required_inputs = ?orchestrator_required_inputs_summary(required_inputs),
        poll_interval_secs,
        "Selecting next PAM request from orchestrator inputs"
    );

    if let Some(input) = required_inputs
        .iter()
        .find(|input| matches!(input.input_type, OrchestratorInputType::Password))
    {
        debug!(
            selected_input = %input.name,
            "Selected Password prompt from orchestrator inputs"
        );
        return AuthRequest::Password {
            prompt: input.prompt.clone(),
            long_prompt: input.long_prompt.clone(),
        };
    }

    if let Some(input) = required_inputs.iter().find(|input| {
        matches!(
            input.input_type,
            OrchestratorInputType::Otp | OrchestratorInputType::Text
        )
    }) {
        let msg = input
            .prompt
            .clone()
            .unwrap_or_else(|| format!("Enter value for {}", input.name));
        debug!(
            selected_input = %input.name,
            input_type = orchestrator_input_type_label(&input.input_type),
            "Selected input prompt from orchestrator inputs"
        );
        return AuthRequest::Input {
            enrollment: None,
            msg,
            echo_on: matches!(input.input_type, OrchestratorInputType::Text),
        };
    }

    if let Some(input) = required_inputs
        .iter()
        .find(|input| matches!(input.input_type, OrchestratorInputType::Confirmation))
    {
        debug!(
            selected_input = %input.name,
            "Selected MFAPoll prompt from orchestrator confirmation input"
        );
        return AuthRequest::MFAPoll {
            enrollment: None,
            msg: input
                .prompt
                .clone()
                .unwrap_or_else(|| tr("Approve sign-in in your authenticator app, then wait...")),
            polling_interval: poll_interval_secs,
            show_push_hint: false,
        };
    }

    debug!("No explicit orchestrator input matched; defaulting to MFAPoll waiting prompt");
    AuthRequest::MFAPoll {
        enrollment: None,
        msg: tr("Waiting for browser authentication to complete..."),
        polling_interval: poll_interval_secs,
        show_push_hint: false,
    }
}

fn orchestrator_inputs_from_pam_request(
    pam_next_req: PamAuthRequest,
    required_inputs: &[OrchestratorRequiredInput],
) -> Result<Vec<OrchestratorProvidedInput>, IdpError> {
    debug!(
        pam_request = pam_auth_request_kind(&pam_next_req),
        required_input_count = required_inputs.len(),
        required_inputs = ?orchestrator_required_inputs_summary(required_inputs),
        "Mapping PAM auth input to orchestrator provided inputs"
    );

    match pam_next_req {
        PamAuthRequest::MFAPoll { .. } => {
            let confirmation_inputs = required_inputs
                .iter()
                .filter(|input| matches!(input.input_type, OrchestratorInputType::Confirmation))
                .map(|input| OrchestratorProvidedInput {
                    name: input.name.clone(),
                    value: "true".to_string(),
                })
                .collect::<Vec<_>>();

            debug!(
                provided_input_count = confirmation_inputs.len(),
                provided_input_names = ?orchestrator_provided_input_names(&confirmation_inputs),
                "Mapped MFAPoll request to orchestrator confirmation inputs"
            );

            Ok(confirmation_inputs)
        }
        PamAuthRequest::Password { cred } => {
            let target = required_inputs
                .iter()
                .find(|input| matches!(input.input_type, OrchestratorInputType::Password))
                .or_else(|| {
                    if required_inputs.len() == 1 {
                        required_inputs.first()
                    } else {
                        None
                    }
                })
                .ok_or_else(|| {
                    error!("Orchestrator requested no password input for Password prompt");
                    IdpError::BadRequest
                })?;

            let mapped = vec![OrchestratorProvidedInput {
                name: target.name.clone(),
                value: cred,
            }];

            debug!(
                target_input = %target.name,
                provided_input_count = mapped.len(),
                provided_input_names = ?orchestrator_provided_input_names(&mapped),
                "Mapped Password request to orchestrator input"
            );

            Ok(mapped)
        }
        PamAuthRequest::Input { cred } => {
            let target = required_inputs
                .iter()
                .find(|input| {
                    matches!(
                        input.input_type,
                        OrchestratorInputType::Otp | OrchestratorInputType::Text
                    )
                })
                .or_else(|| {
                    if required_inputs.len() == 1 {
                        required_inputs.first()
                    } else {
                        None
                    }
                })
                .ok_or_else(|| {
                    error!("Orchestrator requested no OTP/text input for Input prompt");
                    IdpError::BadRequest
                })?;

            let mapped = vec![OrchestratorProvidedInput {
                name: target.name.clone(),
                value: cred,
            }];

            debug!(
                target_input = %target.name,
                provided_input_count = mapped.len(),
                provided_input_names = ?orchestrator_provided_input_names(&mapped),
                "Mapped Input request to orchestrator input"
            );

            Ok(mapped)
        }
        _ => {
            error!("Invalid PAM request type for orchestrator MFA flow");
            Err(IdpError::BadRequest)
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
mod tests {
    use super::{
        auth_request_from_orchestrator_inputs, mfa_from_oidc_device, oidc_cache_refresh_token,
        oidc_hello_refresh_failure, oidc_hello_refresh_token_candidates,
        oidc_refresh_failure_is_offline, oidc_refresh_failure_state, oidc_refresh_retry_due,
        oidc_refresh_token_rejected, oidc_refresh_token_response, oidc_should_prompt_hello_setup,
        orchestrator_inputs_from_pam_request, parse_device_authorization_response,
        parse_oidc_mfa_extra_data, resolve_device_authorization_endpoint,
        ropc_is_invalid_credentials, serialize_oidc_mfa_extra_data,
        validated_password_cache_action, DeviceAuthorizationUrl, DeviceEndpointProviderMetadata,
        OidcHelloRefreshFailure, OidcMfaExtraData, OidcTokenResponse, OidcUserInfoClaims,
        OrchestratorFlowState, OrchestratorInputType, OrchestratorRequiredInput,
    };
    use crate::idprovider::common::oidc_account_id_from_userinfo;
    use crate::idprovider::common::{RefreshCache, RefreshCacheEntry};
    use crate::idprovider::interface::{AuthCacheAction, AuthRequest, AuthResult, UserTokenState};
    use crate::unix_proto::PamAuthRequest;
    use himmelblau::error::{ErrorResponse, MsalError};
    use oauth2::DeviceAuthorizationResponse;
    use serde_json::json;

    #[test]
    fn oidc_device_endpoint_metadata_is_optional() {
        let metadata: DeviceEndpointProviderMetadata = serde_json::from_value(json!({})).unwrap();
        assert!(metadata.device_authorization_endpoint.is_none());
    }

    #[test]
    fn oidc_device_endpoint_prefers_discovery_then_configuration_and_requires_https() {
        let discovered =
            DeviceAuthorizationUrl::new("https://idp.example/discovered".into()).unwrap();
        let configured = "https://idp.example/configured".to_string();

        let endpoint = resolve_device_authorization_endpoint(
            Some(discovered.clone()),
            Some(configured.clone()),
        )
        .unwrap();
        assert_eq!(endpoint, discovered);

        let endpoint = resolve_device_authorization_endpoint(None, Some(configured)).unwrap();
        assert_eq!(endpoint.as_str(), "https://idp.example/configured");

        let insecure_discovered =
            DeviceAuthorizationUrl::new("http://idp.example/discovered".into()).unwrap();
        assert!(resolve_device_authorization_endpoint(
            Some(insecure_discovered),
            Some("https://idp.example/configured".to_string())
        )
        .is_none());
        assert!(resolve_device_authorization_endpoint(
            None,
            Some("http://idp.example/configured".to_string())
        )
        .is_none());
        assert!(
            resolve_device_authorization_endpoint(None, Some("not a valid URL".to_string()))
                .is_none()
        );
        assert!(resolve_device_authorization_endpoint(None, None).is_none());
    }

    #[test]
    fn oidc_group_claims_extract_keycloak_groups_and_roles() {
        let claims = json!({
            "groups": ["/linux-users", "/admins"],
            "realm_access": {
                "roles": ["offline_access", "uma_authorization"]
            },
            "resource_access": {
                "himmelblau": {
                    "roles": ["login"]
                },
                "account": {
                    "roles": ["manage-account"]
                }
            }
        });

        assert_eq!(
            super::oidc_group_claims_from_value(&claims),
            vec![
                "/admins",
                "/linux-users",
                "login",
                "manage-account",
                "offline_access",
                "uma_authorization",
            ]
        );
    }

    #[test]
    fn oidc_group_claims_accept_single_string_group() {
        let claims = json!({
            "groups": " /linux-users "
        });

        assert_eq!(
            super::oidc_group_claims_from_value(&claims),
            vec!["/linux-users"]
        );
    }

    #[test]
    fn oidc_group_claims_reject_unsafe_group_names() {
        let claims = json!({
            "groups": [
                "valid",
                "bad:group",
                "bad\ngroup",
                "   "
            ]
        });

        assert_eq!(super::oidc_group_claims_from_value(&claims), vec!["valid"]);
    }

    #[test]
    fn oidc_refresh_invalidates_only_for_invalid_grant() {
        assert!(matches!(
            oidc_refresh_failure_state(&MsalError::RequestFailed("offline".to_string())),
            UserTokenState::UseCached
        ));
        assert!(matches!(
            oidc_refresh_failure_state(&MsalError::AcquireTokenFailed(ErrorResponse {
                error: "invalid_grant".to_string(),
                error_description: "refresh token expired".to_string(),
                suberror: None,
                error_codes: vec![],
            })),
            UserTokenState::NotFound
        ));
        for error in [
            "invalid_client",
            "invalid_scope",
            "temporarily_unavailable",
            "server_error",
        ] {
            assert!(matches!(
                oidc_refresh_failure_state(&MsalError::AcquireTokenFailed(ErrorResponse {
                    error: error.to_string(),
                    error_description: "provider rejected the request".to_string(),
                    suberror: None,
                    error_codes: vec![],
                })),
                UserTokenState::UseCached
            ));
        }
        for error in [
            "Failed to read refresh token response body",
            "Failed to parse refresh token error response",
        ] {
            assert!(matches!(
                oidc_refresh_failure_state(&MsalError::GeneralFailure(error.to_string())),
                UserTokenState::UseCached
            ));
        }
    }

    #[test]
    fn oidc_refresh_token_rejected_only_for_invalid_grant() {
        let rejected = |error: &str| {
            oidc_refresh_token_rejected(&MsalError::AcquireTokenFailed(ErrorResponse {
                error: error.to_string(),
                error_description: "provider rejected the request".to_string(),
                suberror: None,
                error_codes: vec![],
            }))
        };
        assert!(rejected("invalid_grant"));
        assert!(!rejected("invalid_client"));
        assert!(!rejected("server_error"));
        assert!(!oidc_refresh_token_rejected(&MsalError::RequestFailed(
            "offline".to_string()
        )));
    }

    #[test]
    fn oidc_hello_refresh_failure_keeps_key_unless_rejected() {
        let error_response = |status: u16, body: &str| {
            oidc_refresh_token_response(
                reqwest::StatusCode::from_u16(status).unwrap(),
                body.as_bytes(),
            )
            .unwrap_err()
        };

        assert_eq!(
            oidc_hello_refresh_failure(&error_response(
                401,
                r#"{"error":"invalid_client","error_description":"client disabled"}"#
            )),
            OidcHelloRefreshFailure::Unavailable
        );
        // Only an explicit rejection of the refresh token deletes the Hello key.
        // RFC 6749 uses 400; some IdPs answer 401 or 403.
        for status in [400, 401, 403] {
            assert_eq!(
                oidc_hello_refresh_failure(&error_response(
                    status,
                    r#"{"error":"invalid_grant","error_description":"Token is not active"}"#
                )),
                OidcHelloRefreshFailure::Rejected,
                "{status}"
            );
        }

        // Server errors, rate limits, other errors and unexpected responses
        // keep the key, without authorizing an offline login (#2130). A
        // server error or a 429 does so even when its body claims
        // `invalid_grant`.
        for error in [
            error_response(
                503,
                r#"{"error":"server_error","error_description":"try later"}"#,
            ),
            error_response(
                500,
                r#"{"error":"invalid_grant","error_description":"upstream failure"}"#,
            ),
            error_response(
                400,
                r#"{"error":"invalid_request","error_description":"missing parameter"}"#,
            ),
            error_response(
                429,
                r#"{"error":"invalid_grant","error_description":"rate limited"}"#,
            ),
            error_response(502, "<html><body>502 Bad Gateway</body></html>"),
            oidc_refresh_token_response(reqwest::StatusCode::OK, b"{\"access_token\":")
                .unwrap_err(),
        ] {
            assert_eq!(
                oidc_hello_refresh_failure(&error),
                OidcHelloRefreshFailure::Unavailable,
                "{error:?}"
            );
        }

        // A server error never counts as a rejection elsewhere either: the
        // background refresh keeps the cached token.
        assert!(matches!(
            oidc_refresh_failure_state(&error_response(
                502,
                r#"{"error":"invalid_grant","error_description":"upstream failure"}"#
            )),
            UserTokenState::UseCached
        ));

        // The background refresh keeps the cached user on a server error, but
        // only an unreachable endpoint takes the provider offline.
        assert!(!oidc_refresh_failure_is_offline(&error_response(
            502,
            r#"{"error":"invalid_grant","error_description":"upstream failure"}"#
        )));
        assert!(!oidc_refresh_failure_is_offline(&error_response(
            503,
            "<html><body>503 Service Unavailable</body></html>"
        )));
        assert!(oidc_refresh_failure_is_offline(&MsalError::RequestFailed(
            "error sending request for url (https://idp.example.com/token)".to_string()
        )));

        // Only a positively identified network outage permits offline auth.
        assert_eq!(
            oidc_hello_refresh_failure(&MsalError::RequestFailed(
                "error sending request for url (https://idp.example.com/token)".to_string()
            )),
            OidcHelloRefreshFailure::Offline
        );
    }

    #[test]
    fn oidc_refresh_retry_waits_for_the_deadline() {
        let now = std::time::SystemTime::now();
        let later = now + std::time::Duration::from_secs(15);
        assert!(oidc_refresh_retry_due(None, now));
        assert!(!oidc_refresh_retry_due(Some(later), now));
        assert!(oidc_refresh_retry_due(Some(later), later));
        assert!(oidc_refresh_retry_due(Some(now), later));
    }

    #[test]
    fn oidc_hello_refresh_token_candidates_prefer_in_memory_token() {
        // A background refresh rotated the token in memory after the PIN
        // login sealed the previous one (#1874).
        assert_eq!(
            oidc_hello_refresh_token_candidates(
                Some("rotated".to_string()),
                Some("sealed".to_string())
            ),
            vec!["rotated".to_string(), "sealed".to_string()]
        );
        assert_eq!(
            oidc_hello_refresh_token_candidates(Some("same".to_string()), Some("same".to_string())),
            vec!["same".to_string()]
        );
        // After a daemon restart only the sealed token is left.
        assert_eq!(
            oidc_hello_refresh_token_candidates(None, Some("sealed".to_string())),
            vec!["sealed".to_string()]
        );
        assert_eq!(
            oidc_hello_refresh_token_candidates(Some("in-memory".to_string()), None),
            vec!["in-memory".to_string()]
        );
        assert!(oidc_hello_refresh_token_candidates(None, None).is_empty());
    }

    #[tokio::test]
    async fn oidc_exchanged_refresh_token_replaces_in_memory_token() {
        // A PIN login sealed the rotated token, then a later step failed. The
        // next PIN login must not present the revoked token first (#1874).
        let cache = RefreshCache::new();
        cache
            .add(
                "user@example.com",
                &RefreshCacheEntry::RefreshToken("consumed".to_string()),
            )
            .await;
        let token: OidcTokenResponse = serde_json::from_value(json!({
            "access_token": "access",
            "token_type": "bearer",
            "refresh_token": "rotated",
        }))
        .unwrap();

        oidc_cache_refresh_token(&cache, "user@example.com", &token).await;

        let in_memory = match cache.refresh_token("user@example.com").await {
            Ok(RefreshCacheEntry::RefreshToken(refresh_token)) => Some(refresh_token),
            _ => None,
        };
        assert_eq!(
            oidc_hello_refresh_token_candidates(in_memory, Some("rotated".to_string())),
            vec!["rotated".to_string()]
        );
    }

    #[test]
    fn ropc_invalid_credentials_detects_bad_password() {
        // Keycloak / OneLogin wording for a wrong password.
        assert!(ropc_is_invalid_credentials(Some(
            "Invalid user credentials"
        )));
        // Case-insensitive matching.
        assert!(ropc_is_invalid_credentials(Some(
            "INVALID USER CREDENTIALS"
        )));
        // Entra embeds the AADSTS code and message in the description text.
        assert!(ropc_is_invalid_credentials(Some(
            "AADSTS50126: Error validating credentials due to invalid username or password."
        )));
        assert!(ropc_is_invalid_credentials(Some("Bad credentials")));
    }

    #[test]
    fn ropc_invalid_credentials_ignores_mfa_and_unknown() {
        // Keycloak returns this distinct message when OTP/MFA is required.
        assert!(!ropc_is_invalid_credentials(Some(
            "Account is not fully set up"
        )));
        assert!(!ropc_is_invalid_credentials(Some(
            "MFA is required for this user"
        )));
        // Missing or unrecognized descriptions must not be treated as bad
        // credentials (they fall back to the device flow).
        assert!(!ropc_is_invalid_credentials(None));
        assert!(!ropc_is_invalid_credentials(Some("something unexpected")));
    }

    #[test]
    fn oidc_hello_setup_requires_missing_key_and_refresh_token() {
        assert!(oidc_should_prompt_hello_setup(true, false, true, true));
        assert!(!oidc_should_prompt_hello_setup(false, false, true, true));
        assert!(!oidc_should_prompt_hello_setup(true, true, true, true));
        assert!(!oidc_should_prompt_hello_setup(true, false, false, true));
        assert!(!oidc_should_prompt_hello_setup(true, false, true, false));
    }

    #[test]
    fn oidc_account_id_uses_first_matching_configured_claim() {
        let userinfo = OidcUserInfoClaims::from_json::<reqwest::Error>(
            br#"{
                "sub": "24400320",
                "preferred_username": "preferred@example.com",
                "email": "email@example.com",
                "uid": "linuxuser"
            }"#,
            None,
        )
        .unwrap();

        let claims = vec![
            "missing".to_string(),
            "uid".to_string(),
            "email".to_string(),
        ];

        assert_eq!(
            oidc_account_id_from_userinfo(&userinfo, &claims, false).unwrap(),
            "linuxuser"
        );
    }

    #[test]
    fn oidc_account_id_falls_back_when_configured_claims_miss() {
        let userinfo = OidcUserInfoClaims::from_json::<reqwest::Error>(
            br#"{
                "sub": "24400320",
                "preferred_username": "preferred@example.com",
                "email": "email@example.com"
            }"#,
            None,
        )
        .unwrap();

        let claims = vec!["uid".to_string(), "username".to_string()];

        assert_eq!(
            oidc_account_id_from_userinfo(&userinfo, &claims, false).unwrap(),
            "preferred@example.com"
        );
    }

    #[test]
    fn oidc_account_id_fallback_skips_empty_claims() {
        let userinfo = OidcUserInfoClaims::from_json::<reqwest::Error>(
            br#"{
                "sub": "24400320",
                "preferred_username": "",
                "email": "email@example.com"
            }"#,
            None,
        )
        .unwrap();

        assert_eq!(
            oidc_account_id_from_userinfo(&userinfo, &[], false).unwrap(),
            "email@example.com"
        );
    }

    #[test]
    fn oidc_account_id_fallback_rejects_empty_claims() {
        let userinfo = OidcUserInfoClaims::from_json::<reqwest::Error>(
            br#"{
                "sub": "24400320",
                "preferred_username": "",
                "email": ""
            }"#,
            None,
        )
        .unwrap();

        assert!(oidc_account_id_from_userinfo(&userinfo, &[], false).is_err());
    }

    #[test]
    fn oidc_account_id_strips_at_suffix_when_configured() {
        let userinfo = OidcUserInfoClaims::from_json::<reqwest::Error>(
            br#"{
                "sub": "24400320",
                "preferred_username": "preferred@example.com",
                "email": "email@example.com"
            }"#,
            None,
        )
        .unwrap();

        assert_eq!(
            oidc_account_id_from_userinfo(&userinfo, &[], true).unwrap(),
            "preferred"
        );
    }

    #[test]
    fn oidc_account_id_rejects_empty_after_stripping_at_suffix() {
        let userinfo = OidcUserInfoClaims::from_json::<reqwest::Error>(
            br#"{
                "sub": "24400320",
                "preferred_username": "@example.com",
                "email": "email@example.com"
            }"#,
            None,
        )
        .unwrap();

        assert!(oidc_account_id_from_userinfo(&userinfo, &[], true).is_err());
    }

    #[test]
    fn validated_password_cache_action_preserves_setup_pin_next() {
        let result = AuthResult::Next(AuthRequest::SetupPin {
            msg: "Set up a PIN".to_string(),
        });

        match validated_password_cache_action(&result, true, Some("secret")) {
            AuthCacheAction::PasswordHashUpdate { cred } => assert_eq!(cred, "secret"),
            AuthCacheAction::None => panic!("expected password hash update"),
        }
    }

    #[test]
    fn validated_password_cache_action_skips_denied_and_disabled() {
        let denied = AuthResult::Denied("no".to_string());
        assert!(matches!(
            validated_password_cache_action(&denied, true, Some("secret")),
            AuthCacheAction::None
        ));

        let next = AuthResult::Next(AuthRequest::SetupPin {
            msg: "Set up a PIN".to_string(),
        });
        assert!(matches!(
            validated_password_cache_action(&next, false, Some("secret")),
            AuthCacheAction::None
        ));
        assert!(matches!(
            validated_password_cache_action(&next, true, None),
            AuthCacheAction::None
        ));
    }

    #[test]
    fn mfa_message_prefers_verification_uri_complete() {
        let payload = json!({
            "device_code": "device-code",
            "user_code": "USER-CODE",
            "verification_uri": "https://login.example/device",
            "verification_uri_complete": "https://login.example/device?user_code=USER-CODE",
            "expires_in": 900,
            "interval": 5
        });
        let details: DeviceAuthorizationResponse<_> = serde_json::from_value(payload).unwrap();
        let (mfa, _) = mfa_from_oidc_device(&details).unwrap();

        assert!(mfa
            .msg
            .contains("https://login.example/device?user_code=USER-CODE"));
        assert!(mfa.msg.contains("https://login.example/device"));
        assert!(mfa.msg.contains("USER-CODE"));
    }

    #[test]
    fn mfa_message_falls_back_to_verification_uri() {
        let payload = json!({
            "device_code": "device-code",
            "user_code": "USER-CODE",
            "verification_uri": "https://login.example/device",
            "expires_in": 900,
            "interval": 5
        });
        let details: DeviceAuthorizationResponse<_> = serde_json::from_value(payload).unwrap();
        let (mfa, _) = mfa_from_oidc_device(&details).unwrap();

        assert!(mfa.msg.contains("https://login.example/device"));
        assert!(mfa.msg.contains("USER-CODE"));
    }

    #[test]
    fn device_response_with_legacy_verification_url() {
        let payload = json!({
            "user_code": "USER-CODE",
            "device_code": "DEVICE-CODE",
            "interval": 5,
            "verification_uri_complete": "https://idp.example.com/device/user?user_code=USER-CODE",
            "verification_uri": "https://idp.example.com/device/user",
            "expires_in": 300,
            "verification_url": "https://idp.example.com/device/user"
        });
        let details = parse_device_authorization_response(payload.to_string().as_bytes())
            .expect("PingAM-style legacy verification_url should parse");
        assert_eq!(
            details.verification_uri().as_str(),
            "https://idp.example.com/device/user"
        );
    }

    #[test]
    fn device_response_rejects_conflicting_verification_urls() {
        let payload = json!({
            "user_code": "USER-CODE",
            "device_code": "DEVICE-CODE",
            "interval": 5,
            "verification_uri": "https://idp.example.com/a",
            "verification_url": "https://idp.example.com/b",
            "expires_in": 300
        });
        let details = parse_device_authorization_response(payload.to_string().as_bytes());
        assert!(matches!(details, Err(MsalError::GeneralFailure(_))));
    }

    #[test]
    fn device_response_rejects_repeated_json_members() {
        let payload = br#"{
            "user_code": "USER-CODE",
            "device_code": "DEVICE-CODE",
            "verification_uri": "https://idp.example.com/a",
            "verification_uri": "https://idp.example.com/b",
            "verification_url": "https://idp.example.com/b",
            "expires_in": 300
        }"#;
        assert!(parse_device_authorization_response(payload).is_err());
    }

    #[test]
    fn orchestrator_extra_data_round_trip() {
        let original = OidcMfaExtraData::Orchestrator {
            state: OrchestratorFlowState {
                session_id: "session-1".to_string(),
                required_inputs: vec![OrchestratorRequiredInput {
                    name: "password".to_string(),
                    input_type: OrchestratorInputType::Password,
                    prompt: Some("Password".to_string()),
                    long_prompt: Some("Password expired".to_string()),
                    optional: false,
                }],
                dag_json: Some("{\"device_code\":\"abc\"}".to_string()),
            },
        };

        let serialized = serialize_oidc_mfa_extra_data(&original).unwrap();
        let parsed = parse_oidc_mfa_extra_data(&serialized).unwrap();

        match parsed {
            OidcMfaExtraData::Orchestrator { state } => {
                assert_eq!(state.session_id, "session-1");
                assert_eq!(state.required_inputs.len(), 1);
                assert_eq!(state.required_inputs[0].name, "password");
                assert_eq!(
                    state.required_inputs[0].long_prompt.as_deref(),
                    Some("Password expired")
                );
                assert_eq!(state.dag_json.as_deref(), Some("{\"device_code\":\"abc\"}"));
            }
            OidcMfaExtraData::DeviceFlow { .. } => panic!("expected orchestrator state"),
        }
    }

    #[test]
    fn legacy_extra_data_defaults_to_device_flow() {
        let legacy = "{\"legacy\":\"dag\"}";
        let parsed = parse_oidc_mfa_extra_data(legacy).unwrap();

        match parsed {
            OidcMfaExtraData::DeviceFlow { dag_json } => assert_eq!(dag_json, legacy),
            OidcMfaExtraData::Orchestrator { .. } => panic!("expected device flow fallback"),
        }
    }

    #[test]
    fn auth_request_prefers_password_prompt() {
        let required_inputs = vec![
            OrchestratorRequiredInput {
                name: "otp".to_string(),
                input_type: OrchestratorInputType::Otp,
                prompt: Some("OTP".to_string()),
                long_prompt: None,
                optional: false,
            },
            OrchestratorRequiredInput {
                name: "password".to_string(),
                input_type: OrchestratorInputType::Password,
                prompt: Some("Password".to_string()),
                long_prompt: Some("Your password has expired".to_string()),
                optional: false,
            },
        ];

        let request = auth_request_from_orchestrator_inputs(&required_inputs, 2);
        match request {
            AuthRequest::Password {
                prompt,
                long_prompt,
            } => {
                assert_eq!(prompt.as_deref(), Some("Password"));
                assert_eq!(long_prompt.as_deref(), Some("Your password has expired"));
            }
            _ => panic!("expected Password request"),
        }
    }

    #[test]
    fn auth_request_text_input_echoes_on() {
        let required_inputs = vec![OrchestratorRequiredInput {
            name: "email".to_string(),
            input_type: OrchestratorInputType::Text,
            prompt: Some("Email".to_string()),
            long_prompt: None,
            optional: false,
        }];

        let request = auth_request_from_orchestrator_inputs(&required_inputs, 2);
        match request {
            AuthRequest::Input {
                enrollment: _,
                msg,
                echo_on,
            } => {
                assert_eq!(msg, "Email");
                assert!(echo_on);
            }
            _ => panic!("expected Input request"),
        }
    }

    #[test]
    fn auth_request_otp_input_echoes_off() {
        let required_inputs = vec![OrchestratorRequiredInput {
            name: "otp".to_string(),
            input_type: OrchestratorInputType::Otp,
            prompt: Some("OTP".to_string()),
            long_prompt: None,
            optional: false,
        }];

        let request = auth_request_from_orchestrator_inputs(&required_inputs, 2);
        match request {
            AuthRequest::Input {
                enrollment: _,
                msg,
                echo_on,
            } => {
                assert_eq!(msg, "OTP");
                assert!(!echo_on);
            }
            _ => panic!("expected Input request"),
        }
    }

    #[test]
    fn auth_request_confirmation_maps_to_poll() {
        let required_inputs = vec![OrchestratorRequiredInput {
            name: "approve".to_string(),
            input_type: OrchestratorInputType::Confirmation,
            prompt: Some("Approve in app".to_string()),
            long_prompt: None,
            optional: false,
        }];

        let request = auth_request_from_orchestrator_inputs(&required_inputs, 5);
        match request {
            AuthRequest::MFAPoll {
                enrollment: _,
                msg,
                polling_interval,
                show_push_hint,
            } => {
                assert_eq!(msg, "Approve in app");
                assert_eq!(polling_interval, 5);
                assert!(!show_push_hint);
            }
            _ => panic!("expected MFAPoll request"),
        }
    }

    #[test]
    fn pam_password_maps_to_orchestrator_input() {
        let required_inputs = vec![OrchestratorRequiredInput {
            name: "password".to_string(),
            input_type: OrchestratorInputType::Password,
            prompt: None,
            long_prompt: None,
            optional: false,
        }];

        let mapped = orchestrator_inputs_from_pam_request(
            PamAuthRequest::Password {
                cred: "secret".to_string(),
            },
            &required_inputs,
        )
        .unwrap();

        assert_eq!(mapped.len(), 1);
        assert_eq!(mapped[0].name, "password");
        assert_eq!(mapped[0].value, "secret");
    }

    #[test]
    fn pam_input_maps_to_orchestrator_text_input() {
        let required_inputs = vec![OrchestratorRequiredInput {
            name: "email".to_string(),
            input_type: OrchestratorInputType::Text,
            prompt: None,
            long_prompt: None,
            optional: false,
        }];

        let mapped = orchestrator_inputs_from_pam_request(
            PamAuthRequest::Input {
                cred: "user@example.com".to_string(),
            },
            &required_inputs,
        )
        .unwrap();

        assert_eq!(mapped.len(), 1);
        assert_eq!(mapped[0].name, "email");
        assert_eq!(mapped[0].value, "user@example.com");
    }

    #[test]
    fn pam_invalid_step_returns_error() {
        let required_inputs = vec![OrchestratorRequiredInput {
            name: "password".to_string(),
            input_type: OrchestratorInputType::Password,
            prompt: None,
            long_prompt: None,
            optional: false,
        }];

        let result = orchestrator_inputs_from_pam_request(
            PamAuthRequest::Pin {
                cred: "1234".to_string(),
            },
            &required_inputs,
        );

        assert!(result.is_err());
    }

    #[test]
    fn pam_poll_maps_confirmation_to_orchestrator_input() {
        let required_inputs = vec![OrchestratorRequiredInput {
            name: "approve".to_string(),
            input_type: OrchestratorInputType::Confirmation,
            prompt: Some("Approve sign-in".to_string()),
            long_prompt: None,
            optional: false,
        }];

        let mapped = orchestrator_inputs_from_pam_request(
            PamAuthRequest::MFAPoll { poll_attempt: 1 },
            &required_inputs,
        )
        .unwrap();

        assert_eq!(mapped.len(), 1);
        assert_eq!(mapped[0].name, "approve");
        assert_eq!(mapped[0].value, "true");
    }

    #[test]
    fn pam_poll_without_confirmation_inputs_returns_empty() {
        let required_inputs = vec![OrchestratorRequiredInput {
            name: "password".to_string(),
            input_type: OrchestratorInputType::Password,
            prompt: None,
            long_prompt: None,
            optional: false,
        }];

        let mapped = orchestrator_inputs_from_pam_request(
            PamAuthRequest::MFAPoll { poll_attempt: 1 },
            &required_inputs,
        )
        .unwrap();

        assert!(mapped.is_empty());
    }
}

const HIMMELBLAU_OIDC_NAMESPACE: uuid::Uuid = uuid::uuid!("e669513b-1345-4853-96a7-596243184319");
const OFFLINE_NEXT_CHECK: Duration = Duration::from_secs(15);

#[derive(Clone, Debug, Deserialize, Serialize)]
struct DeviceEndpointProviderMetadata {
    #[serde(default)]
    device_authorization_endpoint: Option<DeviceAuthorizationUrl>,
}

impl AdditionalProviderMetadata for DeviceEndpointProviderMetadata {}

/// Some IdPs (for example PingAM) return both RFC 8628 `verification_uri` and the
/// legacy `verification_url` field. oauth2 5.0 treats `verification_url` as a serde
/// alias of `verification_uri`, so serde rejects the response when both appear.
fn normalize_device_authorization_response_json(value: &mut Value) -> Result<(), MsalError> {
    let Some(obj) = value.as_object_mut() else {
        return Err(MsalError::GeneralFailure(
            "Device authorization response is not a JSON object".to_string(),
        ));
    };

    let uri = obj.get("verification_uri").and_then(Value::as_str);
    let legacy_url = obj.get("verification_url").and_then(Value::as_str);

    match (uri, legacy_url) {
        (Some(uri), Some(url)) if uri == url => {
            obj.remove("verification_url");
        }
        (Some(_), Some(_)) => {
            return Err(MsalError::GeneralFailure(
                "Device authorization response has conflicting verification URI fields".to_string(),
            ));
        }
        _ => {}
    }

    Ok(())
}

fn parse_device_authorization_response(
    bytes: &[u8],
) -> Result<DeviceAuthorizationResponse<EmptyExtraDeviceAuthorizationFields>, MsalError> {
    struct UniqueDeviceFields;

    impl<'de> serde::de::Visitor<'de> for UniqueDeviceFields {
        type Value = Value;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a device authorization response with unique fields")
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut fields: A) -> Result<Value, A::Error> {
            let mut object = serde_json::Map::new();
            while let Some((key, value)) = fields.next_entry()? {
                if object.insert(key, value).is_some() {
                    return Err(serde::de::Error::custom(
                        "duplicate device authorization field",
                    ));
                }
            }
            Ok(Value::Object(object))
        }
    }

    let invalid_response =
        |_| MsalError::GeneralFailure("Invalid device authorization response JSON".to_string());
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let mut value = serde::Deserializer::deserialize_map(&mut deserializer, UniqueDeviceFields)
        .map_err(invalid_response)?;
    deserializer.end().map_err(invalid_response)?;
    normalize_device_authorization_response_json(&mut value)?;
    serde_json::from_value(value).map_err(|_| {
        MsalError::GeneralFailure("Invalid device authorization response fields".to_string())
    })
}

fn resolve_device_authorization_endpoint(
    discovered: Option<DeviceAuthorizationUrl>,
    configured: Option<String>,
) -> Option<DeviceAuthorizationUrl> {
    let endpoint = discovered.or_else(|| {
        configured.and_then(|endpoint| match DeviceAuthorizationUrl::new(endpoint) {
            Ok(endpoint) => Some(endpoint),
            Err(error) => {
                error!(
                    ?error,
                    "Invalid configured OIDC device authorization endpoint"
                );
                None
            }
        })
    })?;
    if endpoint.url().scheme() != "https" {
        error!("OIDC device authorization endpoint must use HTTPS");
        return None;
    }
    Some(endpoint)
}

type DeviceProviderMetadata = ProviderMetadata<
    DeviceEndpointProviderMetadata,
    CoreAuthDisplay,
    CoreClientAuthMethod,
    CoreClaimName,
    CoreClaimType,
    CoreGrantType,
    CoreJweContentEncryptionAlgorithm,
    CoreJweKeyManagementAlgorithm,
    CoreJsonWebKey,
    CoreResponseMode,
    CoreResponseType,
    CoreSubjectIdentifierType,
>;

type DagClient = CoreClient<
    EndpointSet,
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

type OidcTokenResponse = StandardTokenResponse<
    IdTokenFields<
        EmptyAdditionalClaims,
        EmptyExtraTokenFields,
        CoreGenderClaim,
        CoreJweContentEncryptionAlgorithm,
        CoreJwsSigningAlgorithm,
    >,
    BasicTokenType,
>;

pub trait OidcTokenResponseExt {
    fn into_unix_user_token(self) -> Result<UnixUserToken, MsalError>;
}

#[derive(Deserialize)]
struct OidcIdTokenPayload {
    name: Option<String>,
    oid: Option<String>,
    preferred_username: Option<String>,
    puid: Option<String>,
    tenant_region_scope: Option<String>,
    tid: Option<String>,
}

impl OidcTokenResponseExt for OidcTokenResponse {
    fn into_unix_user_token(self) -> Result<UnixUserToken, MsalError> {
        let refresh_token = self
            .refresh_token()
            .ok_or(MsalError::InvalidParse("Missing refresh token".to_string()))?
            .secret()
            .to_owned();

        let scope = self.scopes().and_then(|scopes| {
            if scopes.is_empty() {
                None
            } else {
                Some(
                    scopes
                        .iter()
                        .map(|s| s.as_ref())
                        .collect::<Vec<_>>()
                        .join(" "),
                )
            }
        });

        let expires_in = self
            .expires_in()
            .map(|d: Duration| d.as_secs().min(u64::from(u32::MAX)) as u32)
            .unwrap_or(0);

        let ext_expires_in = expires_in;

        let token_type = self.token_type().as_ref().to_owned();
        let access_token = Some(self.access_token().secret().to_owned());

        let id_token = {
            let raw = self
                .extra_fields()
                .id_token()
                .ok_or_else(|| MsalError::InvalidParse("Missing id_token".to_string()))?
                .to_string();

            let mut siter = raw.splitn(3, '.');
            siter.next();
            let payload_str = match siter.next() {
                Some(payload_str) => URL_SAFE_NO_PAD
                    .decode(payload_str)
                    .map_err(|e| MsalError::InvalidParse(format!("Failed parsing id_token: {}", e)))
                    .and_then(|bytes| {
                        String::from_utf8(bytes).map_err(|e| {
                            MsalError::InvalidParse(format!("Failed parsing id_token: {}", e))
                        })
                    })?,
                None => {
                    return Err(MsalError::InvalidParse(
                        "Failed parsing id_token payload".to_string(),
                    ));
                }
            };

            let payload: OidcIdTokenPayload = serde_json::from_str(&payload_str).map_err(|e| {
                MsalError::InvalidParse(format!("Failed parsing id_token from json: {}", e))
            })?;
            IdToken {
                name: payload.name.unwrap_or_default(),
                oid: payload.oid.unwrap_or_default(),
                preferred_username: payload.preferred_username,
                puid: payload.puid,
                tenant_region_scope: payload.tenant_region_scope,
                tid: payload.tid.unwrap_or_default(),
                raw: Some(raw),
            }
        };

        Ok(UnixUserToken {
            token_type,
            scope,
            expires_in,
            ext_expires_in,
            access_token,
            refresh_token,
            id_token,
            client_info: ClientInfo::default(),
            prt: None,
        })
    }
}

struct OidcDelayedInit {
    client: DagClient,
    http_client: reqwest::Client,
    authorization_endpoint: String,
    openid_configuration_url: String,
    /// Whether the provider advertises the OAuth2 `password` (ROPC) grant in its
    /// discovery document. Password-only auth is only offered when this is true.
    password_grant_supported: bool,
}

/// Result of an attempted OIDC Resource Owner Password Credentials (ROPC) grant.
/// The caller only needs to decide between rejecting the login and falling back
/// to the interactive device flow.
pub(crate) enum RopcError {
    /// The provider confidently reported bad credentials; deny the login.
    InvalidCredentials,
    /// MFA is required, or the failure could not be confidently classified
    /// (unknown server error, transport/parse error). Fall back to the device
    /// flow so a legitimate user can still complete login. The String is for
    /// logging only.
    Fallback(String),
}

/// Classify an OIDC token-endpoint `error_description` as a confident
/// bad-credential failure. Only a small curated set of provider-specific
/// phrases counts; everything else (including MFA-required responses and
/// unrecognized errors) returns false so the caller falls back to the device
/// flow rather than wrongly rejecting a legitimate user.
fn ropc_is_invalid_credentials(desc: Option<&str>) -> bool {
    let d = match desc {
        Some(d) => d.to_lowercase(),
        None => return false,
    };
    [
        "invalid user credentials",
        "invalid username or password",
        "invalid credentials",
        "wrong username or password",
        "incorrect password",
        "bad credentials",
    ]
    .iter()
    .any(|needle| d.contains(needle))
}

fn oidc_should_prompt_hello_setup(
    hello_enabled: bool,
    no_hello_pin: bool,
    hello_key_missing: bool,
    has_refresh_token: bool,
) -> bool {
    hello_enabled && !no_hello_pin && hello_key_missing && has_refresh_token
}

fn validated_password_cache_action(
    auth_result: &AuthResult,
    breakglass_enabled: bool,
    cred: Option<&str>,
) -> AuthCacheAction {
    if !breakglass_enabled {
        return AuthCacheAction::None;
    }

    if !matches!(
        auth_result,
        AuthResult::Success { .. } | AuthResult::Next(AuthRequest::SetupPin { .. })
    ) {
        return AuthCacheAction::None;
    }

    match cred {
        Some(cred) => AuthCacheAction::PasswordHashUpdate {
            cred: cred.to_string(),
        },
        None => AuthCacheAction::None,
    }
}

async fn oidc_userinfo_from_claims(
    delayed_init: &OidcDelayedInit,
    access_token: &openidconnect::AccessToken,
) -> Result<(OidcUserInfoClaims, Vec<String>), IdpError> {
    let Some(userinfo_url) = delayed_init.client.user_info_url() else {
        error!("OIDC client missing userinfo endpoint URL");
        return Err(IdpError::BadRequest);
    };

    let bytes = delayed_init
        .http_client
        .get(userinfo_url.as_str())
        .bearer_auth(access_token.secret())
        .send()
        .await
        .map_err(|e| {
            error!(?e, "Error calling userinfo endpoint");
            IdpError::BadRequest
        })?
        .error_for_status()
        .map_err(|e| {
            error!(?e, "Error calling userinfo endpoint");
            IdpError::BadRequest
        })?
        .bytes()
        .await
        .map_err(|e| {
            error!(?e, "Error reading userinfo response");
            IdpError::BadRequest
        })?;

    let userinfo = OidcUserInfoClaims::from_json::<reqwest::Error>(&bytes, None).map_err(|e| {
        error!(?e, "Error parsing userinfo claims");
        IdpError::BadRequest
    })?;

    let group_claims = serde_json::from_slice::<Value>(&bytes)
        .map(|claims| oidc_group_claims_from_value(&claims))
        .map_err(|e| {
            error!(?e, "Error parsing userinfo group claims");
            IdpError::BadRequest
        })?;

    Ok((userinfo, group_claims))
}

fn oidc_refresh_token_rejected(error: &MsalError) -> bool {
    matches!(error, MsalError::AcquireTokenFailed(response) if response.error == "invalid_grant")
}

/// The OAuth `error` code of a rejected token request, if there is one. A
/// code such as `invalid_client` points at the client configuration rather
/// than at an outage, so it goes into the log on its own.
fn oidc_error_code(error: &MsalError) -> Option<&str> {
    match error {
        MsalError::AcquireTokenFailed(response) => Some(response.error.as_str()),
        _ => None,
    }
}

fn oidc_refresh_token_response(
    status: reqwest::StatusCode,
    bytes: &[u8],
) -> Result<OidcTokenResponse, MsalError> {
    if status.is_success() {
        serde_json::from_slice::<OidcTokenResponse>(bytes).map_err(|e| {
            MsalError::GeneralFailure(format!("Failed to parse refresh token response: {e}"))
        })
    } else {
        let err: ErrorResponse = serde_json::from_slice(bytes).map_err(|e| {
            error!(
                ?e,
                status = ?status,
                body = %String::from_utf8_lossy(bytes),
                "Unexpected refresh token response"
            );
            MsalError::GeneralFailure(format!("Failed to parse refresh token error response: {e}"))
        })?;

        error!(
            error = %err.error,
            desc = %err.error_description,
            status = ?status,
            "Refresh token grant failed"
        );
        // An authoritative rejection of the grant (such as `invalid_grant`)
        // is a 400 response (RFC 6749, section 5.2); some IdPs answer 401 or
        // 403 instead. Any other status, such as a server error or a 429, is
        // never one, whatever its body says, so it must not reach the callers
        // that delete the refresh token.
        if !matches!(status.as_u16(), 400 | 401 | 403) {
            return Err(MsalError::GeneralFailure(format!(
                "Refresh token grant failed with {status}: {}",
                err.error
            )));
        }
        Err(MsalError::AcquireTokenFailed(err))
    }
}

/// How an online Hello PIN authentication handles a failed refresh token
/// exchange.
#[derive(Debug, PartialEq, Eq)]
enum OidcHelloRefreshFailure {
    /// The token endpoint could not be reached: fall back to offline auth.
    Offline,
    /// The IdP rejected the refresh token: delete it and the Hello key.
    Rejected,
    /// Anything else (a server error, an unparsable response): keep the
    /// refresh token and the Hello key, but deny the authentication.
    Unavailable,
}

fn oidc_hello_refresh_failure(error: &MsalError) -> OidcHelloRefreshFailure {
    match error {
        MsalError::RequestFailed(_) => OidcHelloRefreshFailure::Offline,
        e if oidc_refresh_token_rejected(e) => OidcHelloRefreshFailure::Rejected,
        _ => OidcHelloRefreshFailure::Unavailable,
    }
}

/// Only a failure to reach the token endpoint takes the provider offline. Any
/// HTTP response, even a server error, shows that the IdP is reachable, so it
/// must not open the offline authentication path (#2130).
fn oidc_refresh_failure_is_offline(error: &MsalError) -> bool {
    matches!(error, MsalError::RequestFailed(_))
}

/// Whether the background refresh may exchange the refresh token again.
fn oidc_refresh_retry_due(retry_after: Option<SystemTime>, now: SystemTime) -> bool {
    retry_after.is_none_or(|deadline| now >= deadline)
}

fn oidc_refresh_failure_state(error: &MsalError) -> UserTokenState {
    if oidc_refresh_token_rejected(error) {
        UserTokenState::NotFound
    } else {
        UserTokenState::UseCached
    }
}

/// Order the refresh tokens to try for an online Hello PIN authentication:
/// the in-memory token first, because a background refresh rotates it without
/// re-sealing, then the sealed token if it differs.
fn oidc_hello_refresh_token_candidates(
    in_memory: Option<String>,
    sealed: Option<String>,
) -> Vec<String> {
    let mut candidates: Vec<String> = in_memory.into_iter().collect();
    if let Some(sealed) = sealed {
        if !candidates.contains(&sealed) {
            candidates.push(sealed);
        }
    }
    candidates
}

/// Cache the refresh token returned by a refresh-token exchange in memory.
/// A rotating IdP has already revoked the token that was presented, so this
/// runs before any later step can fail and leave the revoked token cached.
async fn oidc_cache_refresh_token(
    refresh_cache: &RefreshCache,
    account_id: &str,
    token: &OidcTokenResponse,
) {
    if let Some(refresh_token) = token.refresh_token() {
        refresh_cache
            .add(
                account_id,
                &RefreshCacheEntry::RefreshToken(refresh_token.secret().to_string()),
            )
            .await;
    }
}

pub struct OidcBrowserFlow {
    redirect: RedirectUrl,
    csrf: CsrfToken,
    pkce: PkceCodeVerifier,
    nonce: Nonce,
    expires: Instant,
}

pub struct OidcApplication {
    client: Mutex<Option<OidcDelayedInit>>,
}

impl OidcApplication {
    #[instrument(level = "debug", skip_all)]
    pub fn new() -> Self {
        Self {
            client: Mutex::new(None),
        }
    }

    #[instrument(level = "debug", skip_all)]
    pub async fn with_init(config: &HimmelblauConfig, domain: &str) -> Result<Self, IdpError> {
        let app = Self::new();
        app.delayed_init(&Mutex::new(config.clone()), domain)
            .await?;
        Ok(app)
    }

    #[instrument(level = "debug", skip_all)]
    async fn delayed_init(
        &self,
        config: &Mutex<HimmelblauConfig>,
        domain: &str,
    ) -> Result<(), IdpError> {
        let init = self.client.lock().await.is_some();
        if !init {
            let client_id = {
                let config = config.lock().await;
                ClientId::new(config.get_app_id(domain).ok_or_else(|| {
                    error!(
                        "Missing OIDC client ID in config: `[global] app_id` required for OIDC auth"
                    );
                    IdpError::BadRequest
                })?)
            };

            let issuer_url = {
                let config = config.lock().await;
                IssuerUrl::new(config.get_oidc_issuer_url().ok_or_else(|| {
                    error!("Missing OIDC issuer URL in config");
                    IdpError::BadRequest
                })?)
                .map_err(|e| {
                    error!(
                        ?e,
                        "Invalid OIDC issuer URL: {:?}",
                        config.get_oidc_issuer_url()
                    );
                    IdpError::BadRequest
                })?
            };

            let request_timeout = config.lock().await.get_request_timeout();
            let http_client = reqwest::ClientBuilder::new()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(std::time::Duration::from_secs(request_timeout / 2))
                .timeout(std::time::Duration::from_secs(request_timeout))
                .build()
                .map_err(|e| {
                    error!(?e, "Failed to build HTTP client for OIDC");
                    IdpError::BadRequest
                })?;

            // Discover provider metadata (includes our custom device endpoint field).
            let provider_metadata =
                DeviceProviderMetadata::discover_async(issuer_url, &http_client)
                    .await
                    .map_err(|e| {
                        error!(?e, "Failed to discover OIDC provider metadata");
                        IdpError::BadRequest
                    })?;
            let authorization_endpoint = provider_metadata.authorization_endpoint().to_string();
            let openid_configuration_url = format!(
                "{}/.well-known/openid-configuration",
                provider_metadata.issuer().as_str().trim_end_matches('/')
            );

            // Only offer password-only (ROPC) auth if the provider advertises the
            // `password` grant. If the field is absent, treat it as unsupported.
            let password_grant_supported = provider_metadata
                .grant_types_supported()
                .map(|grants| grants.contains(&CoreGrantType::Password))
                .unwrap_or(false);

            let device_endpoint = provider_metadata
                .additional_metadata()
                .device_authorization_endpoint
                .clone();

            let configured_device_endpoint =
                config.lock().await.get_oidc_device_authorization_endpoint();

            // Create a public client: pass None for the client secret.
            // Whether this works depends on provider configuration. Many support it.
            let device_endpoint =
                resolve_device_authorization_endpoint(device_endpoint, configured_device_endpoint)
                    .ok_or_else(|| {
                        debug!("OIDC device authorization endpoint is not available");
                        IdpError::BadRequest
                    })?;
            let client = CoreClient::from_provider_metadata(provider_metadata, client_id, None)
                .set_device_authorization_url(device_endpoint)
                .set_auth_type(AuthType::RequestBody);

            // Store provider initialization
            self.client.lock().await.replace(OidcDelayedInit {
                client,
                http_client,
                authorization_endpoint,
                openid_configuration_url,
                password_grant_supported,
            });
        }
        Ok(())
    }

    #[instrument(level = "debug", skip_all)]
    pub async fn initiate_device_flow(
        &self,
    ) -> Result<DeviceAuthorizationResponse<EmptyExtraDeviceAuthorizationFields>, MsalError> {
        let scopes = [
            Scope::new("openid".to_string()),
            Scope::new("profile".to_string()),
            Scope::new("email".to_string()),
            Scope::new("offline_access".to_string()),
        ];
        if let Some(delayed_init) = &*self.client.lock().await {
            let device_url = delayed_init.client.device_authorization_url().url().clone();

            let client_id = delayed_init.client.client_id().as_str();
            let scope = scopes
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(" ");

            #[derive(Serialize)]
            struct DeviceAuthorizationRequestBody<'a> {
                client_id: &'a str,
                scope: &'a str,
            }

            let body = DeviceAuthorizationRequestBody {
                client_id,
                scope: &scope,
            };

            let resp = delayed_init
                .http_client
                .post(device_url)
                .header(reqwest::header::ACCEPT, "application/json")
                .form(&body)
                .send()
                .await
                .map_err(|e| {
                    error!(%e, "Error requesting device code");
                    MsalError::RequestFailed(format!("HTTP error during device code request: {e}"))
                })?;

            let status = resp.status();
            let bytes = resp.bytes().await.map_err(|e| {
                error!(%e, "Error reading device code response body");
                MsalError::GeneralFailure("Failed to acquire device code".to_string())
            })?;

            if status.is_success() {
                parse_device_authorization_response(&bytes).map_err(|e| {
                    error!(?e, "Error parsing device authorization response");
                    e
                })
            } else {
                #[derive(Deserialize)]
                struct DeviceAuthorizationError {
                    error: String,
                }

                let error_code = serde_json::from_slice::<DeviceAuthorizationError>(&bytes)
                    .ok()
                    .and_then(|response| match response.error.as_str() {
                        "invalid_request" => Some("invalid_request"),
                        "invalid_client" => Some("invalid_client"),
                        "unauthorized_client" => Some("unauthorized_client"),
                        "invalid_scope" => Some("invalid_scope"),
                        "unsupported_grant_type" => Some("unsupported_grant_type"),
                        _ => None,
                    });
                let message = match error_code {
                    Some(code) => {
                        format!("HTTP error during device code request: {status} ({code})")
                    }
                    None => format!("HTTP error during device code request: {status}"),
                };
                error!(%message, "Error requesting device code");
                Err(MsalError::RequestFailed(message))
            }
        } else {
            Err(MsalError::RequestFailed(
                "OIDC client not initialized".to_string(),
            ))
        }
    }

    async fn begin_browser_auth(
        &self,
        redirect: String,
        account_id: &str,
    ) -> Option<(AuthRequest, AuthCredHandler)> {
        greeter_browser::redirect_endpoint(&redirect)?;
        let redirect = RedirectUrl::new(redirect).ok()?;
        let initialized = self.client.lock().await;
        let client = &initialized.as_ref()?.client;
        let (challenge, pkce) = PkceCodeChallenge::new_random_sha256();
        let (url, csrf, nonce) = client
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                CsrfToken::new_random,
                Nonce::new_random,
            )
            .set_redirect_uri(std::borrow::Cow::Borrowed(&redirect))
            .set_pkce_challenge(challenge)
            .add_extra_param("login_hint", account_id)
            .add_extra_param("prompt", "login")
            .add_scope(Scope::new("profile".into()))
            .add_scope(Scope::new("email".into()))
            .add_scope(Scope::new("offline_access".into()))
            .url();
        if url.scheme() != "https" {
            return None;
        }
        let (request, expires) =
            greeter_browser::Challenge::new(url.into(), redirect.as_str().into());
        let handler = OidcBrowserFlow {
            redirect,
            csrf,
            pkce,
            nonce,
            expires,
        };
        Some((
            AuthRequest::BrowserSignIn(request),
            AuthCredHandler::OidcBrowser(Box::new(handler)),
        ))
    }

    async fn redeem_browser_code(
        &self,
        flow: OidcBrowserFlow,
        callback: &greeter_browser::Callback,
    ) -> Option<(OidcTokenResponse, SubjectIdentifier)> {
        if Instant::now() >= flow.expires {
            return None;
        }
        let code = greeter_browser::authorization_code(
            &callback.0,
            flow.redirect.as_str(),
            flow.csrf.secret(),
        )?;
        let initialized = self.client.lock().await;
        let initialized = initialized.as_ref()?;
        let token = initialized
            .client
            .exchange_code(AuthorizationCode::new(code))
            .ok()?
            .set_redirect_uri(std::borrow::Cow::Borrowed(&flow.redirect))
            .set_pkce_verifier(flow.pkce)
            .request_async(&initialized.http_client)
            .await
            .ok()?;
        let claims = token
            .id_token()?
            .claims(&initialized.client.id_token_verifier(), &flow.nonce)
            .ok()?;
        let subject = claims.subject().clone();
        Some((token, subject))
    }

    /// Whether the provider advertises the OAuth2 `password` (ROPC) grant.
    /// Returns false if the client has not been initialized yet.
    #[instrument(level = "debug", skip_all)]
    pub async fn password_grant_supported(&self) -> bool {
        match &*self.client.lock().await {
            Some(delayed_init) => delayed_init.password_grant_supported,
            None => false,
        }
    }

    /// Acquire a token using the OAuth2 Resource Owner Password Credentials
    /// (ROPC) grant. Uses the openidconnect/oauth2 client's own request builder
    /// (like `initiate_device_flow`); ROPC has no polling, so no hand-rolled POST
    /// is needed. Errors are reduced to a reject-vs-fallback decision for the
    /// caller (see `RopcError`).
    #[instrument(level = "debug", skip_all)]
    pub(crate) async fn acquire_token_by_password(
        &self,
        username: &str,
        password: &str,
    ) -> Result<OidcTokenResponse, RopcError> {
        let scopes = vec![
            Scope::new("openid".to_string()),
            Scope::new("profile".to_string()),
            Scope::new("email".to_string()),
            Scope::new("offline_access".to_string()),
        ];
        let guard = self.client.lock().await;
        let delayed_init = guard
            .as_ref()
            .ok_or_else(|| RopcError::Fallback("OIDC client not initialized".to_string()))?;

        // Bind the credentials to locals so they outlive the borrowing request.
        // NOTE: ResourceOwnerPassword owns a plain String and does not zeroize on
        // drop (oauth2 5.0.0), so this copy of the plaintext is the residual one we
        // cannot scrub without patching the crate. Callers wrap their own copies in
        // Zeroizing.
        let ropc_username = ResourceOwnerUsername::new(username.to_string());
        let ropc_password = ResourceOwnerPassword::new(password.to_string());
        let req = delayed_init
            .client
            .exchange_password(&ropc_username, &ropc_password)
            .map_err(|e| RopcError::Fallback(format!("token endpoint unavailable: {e}")))?
            .add_scopes(scopes);

        match req.request_async(&delayed_init.http_client).await {
            Ok(token) => Ok(token),
            Err(RequestTokenError::ServerResponse(resp)) => {
                if ropc_is_invalid_credentials(resp.error_description().map(|s| s.as_str())) {
                    Err(RopcError::InvalidCredentials)
                } else {
                    Err(RopcError::Fallback(resp.to_string()))
                }
            }
            Err(e) => Err(RopcError::Fallback(format!("{e}"))),
        }
    }

    #[instrument(level = "debug", skip_all)]
    pub async fn acquire_token_by_device_flow(
        &self,
        flow: &DeviceAuthorizationResponse<EmptyExtraDeviceAuthorizationFields>,
    ) -> Result<OidcTokenResponse, MsalError> {
        if let Some(delayed_init) = &*self.client.lock().await {
            // Try to get the token endpoint URL from the oauth2 Client
            let token_url = delayed_init
                .client
                .token_uri()
                .map(|u| u.url().clone())
                .ok_or_else(|| {
                    MsalError::GeneralFailure("OIDC client missing token endpoint URL".to_string())
                })?;

            // Pull the device_code + client_id out in string form
            let device_code = flow.device_code().secret().clone();
            let client_id = delayed_init.client.client_id().as_str().to_owned();

            #[derive(Serialize)]
            struct DeviceAccessTokenRequest<'a> {
                grant_type: &'static str,
                device_code: &'a str,
                client_id: &'a str,
            }

            let body = DeviceAccessTokenRequest {
                grant_type: "urn:ietf:params:oauth:grant-type:device_code",
                device_code: &device_code,
                client_id: &client_id,
            };

            // Single HTTP POST – no polling or sleeping.
            let resp = delayed_init
                .http_client
                .post(token_url)
                .header(reqwest::header::ACCEPT, "application/json")
                .form(&body)
                .send()
                .await
                .map_err(|e| {
                    MsalError::GeneralFailure(format!(
                        "Failed to send device access token request: {e}"
                    ))
                })?;
            let status = resp.status();
            let bytes = resp.bytes().await.map_err(|e| {
                MsalError::GeneralFailure(format!(
                    "Failed to read device access token response body: {e}"
                ))
            })?;
            if status.is_success() {
                serde_json::from_slice::<OidcTokenResponse>(&bytes).map_err(|e| {
                    MsalError::GeneralFailure(format!(
                        "Failed to parse device access token response: {e}"
                    ))
                })
            } else {
                // Not a success token; interpret as device-flow error.
                #[derive(Deserialize, Debug)]
                struct DeviceAccessTokenErrorResponse {
                    error: String,
                    #[allow(dead_code)]
                    error_description: Option<String>,
                }

                let err: DeviceAccessTokenErrorResponse =
                    serde_json::from_slice(&bytes).map_err(|e| {
                        error!(
                            ?e,
                            status = ?status,
                            body = %String::from_utf8_lossy(&bytes),
                            "Unexpected device access token response"
                        );
                        MsalError::GeneralFailure(format!(
                            "Failed to parse device access token error response: {e}"
                        ))
                    })?;

                match err.error.as_str() {
                    // These mean "keep polling" in RFC 8628; we just surface that
                    // to the caller instead of sleeping in here.
                    "authorization_pending" | "slow_down" => {
                        debug!(
                            error = %err.error,
                            desc = ?err.error_description,
                            "Device flow still pending; caller should poll again later",
                        );
                        Err(MsalError::MFAPollContinue)
                    }
                    "access_denied" => {
                        error!(
                            desc = ?err.error_description,
                            "User denied authorization during device flow"
                        );
                        Err(MsalError::GeneralFailure(
                            "User denied authorization during device flow".to_string(),
                        ))
                    }
                    "expired_token" => {
                        error!(
                            desc = ?err.error_description,
                            "Device code expired during device flow"
                        );
                        Err(MsalError::GeneralFailure(
                            "Device code expired during device flow".to_string(),
                        ))
                    }
                    other => {
                        error!(
                            error = %other,
                            desc = ?err.error_description,
                            status = ?status,
                            "Device flow failed with unexpected error"
                        );
                        Err(MsalError::GeneralFailure(format!(
                            "Device flow failed with error: {}",
                            other
                        )))
                    }
                }
            }
        } else {
            Err(MsalError::RequestFailed(
                "OIDC client not initialized".to_string(),
            ))
        }
    }

    #[instrument(level = "debug", skip_all)]
    pub async fn acquire_token_by_refresh_token(
        &self,
        refresh_token: &str,
        scopes: Vec<&str>,
    ) -> Result<OidcTokenResponse, MsalError> {
        if let Some(delayed_init) = &*self.client.lock().await {
            // Token endpoint
            let token_url = delayed_init
                .client
                .token_uri()
                .map(|u| u.url().clone())
                .ok_or_else(|| {
                    MsalError::GeneralFailure("OIDC client missing token endpoint URL".to_string())
                })?;

            // Client id as string (used for public clients; confidential clients may also require secret)
            let client_id = delayed_init.client.client_id().as_str().to_owned();

            // Space-separated scopes per OAuth2
            let scope_string = scopes.join(" ");

            #[derive(Serialize)]
            struct RefreshTokenRequest<'a> {
                grant_type: &'static str,
                refresh_token: &'a str,
                client_id: &'a str,
                #[serde(skip_serializing_if = "str::is_empty")]
                scope: &'a str,
            }

            let body = RefreshTokenRequest {
                grant_type: "refresh_token",
                refresh_token,
                client_id: &client_id,
                scope: &scope_string,
            };

            let resp = delayed_init
                .http_client
                .post(token_url)
                .header(reqwest::header::ACCEPT, "application/json")
                .form(&body)
                .send()
                .await
                .map_err(|e| MsalError::RequestFailed(e.to_string()))?;

            let status = resp.status();
            let bytes = resp.bytes().await.map_err(|e| {
                MsalError::GeneralFailure(format!(
                    "Failed to read refresh token response body: {e}"
                ))
            })?;

            oidc_refresh_token_response(status, &bytes)
        } else {
            Err(MsalError::RequestFailed(
                "OIDC client not initialized".to_string(),
            ))
        }
    }

    #[instrument(level = "debug", skip_all)]
    async fn user_token_from_oidc(
        &self,
        token: &openidconnect::core::CoreTokenResponse,
        shell: String,
        idmap: &Mutex<Idmap>,
        tenant_id: &Uuid,
        account_id_claims: &[String],
        strip_at_suffix: bool,
        expected_subject: Option<&SubjectIdentifier>,
    ) -> Result<UserToken, IdpError> {
        let access_token = token.access_token();
        let (userinfo, mut group_claims): (OidcUserInfoClaims, Vec<String>) =
            if let Some(delayed_init) = &*self.client.lock().await {
                oidc_userinfo_from_claims(delayed_init, access_token).await?
            } else {
                error!("OIDC client not initialized");
                return Err(IdpError::BadRequest);
            };
        if expected_subject.is_some_and(|subject| subject != userinfo.subject()) {
            return Err(IdpError::BadRequest);
        }
        group_claims.sort();
        group_claims.dedup();

        let mut claims = serde_json::to_value(&userinfo).map_err(|_| IdpError::BadRequest)?;
        claims["groups"] = serde_json::json!(group_claims);
        oidc_user_token_from_claims(
            &claims,
            shell,
            idmap,
            tenant_id,
            account_id_claims,
            strip_at_suffix,
        )
        .await
    }
}

impl Default for OidcApplication {
    fn default() -> Self {
        Self::new()
    }
}

pub struct OidcProvider {
    config: Arc<Mutex<HimmelblauConfig>>,
    idmap: Arc<Mutex<Idmap>>,
    pub(crate) state: Arc<Mutex<CacheState>>,
    /// After a refresh token exchange for an account failed with an HTTP
    /// answer, the background refresh waits until this time before it
    /// exchanges that account's token again. Unlike `state`, it never enables
    /// offline authentication.
    refresh_retry_after: Arc<Mutex<HashMap<String, SystemTime>>>,
    client: OidcApplication,
    pub(crate) refresh_cache: Arc<RefreshCache>,
    pub(crate) bad_pin_counter: Arc<BadPinCounter>,
    domain: String,
}

impl OidcProvider {
    #[instrument(level = "debug", skip_all)]
    pub fn new(
        cfg: &Arc<Mutex<HimmelblauConfig>>,
        domain: &str,
        idmap: &Arc<Mutex<Idmap>>,
    ) -> Result<Self, IdpError> {
        Ok(Self {
            config: cfg.clone(),
            idmap: idmap.clone(),
            state: Arc::new(Mutex::new(CacheState::OfflineNextCheck(SystemTime::now()))),
            refresh_retry_after: Arc::new(Mutex::new(HashMap::new())),
            client: OidcApplication::new(),
            refresh_cache: Arc::new(RefreshCache::new()),
            bad_pin_counter: Arc::new(BadPinCounter::new()),
            domain: domain.to_string(),
        })
    }

    /// Suspend background refreshes for `account_id` after an HTTP failure.
    async fn back_off_refresh(&self, account_id: &str) {
        let now = SystemTime::now();
        let mut retry_after = self.refresh_retry_after.lock().await;
        retry_after.retain(|_, deadline| *deadline > now);
        retry_after.insert(account_id.to_lowercase(), now + OFFLINE_NEXT_CHECK);
    }

    async fn clear_refresh_backoff(&self, account_id: &str) {
        self.refresh_retry_after
            .lock()
            .await
            .remove(&account_id.to_lowercase());
    }

    async fn refresh_retry_due(&self, account_id: &str) -> bool {
        let retry_after = self
            .refresh_retry_after
            .lock()
            .await
            .get(&account_id.to_lowercase())
            .copied();
        oidc_refresh_retry_due(retry_after, SystemTime::now())
    }

    #[instrument(level = "debug", skip_all)]
    async fn tenant_id(&self) -> Result<Uuid, IdpError> {
        let issuer = self
            .config
            .lock()
            .await
            .get_oidc_issuer_url()
            .ok_or_else(|| {
                error!("Missing OIDC issuer URL in config");
                IdpError::BadRequest
            })?;
        Ok(Uuid::new_v5(&HIMMELBLAU_OIDC_NAMESPACE, issuer.as_bytes()))
    }

    #[instrument(level = "debug", skip(self))]
    async fn attempt_online(&self, now: SystemTime) -> bool {
        if (self.delayed_init().await).is_err() {
            // Initialization failed. Report that the system is offline. We
            // can't proceed with initialization until the system is online.
            info!("Network down detected");
            let mut state = self.state.lock().await;
            *state = CacheState::OfflineNextCheck(SystemTime::now() + OFFLINE_NEXT_CHECK);
            return false;
        }
        let (authorization_endpoint, openid_configuration_url) =
            match self.client.client.lock().await.as_ref() {
                Some(init) => (
                    init.authorization_endpoint.clone(),
                    init.openid_configuration_url.clone(),
                ),
                None => {
                    error!("OIDC client not initialized");
                    let mut state = self.state.lock().await;
                    *state = CacheState::OfflineNextCheck(now + OFFLINE_NEXT_CHECK);
                    return false;
                }
            };

        let request_timeout = self.config.lock().await.get_request_timeout();
        let client = match build_online_probe_client(
            request_timeout,
            reqwest::redirect::Policy::default(),
        ) {
            Ok(c) => c,
            Err(e) => {
                error!(?e, "Failed to build HTTP client for online check");
                let mut state = self.state.lock().await;
                *state = CacheState::OfflineNextCheck(now + OFFLINE_NEXT_CHECK);
                return false;
            }
        };

        // First try the authorization endpoint
        match client.get(&authorization_endpoint).send().await {
            Ok(resp) => {
                if resp.status().is_success() {
                    debug!("provider is now online");
                    let mut state = self.state.lock().await;
                    *state = CacheState::Online;
                    return true;
                }
                // Authorization endpoint returned non-success (e.g., Keycloak returns 400).
                // Fallback to the openid-configuration URL which should always respond.
                debug!(
                    ?authorization_endpoint,
                    status = %resp.status(),
                    "Authorization endpoint returned non-success, trying openid-configuration"
                );
            }
            Err(err) => {
                // Network error - provider is definitely offline
                error!(?err, ?authorization_endpoint, "Provider online failed");
                let mut state = self.state.lock().await;
                *state = CacheState::OfflineNextCheck(now + OFFLINE_NEXT_CHECK);
                return false;
            }
        }

        // Fallback: try the .well-known/openid-configuration URL
        match client.get(&openid_configuration_url).send().await {
            Ok(resp) => {
                if resp.status().is_success() {
                    debug!("provider is now online (via openid-configuration)");
                    let mut state = self.state.lock().await;
                    *state = CacheState::Online;
                    return true;
                } else {
                    error!(
                        ?openid_configuration_url,
                        "Provider online failed: {}",
                        resp.status()
                    );
                    let mut state = self.state.lock().await;
                    *state = CacheState::OfflineNextCheck(now + OFFLINE_NEXT_CHECK);
                    return false;
                }
            }
            Err(err) => {
                error!(?err, ?openid_configuration_url, "Provider online failed");
                let mut state = self.state.lock().await;
                *state = CacheState::OfflineNextCheck(now + OFFLINE_NEXT_CHECK);
                return false;
            }
        }
    }

    #[instrument(level = "debug", skip_all)]
    async fn delayed_init(&self) -> Result<(), IdpError> {
        // The purpose of this function is to delay initialization as long as
        // possible. This permits the daemon to start, without requiring we be
        // connected to the internet. This way we can send messages to the user
        // via PAM indicating that the network is down.
        let init = self.client.client.lock().await.is_some();
        if !init {
            // Initialize the idmap range
            let tenant_id = self.tenant_id().await?.to_string();
            let range = self.config.lock().await.get_idmap_range(&self.domain);
            let mut idmap = self.idmap.lock().await;
            idmap
                .add_gen_domain(&self.domain, &tenant_id, range)
                .map_err(|e| {
                    error!("Failed adding the idmap domain: {}", e);
                    IdpError::BadRequest
                })?;
            drop(idmap);

            self.client.delayed_init(&self.config, &self.domain).await?;
        }
        Ok(())
    }

    async fn orchestrator_config(&self) -> OidcOrchestratorConfig {
        let (enabled, socket_path, provider, timeout_secs, poll_interval_secs) = {
            let cfg = self.config.lock().await;
            (
                cfg.get_experimental_orchestrator_enabled(),
                cfg.get_orchestrator_socket(),
                cfg.get_orchestrator_provider(),
                cfg.get_orchestrator_timeout_secs(),
                cfg.get_orchestrator_poll_secs(),
            )
        };

        if enabled {
            debug!(
                socket = %socket_path,
                provider = ?provider,
                timeout_secs,
                poll_interval_secs,
                "OIDC orchestrator integration is enabled"
            );
        }

        OidcOrchestratorConfig {
            enabled,
            socket_path,
            provider,
            timeout: Duration::from_secs(timeout_secs.max(1)),
            poll_interval_secs: poll_interval_secs.max(1),
        }
    }

    async fn maybe_start_orchestrator_flow(
        &self,
        account_id: &str,
        dag_details: &OauthDeviceAuthResponse<EmptyExtraDeviceAuthorizationFields>,
    ) -> Result<Option<(AuthRequest, AuthCredHandler)>, IdpError> {
        let cfg = self.orchestrator_config().await;
        if !cfg.enabled {
            debug!(account_id = %account_id, "Orchestrator disabled; using direct OIDC device flow");
            return Ok(None);
        }

        let dag_auth_url = dag_details
            .verification_uri_complete()
            .map(|complete| complete.secret().to_string())
            .unwrap_or_else(|| dag_details.verification_uri().to_string());
        let dag_user_code = Some(dag_details.user_code().secret().to_string());
        let (_, dag_json) = mfa_from_oidc_device(dag_details)?;
        debug!(
            account_id = %account_id,
            provider = ?cfg.provider,
            dag_poll_interval_secs = dag_details.interval().as_secs(),
            dag_expires_in_secs = dag_details.expires_in().as_secs(),
            has_verification_uri_complete = dag_details.verification_uri_complete().is_some(),
            "Prepared DAG details for orchestrator start"
        );

        let issuer_url = self.config.lock().await.get_oidc_issuer_url();
        let Some(extra_data) = orchestrator_try_start(
            &cfg,
            account_id,
            issuer_url,
            Some(dag_auth_url),
            dag_user_code,
            Some(dag_json),
        )
        .await?
        else {
            debug!(
                account_id = %account_id,
                provider = ?cfg.provider,
                "Orchestrator flow not started; continuing with direct OIDC MFA"
            );
            return Ok(None);
        };

        let OidcMfaExtraData::Orchestrator { state } = extra_data else {
            return Ok(None);
        };

        let auth_request =
            auth_request_from_orchestrator_inputs(&state.required_inputs, cfg.poll_interval_secs);
        debug!(
            session_id = %state.session_id,
            account_id = %account_id,
            required_input_count = state.required_inputs.len(),
            required_inputs = ?orchestrator_required_inputs_summary(&state.required_inputs),
            selected_auth_request = auth_request_kind(&auth_request),
            poll_interval_secs = cfg.poll_interval_secs,
            "Orchestrator flow started successfully"
        );
        let serialized = serialize_oidc_mfa_extra_data(&OidcMfaExtraData::Orchestrator { state })?;

        Ok(Some((
            auth_request,
            AuthCredHandler::MFA {
                flow: Box::new(MFAAuthContinue {
                    polling_interval: Some(cfg.poll_interval_secs.saturating_mul(1000)),
                    ..Default::default()
                }),
                password: None,
                extra_data: Some(serialized),
                reauth_hello_pin: None,
            },
        )))
    }

    async fn begin_gdm_browser_auth(
        &self,
        account_id: &str,
    ) -> Option<(AuthRequest, AuthCredHandler)> {
        let cfg = self.config.lock().await;
        if cfg.get_enable_experimental_mfa() {
            return None;
        }
        let redirect = cfg.get_oidc_redirect_uri();
        drop(cfg);
        self.client.begin_browser_auth(redirect, account_id).await
    }

    async fn initiate_device_or_orchestrator_auth(
        &self,
        account_id: &str,
    ) -> Result<(AuthRequest, AuthCredHandler), IdpError> {
        let device_flow = self.client.initiate_device_flow().await.map_err(|e| {
            error!(?e, "Failed to initiate device flow");
            IdpError::BadRequest
        })?;

        if let Some(orchestrator_flow) = self
            .maybe_start_orchestrator_flow(account_id, &device_flow)
            .await?
        {
            return Ok(orchestrator_flow);
        }

        let (flow, extra_data) = mfa_from_oidc_device(&device_flow)?;

        let extra_data = serialize_oidc_mfa_extra_data(&OidcMfaExtraData::DeviceFlow {
            dag_json: extra_data,
        })?;

        let polling_interval = flow.polling_interval.unwrap_or(5000);
        Ok((
            AuthRequest::MFAPoll {
                enrollment: None,
                msg: flow.msg.clone(),
                polling_interval: polling_interval / 1000,
                show_push_hint: false,
            },
            AuthCredHandler::MFA {
                flow: Box::new(flow),
                password: None,
                extra_data: Some(extra_data),
                reauth_hello_pin: None,
            },
        ))
    }

    async fn finalize_mfa_success(
        &self,
        account_id: &str,
        no_hello_pin: bool,
        cred_handler: &mut AuthCredHandler,
        keystore: &mut (impl KeyStoreTxn + Send),
        token: OidcTokenResponse,
        validated_password: Option<Zeroizing<String>>,
        expected_subject: Option<&SubjectIdentifier>,
    ) -> Result<(AuthResult, AuthCacheAction), IdpError> {
        let has_refresh_token = token.refresh_token().is_some();
        match self
            .token_validate(account_id, &token, expected_subject)
            .await
        {
            Ok(AuthResult::Success { token: token2 }) => {
                let hello_enabled = self.config.lock().await.get_enable_hello();
                let hello_key_missing = self.fetch_hello_key(account_id, keystore).is_err();

                let result = if oidc_should_prompt_hello_setup(
                    hello_enabled,
                    no_hello_pin,
                    hello_key_missing,
                    has_refresh_token,
                ) {
                    *cred_handler = AuthCredHandler::SetupPin {
                        token: Box::new(None),
                    };
                    AuthResult::Next(AuthRequest::SetupPin {
                        msg: tr("Set up a PIN\nA Hello PIN is a fast, secure way to sign in to your device, apps, and services."),
                    })
                } else {
                    if !hello_enabled || no_hello_pin {
                        info!("Skipping Hello enrollment because it is disabled");
                    } else if !hello_key_missing {
                        debug!("Skipping Hello enrollment because Hello is already configured");
                    } else if !has_refresh_token {
                        warn!("Skipping Hello enrollment because OIDC response did not include a refresh token");
                    }
                    AuthResult::Success { token: token2 }
                };

                let action = validated_password_cache_action(
                    &result,
                    self.config.lock().await.get_offline_breakglass_enabled(),
                    validated_password.as_ref().map(|c| c.as_str()),
                );
                Ok((result, action))
            }
            Ok(auth_result) => Ok((auth_result, AuthCacheAction::None)),
            Err(e) => Err(e),
        }
    }

    impl_himmelblau_hello_key_helpers!();

    #[instrument(level = "debug", skip_all)]
    async fn token_validate(
        &self,
        account_id: &str,
        token: &OidcTokenResponse,
        expected_subject: Option<&SubjectIdentifier>,
    ) -> Result<AuthResult, IdpError> {
        let tenant_id = self.tenant_id().await?;
        let (shell, account_id_claims, strip_at_suffix) = {
            let config = self.config.lock().await;
            (
                config.get_shell(None),
                config.get_oidc_account_id_claims(),
                config.get_oidc_account_id_strip_at_suffix(),
            )
        };
        let token2 = self
            .client
            .user_token_from_oidc(
                token,
                shell,
                self.idmap.as_ref(),
                &tenant_id,
                &account_id_claims,
                strip_at_suffix,
                expected_subject,
            )
            .await?;
        if account_id.to_string().to_lowercase() != token2.name.to_string().to_lowercase() {
            let msg = tr_fmt(
                "Authenticated user {uuid} does not match requested user",
                &[("uuid", token2.uuid.to_string())],
            );
            error!(msg);
            return Ok(AuthResult::Denied(msg));
        }
        info!("Authentication successful for user '{}'", token2.uuid);
        if let Some(refresh_token) = token.refresh_token() {
            debug!("Caching refresh token for user '{}'", token2.uuid);
            self.refresh_cache
                .add(
                    account_id,
                    &RefreshCacheEntry::RefreshToken(refresh_token.secret().to_string()),
                )
                .await;
        }
        Ok(AuthResult::Success {
            token: token2.clone(),
        })
    }
}

#[async_trait]
impl IdProvider for OidcProvider {
    #[instrument(level = "debug", skip(self, _tpm))]
    async fn check_online(&self, _tpm: &mut tpm::provider::BoxedDynTpm, now: SystemTime) -> bool {
        impl_check_online!(self, now)
    }

    #[instrument(level = "debug", skip_all)]
    async fn probe_online(&self, _account_id: Option<&str>, now: SystemTime) -> bool {
        impl_probe_online!(self, now)
    }

    #[instrument(level = "debug", skip_all)]
    async fn unix_user_get<D: KeyStoreTxn + Send>(
        &self,
        id: &Id,
        token: Option<&UserToken>,
        _keystore: &mut D,
        _tpm: &mut tpm::provider::BoxedDynTpm,
        _machine_key: &tpm::structures::StorageKey,
    ) -> Result<UserTokenState, IdpError> {
        if (self.delayed_init().await).is_err() {
            // Initialization failed. Report that the system is offline. We
            // can't proceed with initialization until the system is online.
            info!("Network down detected");
            let mut state = self.state.lock().await;
            *state = CacheState::OfflineNextCheck(SystemTime::now() + OFFLINE_NEXT_CHECK);
            return Ok(UserTokenState::UseCached);
        }

        let account_id = match id {
            Id::Name(account_id) => account_id,
            _ => match token {
                Some(tok) => &tok.name,
                None => {
                    return Ok(UserTokenState::UseCached);
                }
            },
        };

        // Existing OIDC users must only be refreshed from authenticated
        // provider data. The synthetic token below is suitable for resolving a
        // user before their first authentication, but replacing a cached token
        // with it would discard the group claims used by pam_allow_groups.
        if token.is_some() {
            if !self.refresh_retry_due(account_id).await {
                debug!(
                    "OIDC refresh for '{}' failed recently; retaining cached claims",
                    account_id
                );
                return Ok(UserTokenState::UseCached);
            }
            let refresh_token = match self.refresh_cache.refresh_token(account_id).await {
                Ok(RefreshCacheEntry::RefreshToken(refresh_token)) => refresh_token,
                Ok(RefreshCacheEntry::Prt(_)) => {
                    error!(
                        "Unexpected PRT cache entry while refreshing generic OIDC user '{}'",
                        account_id
                    );
                    return Ok(UserTokenState::UseCached);
                }
                Err(e) => {
                    debug!(
                        ?e,
                        "No authenticated refresh token available for cached OIDC user '{}'",
                        account_id
                    );
                    return Ok(UserTokenState::UseCached);
                }
            };

            let refreshed = match self
                .client
                .acquire_token_by_refresh_token(&refresh_token, vec![])
                .await
            {
                Ok(refreshed) => {
                    self.clear_refresh_backoff(account_id).await;
                    // An IdP that rotates refresh tokens has revoked the old
                    // one now. Keep the new one even if rebuilding the user
                    // below fails, or the next exchange is rejected.
                    oidc_cache_refresh_token(&self.refresh_cache, account_id, &refreshed).await;
                    refreshed
                }
                Err(e) => {
                    let state = oidc_refresh_failure_state(&e);
                    if matches!(&state, UserTokenState::UseCached) {
                        match &e {
                            MsalError::RequestFailed(msg) => {
                                let url = extract_base_url!(msg);
                                info!(
                                    ?url,
                                    "Network down while refreshing authenticated OIDC user '{}'; retaining cached claims",
                                    account_id
                                );
                            }
                            _ => {
                                error!(
                                    ?e,
                                    "OIDC refresh failed for authenticated user '{}'; retaining cached claims",
                                    account_id
                                );
                            }
                        }
                        if oidc_refresh_failure_is_offline(&e) {
                            let mut cache_state = self.state.lock().await;
                            *cache_state = CacheState::OfflineNextCheck(
                                SystemTime::now() + OFFLINE_NEXT_CHECK,
                            );
                        } else {
                            // The IdP answered, so stay online, but do not
                            // repeat the exchange on every lookup.
                            self.back_off_refresh(account_id).await;
                        }
                    } else {
                        self.clear_refresh_backoff(account_id).await;
                        error!(
                            ?e,
                            "OIDC refresh token was rejected for '{}'; invalidating cached user",
                            account_id
                        );
                    }
                    return Ok(state);
                }
            };

            return match self.token_validate(account_id, &refreshed, None).await {
                Ok(AuthResult::Success { token }) => Ok(UserTokenState::Update(token)),
                Ok(AuthResult::Denied(msg)) => {
                    error!(
                        %msg,
                        "Refreshed OIDC identity did not match cached user '{}'; invalidating cached user",
                        account_id
                    );
                    self.refresh_cache.remove_refresh_token(account_id).await;
                    Ok(UserTokenState::NotFound)
                }
                Ok(AuthResult::Next(_)) => {
                    error!(
                        "Unexpected continuation while refreshing cached OIDC user '{}'; retaining cached claims",
                        account_id
                    );
                    self.back_off_refresh(account_id).await;
                    Ok(UserTokenState::UseCached)
                }
                Err(e) => {
                    error!(
                        ?e,
                        "Failed to rebuild cached OIDC user '{}' from authenticated claims",
                        account_id
                    );
                    // For example userinfo answered with a server error: do
                    // not repeat the exchange on every lookup.
                    self.back_off_refresh(account_id).await;
                    Ok(UserTokenState::UseCached)
                }
            };
        }

        let displayname = match token {
            Some(tok) => tok.displayname.clone(),
            None => "".to_string(),
        };

        let displayname = flip_displayname_comma(&displayname);

        let tenant_id = self.tenant_id().await?;
        let object_id = match token {
            Some(tok) => tok.uuid,
            None => {
                // Produce a fake object_id if this user has yet to authenticate
                uuid::Uuid::new_v4()
            }
        };

        let idmap_cache = StaticIdCache::new(ID_MAP_CACHE, false).map_err(|e| {
            error!("Failed reading from the idmap cache: {:?}", e);
            IdpError::BadRequest
        })?;

        let (uid, gid) = match idmap_cache.get_user_by_name(account_id) {
            Some(user) => (user.uid, user.gid),
            None => {
                let idmap = self.idmap.lock().await;
                let gid = idmap
                    .gen_to_unix(&tenant_id.to_string(), account_id)
                    .map_err(|e| {
                        error!("{:?}", e);
                        IdpError::BadRequest
                    })?;
                (gid, gid)
            }
        };

        Ok(UserTokenState::Provisional(UserToken {
            name: account_id.to_string(),
            spn: account_id.to_string(),
            uuid: object_id,
            real_gidnumber: Some(uid),
            gidnumber: gid,
            displayname,
            shell: Some(self.config.lock().await.get_shell(None)),
            groups: vec![GroupToken {
                name: account_id.to_string(),
                spn: account_id.to_string(),
                uuid: object_id,
                gidnumber: gid,
            }],
            tenant_id: Some(tenant_id),
            valid: true,
        }))
    }

    #[instrument(level = "debug", skip_all)]
    async fn unix_user_online_auth_init<D: KeyStoreTxn + Send>(
        &self,
        account_id: &str,
        _token: Option<&UserToken>,
        service: &str,
        no_hello_pin: bool,
        force_reauth: bool,
        gdm_browser: bool,
        keystore: &mut D,
        _tpm: &mut tpm::provider::BoxedDynTpm,
        _machine_key: &tpm::structures::StorageKey,
        _shutdown_rx: &broadcast::Receiver<()>,
    ) -> Result<(AuthRequest, AuthCredHandler), IdpError> {
        if (self.delayed_init().await).is_err() {
            // Initialization failed. Report that the system is offline. We
            // can't proceed with initialization until the system is online.
            info!("Network down detected");
            let mut state = self.state.lock().await;
            *state = CacheState::OfflineNextCheck(SystemTime::now() + OFFLINE_NEXT_CHECK);
            return Ok((
                AuthRequest::InitDenied {
                    msg: tr("Network outage detected."),
                },
                AuthCredHandler::None,
            ));
        }

        let hello_key = match self.fetch_hello_key(account_id, keystore) {
            Ok((hello_key, _keytype)) => Some(hello_key),
            Err(_) => None,
        };
        let remote_services = self
            .config
            .lock()
            .await
            .get_password_only_remote_services_deny_list();
        // Check if this is a remote service:
        // - Service starts with "remote:" (set by PAM module when PAM_RHOST is set)
        // - Service name contains any entry from remote_services_deny_list
        let is_remote_service = service.starts_with("remote:")
            || remote_services
                .iter()
                .any(|s| !s.is_empty() && service.contains(s));
        let hello_totp_enabled = check_hello_totp_enabled!(self);
        let console_password_only = self.config.lock().await.get_allow_console_password_only();
        let allow_remote_hello = self.config.lock().await.get_allow_remote_hello();
        // Skip Hello authentication if it is disabled by config
        let hello_enabled = self.config.lock().await.get_enable_hello();
        let hello_pin_retry_count = self.config.lock().await.get_hello_pin_retry_count();
        if hello_key.is_none()
            || !hello_enabled
            || (is_remote_service && !hello_totp_enabled && !allow_remote_hello)
            || should_block_hello_pin_attempts(
                self.bad_pin_counter.bad_pin_count(account_id).await,
                hello_pin_retry_count,
            )
            || no_hello_pin
            || force_reauth
        {
            // Offer password-only (ROPC) auth in place of the device flow when it
            // is enabled by config, this is not a remote service, and the provider
            // advertises the `password` grant. Behaves like the Entra password-only
            // flow: a successful password can still lead to Hello PIN setup.
            if console_password_only
                && !is_remote_service
                && self.client.password_grant_supported().await
            {
                return Ok((
                    AuthRequest::Password {
                        prompt: None,
                        long_prompt: None,
                    },
                    AuthCredHandler::PasswordFirst {
                        auth_options: vec![],
                        is_domain_joined: false,
                        gdm_browser,
                    },
                ));
            }

            if gdm_browser && !is_remote_service {
                if let Some(prompt) = self.begin_gdm_browser_auth(account_id).await {
                    return Ok(prompt);
                }
            }

            self.initiate_device_or_orchestrator_auth(account_id).await
        } else {
            // Check if the network is even up prior to sending a PIN prompt,
            // otherwise we duplicate the PIN prompt when the network goes down.
            if !self.attempt_online(SystemTime::now()).await {
                // We are offline, fail the authentication now
                return Err(IdpError::BadRequest);
            }

            Ok((AuthRequest::Pin, AuthCredHandler::None))
        }
    }

    #[instrument(level = "debug", skip_all)]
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
        _shutdown_rx: &broadcast::Receiver<()>,
    ) -> Result<(AuthResult, AuthCacheAction), IdpError> {
        if (self.delayed_init().await).is_err() {
            // Initialization failed. Report that the system is offline. We
            // can't proceed with initialization until the system is online.
            info!("Network down detected");
            let mut state = self.state.lock().await;
            *state = CacheState::OfflineNextCheck(SystemTime::now() + OFFLINE_NEXT_CHECK);
            return Ok((
                AuthResult::Denied(tr("Network outage detected.")),
                AuthCacheAction::None,
            ));
        }

        let remote_services = self
            .config
            .lock()
            .await
            .get_password_only_remote_services_deny_list();
        let is_remote_service = service.starts_with("remote:")
            || remote_services
                .iter()
                .any(|s| !s.is_empty() && service.contains(s));
        let hello_totp_enabled = check_hello_totp_enabled!(self);
        let console_password_only = self.config.lock().await.get_allow_console_password_only();
        let require_hello_totp =
            hello_totp_enabled && (is_remote_service || !console_password_only);

        macro_rules! auth_and_validate_hello_key {
            ($hello_key:ident, $keytype:ident, $cred:ident, $require_hello_totp:expr, $new_key:expr) => {{
                // CRITICAL: Validate that we can load the key, otherwise the offline
                // fallback will allow the user to authenticate with a bad PIN here.
                let pin = match PinValue::new(&$cred) {
                    Ok(pin) => pin,
                    Err(e) => {
                        error!("Failed setting pin value: {:?}", e);
                        handle_hello_bad_pin_count!(self, account_id, keystore, |msg: &str| {
                            Ok((AuthResult::Denied(msg.to_string()), AuthCacheAction::None))
                        });
                        return Ok((
                            AuthResult::Denied(tr("Failed to authenticate with Hello PIN.")),
                            AuthCacheAction::None,
                        ));
                    }
                };
                if let Err(e) = tpm.ms_hello_key_load(machine_key, &$hello_key, &pin) {
                    error!("{:?}", e);
                    handle_hello_bad_pin_count!(self, account_id, keystore, |msg: &str| {
                        Ok((AuthResult::Denied(msg.to_string()), AuthCacheAction::None))
                    });
                    return Ok((
                        AuthResult::Denied(tr("Failed to authenticate with Hello PIN.")),
                        AuthCacheAction::None,
                    ));
                }

                let hello_refresh_token_tag = self.fetch_hello_refresh_token_key_tag(account_id);
                let refresh_cache_entry = keystore.get_tagged_hsm_key(&hello_refresh_token_tag);
                let token = if $keytype == KeyType::Decoupled {
                    // Check for and decrypt any cached tokens
                    let hello_refresh_token_tag = self.fetch_hello_refresh_token_key_tag(account_id);
                    // A background refresh in unix_user_get rotates the refresh
                    // token in memory only, so the in-memory token is the newest
                    // one and the sealed token is only a fallback (e.g. after a
                    // daemon restart).
                    let mut refresh_cache_corrupted = false;
                    let in_memory_refresh_token = match self.refresh_cache.refresh_token(account_id).await {
                        Ok(RefreshCacheEntry::RefreshToken(refresh_token)) => Some(refresh_token),
                        Ok(_) => {
                            error!("Invalid refresh cache entry type");
                            refresh_cache_corrupted = true;
                            None
                        }
                        Err(e) => {
                            debug!(?e, "No refresh token in mem cache");
                            None
                        }
                    };
                    let sealed_refresh_token = if let Ok(Some(sealed_refresh_token)) = refresh_cache_entry {
                        let pin = PinValue::new(&$cred).map_err(|e| {
                            error!("Failed initializing pin value: {:?}", e);
                            IdpError::Tpm
                        })?;
                        let (_key, win_hello_storage_key) = tpm
                            .ms_hello_key_load(machine_key, &$hello_key, &pin)
                            .map_err(|e| {
                                error!("Failed loading hello key for refresh token cache: {:?}", e);
                                IdpError::Tpm
                            })?;
                        match tpm.unseal_data(&win_hello_storage_key, &sealed_refresh_token) {
                            Ok(refresh_token_bytes) => {
                                let refresh_token = String::from_utf8(
                                    refresh_token_bytes.to_vec(),
                                ).map_err(|e| {
                                    error!("Failed converting refresh token to string: {:?}", e);
                                    IdpError::Tpm
                                })?;
                                Some(refresh_token)
                            }
                            Err(e) => {
                                error!(?e, "Failed unsealing hello refresh token from TPM");
                                None
                            }
                        }
                    } else {
                        None
                    };
                    let mut refresh_tokens = oidc_hello_refresh_token_candidates(
                        in_memory_refresh_token,
                        sealed_refresh_token,
                    )
                    .into_iter();
                    let Some(refresh_token) = refresh_tokens.next() else {
                        error!("No refresh token available for Hello PIN authentication");
                        let msg = if refresh_cache_corrupted {
                            tr("Session data corrupted. Please sign in again.")
                        } else {
                            tr("Your session has expired. Please sign in again.")
                        };
                        return Ok((AuthResult::Denied(msg), AuthCacheAction::None));
                    };
                    // We have a refresh token, exchange that for an access token
                    let mut exchange = self.client.acquire_token_by_refresh_token(
                        &refresh_token,
                        vec![],
                    ).await;
                    // An IdP that rotates refresh tokens revokes the older one, so
                    // try the other cached token once before giving up on the session.
                    if let Err(e) = &exchange {
                        if oidc_refresh_token_rejected(e) {
                            if let Some(refresh_token) = refresh_tokens.next() {
                                warn!(?e, "Refresh token was rejected; retrying with the other cached refresh token");
                                exchange = self.client.acquire_token_by_refresh_token(
                                    &refresh_token,
                                    vec![],
                                ).await;
                            }
                        }
                    }
                    match exchange {
                        Ok(token) => {
                            // The next PIN login presents the in-memory token first.
                            oidc_cache_refresh_token(&self.refresh_cache, account_id, &token).await;
                            self.clear_refresh_backoff(account_id).await;
                            self.bad_pin_counter.reset_bad_pin_count(account_id).await;
                            token
                        },
                        // If the network goes down during an online exchange auth, we can
                        // downgrade to an offline auth and permit the authentication to proceed.
                        Err(MsalError::RequestFailed(msg)) => {
                            let url = extract_base_url!(msg);
                            info!(?url, "Network down detected");
                            let mut state = self.state.lock().await;
                            *state =
                                CacheState::OfflineNextCheck(SystemTime::now() + OFFLINE_NEXT_CHECK);
                            if $require_hello_totp {
                                if !check_hello_totp_setup!(self, account_id, keystore) {
                                    return impl_setup_hello_totp!(
                                        self,
                                        account_id,
                                        keystore,
                                        old_token,
                                        $cred,
                                        tpm,
                                        machine_key,
                                        cred_handler
                                    );
                                } else {
                                    *cred_handler = AuthCredHandler::HelloTOTP {
                                        cred: $cred.clone(),
                                        pending_sealed_totp: None,
                                    };
                                    return Ok((AuthResult::Next(AuthRequest::HelloTOTP {
                                        msg: tr("Please enter your Hello TOTP code from your Authenticator:") + " ",
                                    }), AuthCacheAction::None));
                                }
                            } else {
                                return Ok((
                                    AuthResult::Success {
                                        token: old_token.clone(),
                                    },
                                    AuthCacheAction::None,
                                ));
                            }
                        }
                        // A server error or an unexpected response does not prove the
                        // refresh token is invalid, nor that the network is down. Keep
                        // the credentials, but do not authorize an offline login.
                        Err(e) if oidc_hello_refresh_failure(&e)
                            == OidcHelloRefreshFailure::Unavailable =>
                        {
                            if $new_key {
                                // PIN setup provisions the key before this exchange
                                // and seals the refresh token only after it. Without
                                // the sealed token the new key cannot unlock once
                                // the in-memory token is gone, so roll it back and
                                // let the next sign-in enroll again.
                                error!(?e, error_code = ?oidc_error_code(&e), "Failed to exchange refresh token for access token; removing the new Hello key");
                                let hello_key_tag = self.fetch_hello_key_tag(account_id, false);
                                if let Err(e) = keystore.delete_tagged_hsm_key(&hello_key_tag) {
                                    error!("Failed to delete hello key: {:?}", e);
                                }
                            } else {
                                error!(?e, error_code = ?oidc_error_code(&e), "Failed to exchange refresh token for access token; keeping the Hello key");
                            }
                            return Ok((
                                AuthResult::Denied(tr("Authentication service is temporarily unavailable. Please try again shortly.")),
                                AuthCacheAction::None,
                            ));
                        }
                        Err(e) => {
                            self.clear_refresh_backoff(account_id).await;
                            error!("Failed to exchange refresh token for access token: {:?}", e);
                            // The IdP rejected this refresh token. Delete the
                            // refresh token and hello key, then demand a new auth.
                            keystore
                                .delete_tagged_hsm_key(&hello_refresh_token_tag)
                                .map_err(|e| {
                                    error!("Failed to delete hello refresh token: {:?}", e);
                                    IdpError::Tpm
                                })?;
                            let hello_key_tag = self.fetch_hello_key_tag(account_id, false);
                            keystore
                                .delete_tagged_hsm_key(&hello_key_tag)
                                .map_err(|e| {
                                    error!("Failed to delete hello key: {:?}", e);
                                    IdpError::Tpm
                                })?;
                            // It's ok to reset the pin count here, since they must
                            // online auth at this point and create a new pin.
                            self.bad_pin_counter.reset_bad_pin_count(account_id).await;
                            return Ok((
                                AuthResult::Denied(tr("Your session has expired. Please sign in again.")),
                                AuthCacheAction::None,
                            ));
                        }
                    }
                } else {
                    error!("Unsupported Hello key type for online auth");
                    let hello_key_tag = self.fetch_hello_key_tag(account_id, false);
                        keystore
                            .delete_tagged_hsm_key(&hello_key_tag)
                            .map_err(|e| {
                                error!("Failed to delete hello key: {:?}", e);
                                IdpError::Tpm
                            })?;
                    return Ok((
                        AuthResult::Denied(tr("Your session has expired. Please sign in again.")),
                        AuthCacheAction::None,
                    ));
                };

                // Cache the refresh token to disk for offline auth SSO
                let (_key, win_hello_storage_key) = tpm
                    .ms_hello_key_load(machine_key, &$hello_key, &pin)
                    .map_err(|e| {
                        error!("Failed loading hello key for refresh token cache: {:?}", e);
                        IdpError::Tpm
                    })?;
                let refresh_token_zeroizing = match token.refresh_token().map(|r| r.secret().to_owned()) {
                    Some(rt) => zeroize::Zeroizing::new(rt.as_bytes().to_vec()),
                    None => {
                        error!("Missing refresh token in OIDC response");
                        return Ok((
                            AuthResult::Denied(tr("Authentication incomplete. Please try again.")),
                            AuthCacheAction::None,
                        ));
                    }
                };
                let tenant_id = self.tenant_id().await?;
                let (shell, account_id_claims, strip_at_suffix) = {
                    let config = self.config.lock().await;
                    (
                        config.get_shell(None),
                        config.get_oidc_account_id_claims(),
                        config.get_oidc_account_id_strip_at_suffix(),
                    )
                };
                let token2 = self
                    .client
                    .user_token_from_oidc(
                        &token,
                        shell,
                        self.idmap.as_ref(),
                        &tenant_id,
                        &account_id_claims,
                        strip_at_suffix,
                        None,
                    )
                    .await?;
                tpm.seal_data(&win_hello_storage_key, refresh_token_zeroizing)
                    .map_err(|e| {
                        let uuid = token2.uuid.to_string();
                        error!("Failed to seal refresh token for {}: {:?}", uuid, e);
                        IdpError::Tpm
                    })
                    .and_then(|sealed_prt| {
                        let hello_prt_tag = self.fetch_hello_refresh_token_key_tag(account_id);
                        keystore.insert_tagged_hsm_key(&hello_prt_tag, &sealed_prt).map_err(|e| {
                            let uuid = token2.uuid.to_string();
                            error!("Failed to cache hello refresh token for {}: {:?}", uuid, e);
                            IdpError::Tpm
                        })
                    })?;

                match self.token_validate(account_id, &token, None).await {
                    Ok(AuthResult::Success { token }) => {
                        if $require_hello_totp {
                            if !check_hello_totp_setup!(self, account_id, keystore) {
                                return impl_setup_hello_totp!(
                                    self,
                                    account_id,
                                    keystore,
                                    old_token,
                                    $cred,
                                    tpm,
                                    machine_key,
                                    cred_handler
                                );
                            } else {
                                *cred_handler = AuthCredHandler::HelloTOTP {
                                    cred: $cred.clone(),
                                    pending_sealed_totp: None,
                                };
                                return Ok((AuthResult::Next(AuthRequest::HelloTOTP {
                                    msg: tr("Please enter your Hello TOTP code from your Authenticator:") + " ",
                                }), AuthCacheAction::None));
                            }
                        } else {
                            debug!("Returning user token from successful Hello PIN authentication.");
                            Ok((AuthResult::Success { token }, AuthCacheAction::None))
                        }
                    }
                    /* This should never happen. It doesn't make sense to
                     * continue from a Pin auth. */
                    Ok(AuthResult::Next(_)) => {
                        debug!("Invalid additional authentication requested with Hello auth.");
                        Ok((
                            AuthResult::Denied(tr("Unexpected authentication step. Please try signing in again.")),
                            AuthCacheAction::None,
                        ))
                    }
                    Ok(auth_result) => {
                        debug!("Hello auth failed.");
                        Ok((auth_result, AuthCacheAction::None))
                    }
                    Err(e) => {
                        error!("Error encountered during Hello auth: {:?}", e);
                        Err(e)
                    }
                }
            }};
        }

        if let AuthCredHandler::OidcBrowser(_) = cred_handler {
            let AuthCredHandler::OidcBrowser(flow) =
                std::mem::replace(cred_handler, AuthCredHandler::None)
            else {
                return Err(IdpError::BadRequest);
            };
            match pam_next_req {
                PamAuthRequest::BrowserSignIn(callback) => {
                    if let Some((token, subject)) =
                        self.client.redeem_browser_code(*flow, &callback).await
                    {
                        return self
                            .finalize_mfa_success(
                                account_id,
                                no_hello_pin,
                                cred_handler,
                                keystore,
                                token,
                                None,
                                Some(&subject),
                            )
                            .await;
                    }
                }
                PamAuthRequest::BrowserUnavailable => (),
                _ => return Err(IdpError::BadRequest),
            }
            let (request, handler) = self
                .initiate_device_or_orchestrator_auth(account_id)
                .await?;
            *cred_handler = handler;
            return Ok((AuthResult::Next(request), AuthCacheAction::None));
        }

        match (&mut *cred_handler, pam_next_req) {
            (AuthCredHandler::SetupPin { token: _ }, PamAuthRequest::SetupPin { pin: cred }) => {
                let hello_tag = self.fetch_hello_key_tag(account_id, false);

                let hello_key = impl_create_decoupled_hello_key!(
                    self,
                    None,
                    false,
                    tpm,
                    machine_key,
                    cred,
                    IdpError::Tpm
                );
                let keytype = KeyType::Decoupled;

                keystore
                    .insert_tagged_hsm_key(&hello_tag, &hello_key)
                    .map_err(|e| {
                        error!("Failed to provision hello key: {:?}", e);
                        IdpError::Tpm
                    })?;

                // A failed exchange other than a network outage must not leave
                // this new key without its sealed refresh token.
                auth_and_validate_hello_key!(hello_key, keytype, cred, require_hello_totp, true)
            }
            (
                AuthCredHandler::PasswordFirst { gdm_browser, .. },
                PamAuthRequest::Password { cred },
            ) => {
                let gdm_browser = *gdm_browser;
                // Wrap the wire-delivered credential so this copy (and the clone
                // handed to finalize_mfa_success below) is zeroized on drop.
                let cred = Zeroizing::new(cred);
                match self
                    .client
                    .acquire_token_by_password(account_id, &cred)
                    .await
                {
                    Ok(token) => {
                        let (res, action) = self
                            .finalize_mfa_success(
                                account_id,
                                no_hello_pin,
                                cred_handler,
                                keystore,
                                token,
                                Some(cred.clone()),
                                None,
                            )
                            .await?;
                        Ok((res, action))
                    }
                    // Confident bad password: reject rather than dropping the user
                    // into a device flow.
                    Err(RopcError::InvalidCredentials) => {
                        info!("OIDC password authentication failed: invalid credentials");
                        Ok((
                            AuthResult::Denied(tr("Invalid credentials")),
                            AuthCacheAction::None,
                        ))
                    }
                    // MFA required, or an error we can't confidently classify: fall
                    // back to the device/MFA flow so a legitimate user can still log in.
                    Err(RopcError::Fallback(msg)) => {
                        debug!(
                            %msg,
                            "OIDC password grant did not complete; falling back to device flow"
                        );
                        if gdm_browser && !is_remote_service {
                            if let Some((request, handler)) =
                                self.begin_gdm_browser_auth(account_id).await
                            {
                                *cred_handler = handler;
                                return Ok((AuthResult::Next(request), AuthCacheAction::None));
                            }
                        }
                        let (req, handler) = self
                            .initiate_device_or_orchestrator_auth(account_id)
                            .await?;
                        *cred_handler = handler;
                        Ok((AuthResult::Next(req), AuthCacheAction::None))
                    }
                }
            }
            (_, PamAuthRequest::Pin { cred }) => {
                let (hello_key, keytype) =
                    self.fetch_hello_key(account_id, keystore)
                        .inspect_err(|_| {
                            error!("Online authentication failed. Hello key missing.");
                        })?;

                auth_and_validate_hello_key!(hello_key, keytype, cred, require_hello_totp, false)
            }
            (
                AuthCredHandler::MFA {
                    ref mut flow,
                    password: _,
                    extra_data,
                    reauth_hello_pin: _,
                },
                pam_next_req,
            ) => {
                let stored_state = match extra_data.as_ref() {
                    Some(data) => data,
                    None => {
                        error!("Missing extra_data in OIDC MFA handler");
                        return Ok((
                            AuthResult::Denied(tr(
                                "Authentication session data missing. Please try again.",
                            )),
                            AuthCacheAction::None,
                        ));
                    }
                };

                let parsed_state = match parse_oidc_mfa_extra_data(stored_state) {
                    Ok(state) => state,
                    Err(_) => {
                        error!("Failed to deserialize OIDC MFA state");
                        return Ok((
                            AuthResult::Denied(tr(
                                "Authentication session corrupted. Please try again.",
                            )),
                            AuthCacheAction::None,
                        ));
                    }
                };

                match parsed_state {
                    OidcMfaExtraData::DeviceFlow { dag_json } => {
                        let poll_attempt = match pam_next_req {
                            PamAuthRequest::MFAPoll { poll_attempt } => poll_attempt,
                            _ => {
                                error!("Invalid auth step for OIDC device flow MFA handler");
                                return Ok((
                                    AuthResult::Denied(
                                        tr("Unexpected authentication step. Please try signing in again.")
                                    ),
                                    AuthCacheAction::None,
                                ));
                            }
                        };

                        let max_poll_attempts = flow.max_poll_attempts.unwrap_or(180);
                        if poll_attempt > max_poll_attempts {
                            error!("MFA polling timed out");
                            return Ok((
                                AuthResult::Denied(tr(
                                    "Authentication timed out. Please try again.",
                                )),
                                AuthCacheAction::None,
                            ));
                        }

                        let flow = match serde_json::from_str(&dag_json) {
                            Ok(f) => f,
                            Err(e) => {
                                error!(?e, "Failed to deserialize OIDC DAG");
                                return Ok((
                                    AuthResult::Denied(tr(
                                        "Authentication session corrupted. Please try again.",
                                    )),
                                    AuthCacheAction::None,
                                ));
                            }
                        };

                        match self.client.acquire_token_by_device_flow(&flow).await {
                            Ok(token) => {
                                self.finalize_mfa_success(
                                    account_id,
                                    no_hello_pin,
                                    cred_handler,
                                    keystore,
                                    token,
                                    None,
                                    None,
                                )
                                .await
                            }
                            Err(MsalError::MFAPollContinue) => Ok((
                                AuthResult::Next(AuthRequest::MFAPollWait),
                                AuthCacheAction::None,
                            )),
                            Err(e) => {
                                error!("{:?}", e);
                                Ok((
                                    AuthResult::Denied(tr_fmt(
                                        "Authentication failed: {error}",
                                        &[("error", e.to_string())],
                                    )),
                                    AuthCacheAction::None,
                                ))
                            }
                        }
                    }
                    OidcMfaExtraData::Orchestrator { state } => {
                        let cfg = self.orchestrator_config().await;
                        debug!(
                            session_id = %state.session_id,
                            account_id = %account_id,
                            pam_request = pam_auth_request_kind(&pam_next_req),
                            required_input_count = state.required_inputs.len(),
                            required_inputs = ?orchestrator_required_inputs_summary(&state.required_inputs),
                            has_dag_json = state.dag_json.is_some(),
                            "Handling orchestrator-backed MFA step"
                        );

                        let poll_attempt = match &pam_next_req {
                            PamAuthRequest::MFAPoll { poll_attempt } => Some(*poll_attempt),
                            _ => None,
                        };
                        let dag_flow = match state.dag_json.as_deref() {
                            Some(raw) => {
                                match serde_json::from_str::<
                                    OauthDeviceAuthResponse<EmptyExtraDeviceAuthorizationFields>,
                                >(raw)
                                {
                                    Ok(flow_state) => Some(flow_state),
                                    Err(e) => {
                                        error!(?e, "Failed to deserialize orchestrator DAG state");
                                        return Ok((
                                            AuthResult::Denied(
                                                tr("Authentication session corrupted. Please try again."),
                                            ),
                                            AuthCacheAction::None,
                                        ));
                                    }
                                }
                            }
                            None => None,
                        };

                        if let Some(poll_attempt) = poll_attempt {
                            let max_poll_attempts = flow.max_poll_attempts.unwrap_or(180);
                            debug!(
                                session_id = %state.session_id,
                                poll_attempt,
                                max_poll_attempts,
                                has_dag_flow = dag_flow.is_some(),
                                "Processing orchestrator MFA poll request"
                            );
                            if poll_attempt > max_poll_attempts {
                                error!(
                                    session_id = %state.session_id,
                                    poll_attempt,
                                    max_poll_attempts,
                                    "Orchestrator MFA polling timed out"
                                );
                                return Ok((
                                    AuthResult::Denied(tr(
                                        "Authentication timed out. Please try again.",
                                    )),
                                    AuthCacheAction::None,
                                ));
                            }

                            if let Some(flow_state) = dag_flow.as_ref() {
                                debug!(
                                    session_id = %state.session_id,
                                    poll_attempt,
                                    "Polling DAG token endpoint before orchestrator continuation"
                                );
                                match self.client.acquire_token_by_device_flow(flow_state).await {
                                    Ok(token) => {
                                        info!(
                                            session_id = %state.session_id,
                                            poll_attempt,
                                            "DAG token endpoint returned success during orchestrator poll"
                                        );
                                        return self
                                            .finalize_mfa_success(
                                                account_id,
                                                no_hello_pin,
                                                cred_handler,
                                                keystore,
                                                token,
                                                None,
                                                None,
                                            )
                                            .await;
                                    }
                                    Err(MsalError::MFAPollContinue) => {
                                        debug!(
                                            session_id = %state.session_id,
                                            poll_attempt,
                                            "DAG token endpoint still pending; returning MFAPollWait"
                                        );
                                        return Ok((
                                            AuthResult::Next(AuthRequest::MFAPollWait),
                                            AuthCacheAction::None,
                                        ));
                                    }
                                    Err(e) => {
                                        error!(
                                            ?e,
                                            session_id = %state.session_id,
                                            poll_attempt,
                                            "Failed polling DAG token endpoint"
                                        );
                                        return Ok((
                                            AuthResult::Denied(tr_fmt(
                                                "Authentication failed: {error}",
                                                &[("error", e.to_string())],
                                            )),
                                            AuthCacheAction::None,
                                        ));
                                    }
                                }
                            }
                        }

                        let provided_inputs = match orchestrator_inputs_from_pam_request(
                            pam_next_req,
                            &state.required_inputs,
                        ) {
                            Ok(inputs) => inputs,
                            Err(_) => {
                                return Ok((
                                    AuthResult::Denied(
                                        tr("Unexpected authentication step. Please try signing in again."),
                                    ),
                                    AuthCacheAction::None,
                                ));
                            }
                        };

                        debug!(
                            session_id = %state.session_id,
                            provided_input_count = provided_inputs.len(),
                            provided_input_names = ?orchestrator_provided_input_names(&provided_inputs),
                            "Mapped PAM step to orchestrator continuation inputs"
                        );

                        match orchestrator_continue(&cfg, &state, provided_inputs).await {
                            Ok(OrchestratorResponse::NextStep {
                                session_id,
                                required_inputs,
                                message,
                            }) => {
                                if let Some(msg) = message {
                                    debug!(%session_id, %msg, "Orchestrator step response");
                                }

                                debug!(
                                    %session_id,
                                    required_input_count = required_inputs.len(),
                                    required_inputs = ?orchestrator_required_inputs_summary(&required_inputs),
                                    "Orchestrator returned next step"
                                );

                                let next_state = OidcMfaExtraData::Orchestrator {
                                    state: OrchestratorFlowState {
                                        session_id: session_id.clone(),
                                        required_inputs: required_inputs.clone(),
                                        dag_json: state.dag_json.clone(),
                                    },
                                };
                                *extra_data = Some(serialize_oidc_mfa_extra_data(&next_state)?);

                                let next_req = auth_request_from_orchestrator_inputs(
                                    &required_inputs,
                                    cfg.poll_interval_secs,
                                );
                                debug!(
                                    %session_id,
                                    next_auth_request = auth_request_kind(&next_req),
                                    poll_interval_secs = cfg.poll_interval_secs,
                                    "Returning next auth request from orchestrator step"
                                );
                                flow.polling_interval =
                                    Some(cfg.poll_interval_secs.saturating_mul(1000));
                                Ok((AuthResult::Next(next_req), AuthCacheAction::None))
                            }
                            Ok(OrchestratorResponse::SessionComplete {
                                session_id,
                                success,
                                mut tokens,
                            }) => {
                                info!(
                                    %session_id,
                                    success,
                                    has_access = tokens.access_token.is_some(),
                                    has_id = tokens.id_token.is_some(),
                                    has_refresh = tokens.refresh_token.is_some(),
                                    has_authorization_code = tokens.authorization_code.is_some(),
                                    "Orchestrator session reported completion"
                                );

                                if !success {
                                    return Ok((
                                        AuthResult::Denied(tr(
                                            "Authentication failed in browser flow.",
                                        )),
                                        AuthCacheAction::None,
                                    ));
                                }

                                if let Some(flow_state) = dag_flow.as_ref() {
                                    debug!(
                                        %session_id,
                                        "Attempting DAG token polling after orchestrator completion"
                                    );
                                    match self.client.acquire_token_by_device_flow(flow_state).await
                                    {
                                        Ok(token) => {
                                            info!(
                                                %session_id,
                                                "DAG token endpoint succeeded after orchestrator completion"
                                            );
                                            return self
                                                .finalize_mfa_success(
                                                    account_id,
                                                    no_hello_pin,
                                                    cred_handler,
                                                    keystore,
                                                    token,
                                                    None,
                                                    None,
                                                )
                                                .await;
                                        }
                                        Err(MsalError::MFAPollContinue) => {
                                            debug!(
                                                %session_id,
                                                "DAG token still pending after orchestrator completion"
                                            );
                                            return Ok((
                                                AuthResult::Next(AuthRequest::MFAPollWait),
                                                AuthCacheAction::None,
                                            ));
                                        }
                                        Err(e) => {
                                            error!(
                                                ?e,
                                                %session_id,
                                                "Failed polling DAG token endpoint"
                                            );
                                            return Ok((
                                                AuthResult::Denied(tr_fmt(
                                                    "Authentication failed: {error}",
                                                    &[("error", e.to_string())],
                                                )),
                                                AuthCacheAction::None,
                                            ));
                                        }
                                    }
                                }

                                let refresh_token = match tokens.refresh_token.take() {
                                    Some(token) => token,
                                    None => {
                                        error!(
                                            %session_id,
                                            "Orchestrator completion missing refresh token"
                                        );
                                        return Ok((
                                            AuthResult::Denied(
                                                tr("Authentication did not return a refresh token. Please try again."),
                                            ),
                                            AuthCacheAction::None,
                                        ));
                                    }
                                };

                                match self
                                    .client
                                    .acquire_token_by_refresh_token(&refresh_token, vec![])
                                    .await
                                {
                                    Ok(token) => {
                                        info!(
                                            %session_id,
                                            "Refresh token exchange succeeded after orchestrator completion"
                                        );
                                        self.finalize_mfa_success(
                                            account_id,
                                            no_hello_pin,
                                            cred_handler,
                                            keystore,
                                            token,
                                            None,
                                            None,
                                        )
                                        .await
                                    }
                                    Err(e) => {
                                        error!(
                                            ?e,
                                            %session_id,
                                            "Failed exchanging orchestrator refresh token"
                                        );
                                        Ok((
                                            AuthResult::Denied(
                                                tr("Authentication flow completed but token exchange failed. Please try again."),
                                            ),
                                            AuthCacheAction::None,
                                        ))
                                    }
                                }
                            }
                            Ok(OrchestratorResponse::SessionError { session_id, error }) => {
                                warn!(
                                    %session_id,
                                    %error,
                                    "Orchestrator returned session error during MFA step"
                                );
                                Ok((
                                    AuthResult::Denied(tr_fmt(
                                        "Authentication failed: {error}",
                                        &[("error", error)],
                                    )),
                                    AuthCacheAction::None,
                                ))
                            }
                            Ok(OrchestratorResponse::Error { error }) => {
                                warn!(
                                    %error,
                                    "Orchestrator returned generic error during MFA step"
                                );
                                Ok((
                                    AuthResult::Denied(tr_fmt(
                                        "Authentication failed: {error}",
                                        &[("error", error)],
                                    )),
                                    AuthCacheAction::None,
                                ))
                            }
                            Ok(other) => {
                                warn!(
                                    response = orchestrator_response_kind(&other),
                                    ?other,
                                    "Unexpected orchestrator response during MFA step"
                                );
                                Ok((
                                    AuthResult::Denied(
                                        tr("Authentication session returned an unexpected state. Please try again."),
                                    ),
                                    AuthCacheAction::None,
                                ))
                            }
                            Err(_) => {
                                error!(
                                    session_id = %state.session_id,
                                    "Orchestrator continue command failed"
                                );
                                if let Some(dag_json) = state.dag_json.clone() {
                                    warn!(
                                        session_id = %state.session_id,
                                        "Falling back to DAG polling after orchestrator failure"
                                    );
                                    *extra_data = Some(serialize_oidc_mfa_extra_data(
                                        &OidcMfaExtraData::DeviceFlow { dag_json },
                                    )?);
                                    flow.polling_interval =
                                        Some(cfg.poll_interval_secs.saturating_mul(1000));
                                    Ok((
                                        AuthResult::Next(AuthRequest::MFAPollWait),
                                        AuthCacheAction::None,
                                    ))
                                } else {
                                    Ok((
                                        AuthResult::Denied(
                                            tr("Browser authentication backend unavailable. Please try again."),
                                        ),
                                        AuthCacheAction::None,
                                    ))
                                }
                            }
                        }
                    }
                }
            }
            (
                AuthCredHandler::HelloTOTP {
                    cred: hello_pin,
                    pending_sealed_totp,
                },
                PamAuthRequest::HelloTOTP { cred },
            ) => {
                impl_handle_hello_pin_totp_auth!(
                    self,
                    account_id,
                    keystore,
                    old_token,
                    cred,
                    hello_pin,
                    tpm,
                    machine_key,
                    pending_sealed_totp,
                    |auth_result| { (auth_result, AuthCacheAction::None) }
                )
            }
            _ => {
                error!("Invalid auth step");
                Ok((
                    AuthResult::Denied(tr(
                        "Unexpected authentication step. Please try signing in again.",
                    )),
                    AuthCacheAction::None,
                ))
            }
        }
    }

    #[instrument(level = "debug", skip_all)]
    async fn get_cachestate(&self, _account_id: Option<&str>) -> CacheState {
        self.state.lock().await.clone()
    }

    #[instrument(level = "debug", skip_all)]
    async fn offline_break_glass(&self, ttl: Option<u64>) -> Result<(), IdpError> {
        impl_offline_break_glass!(self, ttl)
    }

    #[instrument(level = "debug", skip_all)]
    async fn unix_user_access<D: KeyStoreTxn + Send>(
        &self,
        id: &Id,
        scopes: Vec<String>,
        old_token: Option<&UserToken>,
        _client_id: Option<String>,
        _redirect_uri: Option<String>,
        _req_cnf: Option<String>,
        _keystore: &mut D,
        tpm: &mut tpm::provider::BoxedDynTpm,
        _machine_key: &tpm::structures::StorageKey,
    ) -> Result<UnixUserToken, IdpError> {
        impl_unix_user_access!(
            self,
            old_token,
            scopes,
            _client_id,
            _redirect_uri,
            _req_cnf,
            id,
            tpm,
            _machine_key,
            no_op_prt_token_fetch,
            oidc_refresh_token_token_fetch
        )
    }

    #[instrument(level = "debug", skip_all)]
    async fn unix_user_tgts<D: KeyStoreTxn + Send>(
        &self,
        _id: &Id,
        _old_token: Option<&UserToken>,
        _keystore: &mut D,
        _tpm: &mut tpm::provider::BoxedDynTpm,
        _machine_key: &tpm::structures::StorageKey,
    ) -> (
        Option<Box<libkrimes::proto::KerberosCredentials>>,
        Option<Box<libkrimes::proto::KerberosCredentials>>,
        Option<String>,
        Option<String>,
    ) {
        (None, None, None, None)
    }

    #[instrument(level = "debug", skip_all)]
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

    #[instrument(level = "debug", skip_all)]
    async fn change_auth_token<D: KeyStoreTxn + Send>(
        &self,
        account_id: &str,
        token: &UnixUserToken,
        new_tok: &str,
        keystore: &mut D,
        tpm: &mut tpm::provider::BoxedDynTpm,
        machine_key: &tpm::structures::StorageKey,
    ) -> Result<bool, IdpError> {
        impl_change_auth_token!(
            self,
            account_id,
            token,
            new_tok,
            keystore,
            tpm,
            machine_key,
            false,
            impl_create_decoupled_hello_key
        )
    }

    #[instrument(level = "debug", skip_all)]
    async fn unix_user_offline_auth_init<D: KeyStoreTxn + Send>(
        &self,
        account_id: &str,
        _token: Option<&UserToken>,
        service: &str,
        no_hello_pin: bool,
        keystore: &mut D,
    ) -> Result<(AuthRequest, AuthCredHandler), IdpError> {
        impl_himmelblau_offline_auth_init!(self, account_id, service, no_hello_pin, keystore, false)
    }

    #[instrument(level = "debug", skip_all)]
    async fn unix_user_offline_auth_step<D: KeyStoreTxn + Send>(
        &self,
        account_id: &str,
        token: &UserToken,
        cred_handler: &mut AuthCredHandler,
        pam_next_req: PamAuthRequest,
        keystore: &mut D,
        tpm: &mut tpm::provider::BoxedDynTpm,
        machine_key: &tpm::structures::StorageKey,
        _online_at_init: bool,
    ) -> Result<AuthResult, IdpError> {
        impl_himmelblau_offline_auth_step!(
            cred_handler,
            pam_next_req,
            self,
            account_id,
            keystore,
            tpm,
            machine_key,
            token,
            load_cached_prt_no_op
        )
    }

    #[instrument(level = "debug", skip_all)]
    async fn unix_user_try_unseal<D: KeyStoreTxn + Send>(
        &self,
        account_id: &str,
        cred: &str,
        keystore: &mut D,
        tpm: &mut tpm::provider::BoxedDynTpm,
        machine_key: &tpm::structures::StorageKey,
        online: bool,
    ) -> Result<bool, IdpError> {
        impl_himmelblau_try_unseal!(
            self,
            account_id,
            cred,
            keystore,
            tpm,
            machine_key,
            online,
            load_cached_prt_for_try_unseal_no_op
        )
    }

    #[instrument(level = "debug", skip_all)]
    async fn unix_group_get(
        &self,
        _id: &Id,
        _tpm: &mut tpm::provider::BoxedDynTpm,
    ) -> Result<GroupToken, IdpError> {
        Err(IdpError::BadRequest)
    }
}
