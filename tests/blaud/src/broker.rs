// Adapted from Mittelblau 9804a7e tests/interop (GPL-3.0-or-later).
use crate::{
    client::{GRAPH, authority, http},
    client_error,
    profiles::*,
};
use anyhow::{Context, Result, ensure};
use blaud::adapter::fixtures::{DEVICE, DOMAIN, GROUP, OID, TENANT, USER};
use himmelblau::{
    auth::{AuthOption, BrokerClientApplication},
    confidential_client::{ClientCredential, ConfidentialClientApplication},
    discovery::EnrollAttrs,
    graph::{Graph, IntuneServiceEndpoints},
    intune::{IntuneForLinux, IntuneStatus},
};
use kanidm_hsm_crypto::{
    AuthValue,
    provider::{BoxedDynTpm, SoftTpm, Tpm},
};
use serde_json::{Value, json};
use std::path::Path;

fn authorization_code(location: &str) -> Result<String> {
    let callback = url::Url::parse(location)?;
    ensure!(
        callback.origin().ascii_serialization() == "https://example.test"
            && callback.path() == "/callback"
            && callback.fragment().is_none()
            && callback.username().is_empty()
            && callback.password().is_none(),
        "unexpected cookie callback"
    );
    let pairs: Vec<_> = callback.query_pairs().collect();
    let codes: Vec<_> = pairs.iter().filter(|(key, _)| key == "code").collect();
    ensure!(
        !pairs.iter().any(|(key, _)| key == "error") && codes.len() == 1 && !codes[0].1.is_empty(),
        "cookie callback missing unique code or returned OAuth error"
    );
    Ok(codes[0].1.to_string())
}

pub async fn run(directory: &Path) -> Result<()> {
    let mut tpm = BoxedDynTpm::new(SoftTpm::new());
    let auth = AuthValue::generate().map_err(|e| anyhow::anyhow!("{e:?}"))?;
    let auth: AuthValue = auth.parse().map_err(|e| anyhow::anyhow!("{e:?}"))?;
    let machine = tpm
        .root_storage_key_create(&auth)
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    let storage = tpm
        .root_storage_key_load(&auth, &machine)
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    let mut app = BrokerClientApplication::new(
        Some(&authority()),
        None,
        None,
        None,
        crate::client::CLIENT_TIMEOUT,
    )
    .map_err(client_error)?;
    let mut flow = app
        .initiate_acquire_token_by_mfa_flow_for_device_enrollment(
            USER,
            Some(PASSWORD),
            &[AuthOption::NoDAGFallback, AuthOption::ForceMFA],
            None,
            Some("AccessPass"),
        )
        .await
        .map_err(client_error)?;
    let enrollment = app
        .acquire_token_by_mfa_flow(USER, Some(TAP), None, &mut flow)
        .await
        .map_err(client_error)?;
    let attrs = EnrollAttrs::new(
        DOMAIN.into(),
        Some("interop-linux".into()),
        None,
        None,
        Some("1.0".into()),
    )
    .map_err(client_error)?;
    let (_transport, _cert, device) = app
        .enroll_device(&enrollment.refresh_token, attrs, &mut tpm, &storage)
        .await
        .map_err(client_error)?;
    ensure!(device == DEVICE, "wrong device certificate identity");
    let prt = app
        .acquire_user_prt_by_refresh_token(&enrollment.refresh_token, &mut tpm, &storage)
        .await
        .map_err(client_error)?;
    let token = app
        .exchange_prt_for_access_token(
            &prt,
            vec!["https://graph.microsoft.com/User.Read"],
            None,
            None,
            &mut tpm,
            &storage,
            None,
            None,
        )
        .await
        .map_err(client_error)?;
    ensure!(
        token.amr_mfa().map_err(client_error)?,
        "PRT v3 lost enrollment MFA"
    );
    let renewed = app
        .exchange_prt_for_prt(&prt, &mut tpm, &storage, false)
        .await
        .map_err(client_error)?;
    let token = app
        .exchange_prt_for_access_token(
            &renewed,
            vec![],
            Some(GRAPH.into()),
            None,
            &mut tpm,
            &storage,
            None,
            None,
        )
        .await
        .map_err(client_error)?;
    ensure!(
        token.amr_mfa().map_err(client_error)?,
        "renewal/v1 SSO lost assurance"
    );
    let timed_cookie = app
        .acquire_prt_sso_cookie_with_nonce(&renewed, None, &mut tpm, &storage)
        .await
        .map_err(client_error)?;
    let (_, timed_payload) = mittelblau::crypto::inspect_jwt(&timed_cookie)?;
    ensure!(
        timed_payload["iat"].is_number() && timed_payload.get("request_nonce").is_none(),
        "invalid time-cookie structure"
    );
    let challenge: Value = http()?
        .post(format!("{}/oauth2/token", authority()))
        .form(&[("grant_type", "srv_challenge")])
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let cookie = app
        .acquire_prt_sso_cookie_with_nonce(
            &renewed,
            Some(challenge["Nonce"].as_str().context("missing nonce")?),
            &mut tpm,
            &storage,
        )
        .await
        .map_err(client_error)?;
    // Validate signature, fresh nonce and assurance through the real public
    // authorization endpoint, without a test-only verification backdoor.
    let response = http()?
        .get(url::Url::parse_with_params(
            &format!("{}/oauth2/authorize", authority()),
            &[
                ("client_id", "ci"),
                ("response_type", "code"),
                ("redirect_uri", "https://example.test/callback"),
                ("resource", GRAPH),
            ],
        )?)
        .header("x-ms-refreshtokencredential", cookie)
        .send()
        .await?;
    ensure!(
        response.status() == reqwest::StatusCode::FOUND,
        "browser cookie proof rejected"
    );
    let cookie_code = authorization_code(
        response
            .headers()
            .get(reqwest::header::LOCATION)
            .context("missing cookie callback")?
            .to_str()?,
    )?;
    let cookie_token: Value = http()?
        .post(format!("{}/oauth2/token", authority()))
        .form(&[
            ("grant_type", "authorization_code"),
            ("client_id", "ci"),
            ("redirect_uri", "https://example.test/callback"),
            ("code", cookie_code.as_str()),
        ])
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let (_, cookie_claims) = mittelblau::crypto::inspect_jwt(
        cookie_token["access_token"]
            .as_str()
            .context("missing cookie token")?,
    )?;
    ensure!(
        cookie_claims["amr"]
            .as_array()
            .is_some_and(|amr| amr.iter().any(|value| value == "mfa" || value == "ngcmfa")),
        "cookie grant lost MFA assurance"
    );
    let drs = himmelblau::discovery::Services::new(
        enrollment
            .access_token
            .as_ref()
            .context("missing DRS bearer")?,
        DOMAIN,
        crate::client::CLIENT_TIMEOUT,
    )
    .await
    .map_err(client_error)?;
    ensure!(
        !drs.request_nonce(TENANT, enrollment.access_token.as_ref().unwrap())
            .await
            .map_err(client_error)?
            .is_empty(),
        "empty DRS nonce"
    );
    ensure!(
        app.resolve_nametosid(USER, &mut tpm, &storage)
            .await
            .is_err(),
        "unimplemented directory SID mapping succeeded"
    );
    let hello = app
        .provision_hello_for_business_key(&enrollment, &mut tpm, &storage, "123456")
        .await
        .map_err(client_error)?;
    let token = app
        .acquire_token_by_hello_for_business_key(
            USER,
            &hello,
            vec!["https://graph.microsoft.com/User.Read"],
            None,
            None,
            &mut tpm,
            &storage,
            "123456",
        )
        .await
        .map_err(client_error)?;
    ensure!(
        token.amr_ngcmfa().map_err(client_error)?,
        "Hello lost its actual key assurance"
    );
    ensure!(
        app.acquire_token_by_hello_for_business_key(
            USER,
            &hello,
            vec![],
            None,
            None,
            &mut tpm,
            &storage,
            "wrong-pin"
        )
        .await
        .is_err(),
        "incorrect Hello PIN accepted"
    );
    let hello_prt = app
        .acquire_user_prt_by_hello_for_business_key(USER, &hello, &mut tpm, &storage, "123456")
        .await
        .map_err(client_error)?;
    ensure!(
        app.acquire_device_p2p_certificate(TENANT, "interop-linux", None, &mut tpm, &storage)
            .await
            .is_err(),
        "unsupported P2P device certificate succeeded"
    );
    ensure!(
        app.acquire_user_p2p_certificate(&hello_prt, &mut tpm, &storage)
            .await
            .is_err(),
        "unsupported P2P user certificate succeeded"
    );
    // Positive control: the same password works with required TOTP MFA.
    let mut password_flow = app
        .initiate_acquire_token_by_mfa_flow_for_device_enrollment(
            USER,
            Some(PASSWORD),
            &[AuthOption::NoDAGFallback, AuthOption::ForceMFA],
            None,
            Some("PhoneAppOTP"),
        )
        .await
        .map_err(client_error)?;
    let control = app
        .acquire_token_by_mfa_flow(
            USER,
            Some(&crate::client::totp()?),
            None,
            &mut password_flow,
        )
        .await
        .map_err(client_error)?;
    ensure!(
        control.amr_mfa().map_err(client_error)?,
        "password+TOTP control lost MFA"
    );
    let mark = crate::client::request_rows(directory)?.len();
    // The fake server does not implement this signed grant. This proves an
    // explicit unsupported rejection with valid credentials, not MFA policy.
    ensure!(
        matches!(app.acquire_user_prt_by_username_password(USER, PASSWORD, &mut tpm, &storage).await, Err(himmelblau::error::MsalError::AcquireTokenFailed(ref e)) if e.error == "invalid_request"),
        "unsupported password PRT path did not return invalid_request"
    );
    ensure!(
        crate::client::request_rows(directory)?[mark..]
            .iter()
            .any(|r| r["status"] == 400 && r["signed_grant"] == "password"),
        "no new signed-password rejection"
    );
    let rsa = openssl::rsa::Rsa::generate(2048)?;
    let mut wire = vec![];
    for part in [
        b"ssh-rsa".as_slice(),
        rsa.e().to_vec().as_slice(),
        &[&[0u8][..], rsa.n().to_vec().as_slice()].concat(),
    ] {
        wire.extend((part.len() as u32).to_be_bytes());
        wire.extend(part);
    }
    let ssh = format!("ssh-rsa {} interop", mittelblau::crypto::b64(&wire));
    ensure!(
        app.exchange_prt_for_ssh_certificate(&hello_prt, &ssh, &mut tpm, &storage)
            .await
            .is_err(),
        "unsupported SSH certificate exchange succeeded"
    );
    // PoP is blocked at its broker-refresh prerequisite. Require that real
    // operation's request; its unreachable private POST is a labelled probe.
    let pop_mark = crate::client::request_rows(directory)?.len();
    ensure!(
        app.exchange_prt_for_access_token(
            &hello_prt,
            vec!["https://graph.microsoft.com/User.Read"],
            None,
            None,
            &mut tpm,
            &storage,
            None,
            Some("{\"kty\":\"RSA\",\"kid\":\"interop\"}")
        )
        .await
        .is_err(),
        "unsupported PoP unexpectedly succeeded"
    );
    ensure!(
        crate::client::request_rows(directory)?[pop_mark..]
            .iter()
            .any(|r| r["status"] == 400
                && r["request_client"] == "broker"
                && r["signed_grant"] == "refresh_token"),
        "PoP prerequisite has no new broker refresh rejection"
    );
    let graph_token = app
        .exchange_prt_for_access_token(
            &hello_prt,
            vec![],
            Some(GRAPH.into()),
            None,
            &mut tpm,
            &storage,
            None,
            None,
        )
        .await
        .map_err(client_error)?;
    graph(&graph_token).await?;
    Ok(())
}
async fn graph(token: &himmelblau::auth::UserToken) -> Result<()> {
    let graph = Graph::new(
        "odc.officeapps.live.com",
        DOMAIN,
        None,
        None,
        None,
        crate::client::CLIENT_TIMEOUT,
    )
    .await
    .map_err(client_error)?;
    ensure!(
        graph.tenant_id().await.map_err(client_error)? == TENANT,
        "wrong federation discovery"
    );
    let bearer = token
        .access_token
        .as_ref()
        .context("missing Graph bearer")?;
    ensure!(
        graph
            .request_user(bearer, USER)
            .await
            .map_err(client_error)?
            .id
            == OID,
        "wrong Graph user"
    );
    ensure!(
        matches!(graph.request_user_exact(bearer, OID).await.map_err(client_error)?,
        himmelblau::graph::ExactUserLookup::Found(user) if user.id == OID),
        "exact Graph lookup lost the known user"
    );
    ensure!(
        matches!(
            graph
                .request_user_exact(bearer, "absent@example.test")
                .await
                .map_err(client_error)?,
            himmelblau::graph::ExactUserLookup::NotFound
        ),
        "unknown user was fabricated"
    );
    ensure!(
        graph
            .request_user_groups(bearer)
            .await
            .map_err(client_error)?
            .iter()
            .any(|group| group.id == GROUP),
        "paginated membership lost allowed group"
    );
    ensure!(
        graph
            .request_user_groups_by_user_id(bearer, OID)
            .await
            .map_err(client_error)?
            .iter()
            .any(|group| group.id == GROUP),
        "by-ID paginated membership lost allowed group"
    );
    // The published helper is unused by Himmelblau's normal membership path.
    // Tolerate only its reported collection-decoding defect; still validate the
    // real collection below and reject every other client failure.
    match graph.request_group(bearer, "ci-users").await {
        Ok(group) => {
            ensure!(group.id == GROUP, "wrong group returned by client");
        }
        Err(himmelblau::error::MsalError::InvalidJson(message))
            if message.contains("missing field `displayName`") =>
        {
            eprintln!(
                "::warning title=Known libhimmelblau issue 2077::request_group cannot decode a Graph collection; independent response validation remains enabled. https://github.com/himmelblau-idm/himmelblau/issues/2077"
            );
        }
        Err(error) => return Err(client_error(error)),
    }
    let group: Value = http()?
        .get(url::Url::parse_with_params(
            "https://graph.microsoft.com/v1.0/groups",
            &[("$filter", "displayName eq 'ci-users'")],
        )?)
        .bearer_auth(bearer)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    ensure!(
        group["value"][0]["id"] == GROUP
            && group["value"][0]["displayName"] == "ci-users"
            && group.get("displayName").is_none(),
        "Graph collection response lost the group or used a nonstandard envelope"
    );
    graph
        .request_all_users_with_extension_attributes(bearer)
        .await
        .map_err(client_error)?;
    graph
        .request_all_groups_with_extension_attributes(bearer)
        .await
        .map_err(client_error)?;
    graph
        .fetch_user_extension_attributes(bearer, vec!["extensionAttribute1"])
        .await
        .map_err(client_error)?;
    graph
        .fetch_user_extension_attributes_by_user_id(bearer, OID, vec!["extensionAttribute1"])
        .await
        .map_err(client_error)?;
    graph
        .fetch_group_extension_attributes(GROUP, bearer, vec!["extensionAttribute1"])
        .await
        .map_err(client_error)?;
    ensure!(
        graph
            .assign_device_to_user(bearer, DEVICE, USER)
            .await
            .is_err(),
        "unimplemented owner mutation succeeded"
    );
    ensure!(
        graph
            .fetch_user_profile_photo(bearer, tempfile::tempfile()?)
            .await
            .is_err(),
        "unimplemented profile photo succeeded"
    );
    ensure!(
        graph.intune_service_endpoints(bearer).await.is_err(),
        "invented Intune endpoints"
    );

    Ok(())
}
pub async fn rejections() -> Result<()> {
    let app = crate::client::app()?;
    let token = app
        .acquire_token_by_username_password(
            USER,
            PASSWORD,
            vec!["https://graph.microsoft.com/User.Read"],
        )
        .await
        .map_err(client_error)?;
    let confidential = ConfidentialClientApplication::new(
        "ci",
        Some(&authority()),
        ClientCredential::from_secret("interop-confidential-secret".into()),
        crate::client::CLIENT_TIMEOUT,
    )
    .map_err(client_error)?;
    confidential
        .acquire_token_silent(vec!["https://graph.microsoft.com/.default"], None)
        .await
        .map_err(client_error)?;
    ensure!(
        confidential
            .acquire_token_on_behalf_of(
                token.access_token.as_ref().unwrap(),
                vec!["https://graph.microsoft.com/User.Read"],
                None
            )
            .await
            .is_err(),
        "unimplemented OBO succeeded"
    );
    let endpoints: IntuneServiceEndpoints = serde_json::from_value(json!({"value":[
        {"providerName":"LinuxEnrollmentService","uri":"https://login.microsoftonline.com/intune"},
        {"providerName":"LinuxDeviceCheckinService","uri":"https://login.microsoftonline.com/intune"},
        {"providerName":"IWService","uri":"https://login.microsoftonline.com/intune"}]}))?;
    ensure!(
        himmelblau::intune::fetch_intune_portal_versions(Some(
            "https://login.microsoftonline.com/unsupported-portal-index"
        ))
        .await
        .is_err(),
        "unimplemented portal index succeeded"
    );
    let intune = IntuneForLinux::new(endpoints, None, crate::client::CLIENT_TIMEOUT)
        .map_err(client_error)?;
    let attrs = EnrollAttrs::new(
        DOMAIN.into(),
        Some("interop-linux".into()),
        None,
        None,
        None,
    )
    .map_err(client_error)?;
    let mut tpm = BoxedDynTpm::new(SoftTpm::new());
    let auth: AuthValue = AuthValue::generate()
        .map_err(|e| anyhow::anyhow!("{e:?}"))?
        .parse()
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    let machine = tpm
        .root_storage_key_create(&auth)
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    let storage = tpm
        .root_storage_key_load(&auth, &machine)
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    ensure!(
        intune
            .enroll(&token, &attrs, DEVICE, &mut tpm, &storage)
            .await
            .is_err(),
        "unimplemented MDM enrollment succeeded"
    );
    ensure!(
        intune.details(&token, &attrs, DEVICE).await.is_err(),
        "unimplemented MDM details succeeded"
    );
    ensure!(
        intune
            .status(
                &token,
                IntuneStatus {
                    device_id: Some(DEVICE.into()),
                    policy_statuses: vec![]
                }
            )
            .await
            .is_err(),
        "unimplemented MDM status succeeded"
    );
    ensure!(
        intune.policies(&token, DEVICE).await.is_err(),
        "unimplemented MDM policy succeeded"
    );
    ensure!(
        intune.get_compliance_info(&token, DEVICE).await.is_err(),
        "unimplemented compliance succeeded"
    );
    // Unreachable private continuations and excluded NGC/Microsoft/AD FS
    // surfaces are still probed locally. These are clearly recorded as wire
    // rejection probes, not attributed to the external client.
    let client = http()?;
    let probes: Value = serde_json::from_str(include_str!("../rejection-probes.json"))?;
    for probe in probes.as_array().unwrap() {
        let method = reqwest::Method::from_bytes(probe["method"].as_str().unwrap().as_bytes())?;
        let mut request = client.request(
            method,
            format!(
                "https://login.microsoftonline.com{}",
                probe["path"].as_str().unwrap()
            ),
        );
        request = request
            .header("x-mittelblau-driver", "probe")
            .bearer_auth(token.access_token.as_ref().unwrap());
        if let Some(form) = probe.get("form") {
            request = request.form(form);
        } else {
            request = request.json(probe.get("json").unwrap_or(&Value::Null));
        }
        let response = request.send().await?;
        ensure!(
            response.status().as_u16()
                == probe["status"].as_u64().context("probe status missing")? as u16,
            "rejection probe unexpectedly succeeded: {}",
            probe["path"]
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cookie_callback_requires_the_exact_destination_and_one_real_code() -> Result<()> {
        assert_eq!(
            authorization_code("https://example.test/callback?code=accepted&state=ci")?,
            "accepted"
        );
        for location in [
            "https://example.test/callback?error=access_denied",
            "https://example.test/callback?code=valid&error=access_denied",
            "https://example.test/callback?code=",
            "https://example.test/callback?code=one&code=two",
            "https://example.test/other?code=valid",
            "https://attacker.test/callback?code=valid",
            "https://example.test/callback?code=valid#fragment",
            "https://user@example.test/callback?code=valid",
        ] {
            assert!(authorization_code(location).is_err(), "accepted {location}");
        }
        Ok(())
    }
}
