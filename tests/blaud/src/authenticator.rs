//! Authenticator uses the public SDK and public browser endpoints. Phone actions
//! are delivered through Mittelblau's out-of-band DeliveryProvider contract.
use crate::{
    client::{GRAPH, app, authority, http, request_rows, totp},
    client_error,
};
use anyhow::{Context, Result, ensure};
use blaud::{adapter::fixtures::USER, profiles::PASSWORD};
use himmelblau::{
    auth::{AuthOption, MFAAuthContinue, PublicClientApplication, UserToken},
    error::MsalError,
};
use serde_json::{Value, json};
use std::{fs, io::Write, os::unix::fs::OpenOptionsExt, path::Path};

const CALLBACK: &str = "https://example.test/callback";
fn field<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v[key].as_str().context("missing browser protocol field")
}
fn config(case: &str) -> Result<Value> {
    let rows: Vec<Value> = serde_json::from_str(include_str!(
        "../../../.github/scripts/auth_smoke_scenarios.json"
    ))?;
    rows.into_iter()
        .find(|v| v["name"] == format!("sdk-{case}"))
        .context("unknown Authenticator case")
}
fn clock(directory: &Path, seconds: u64) -> Result<()> {
    let path = directory.join("clock-offset");
    let old = if path.exists() {
        fs::read_to_string(&path)?.parse::<u64>()?
    } else {
        0
    };
    fs::write(
        directory.join("clock-offset.next"),
        (old + seconds).to_string(),
    )?;
    fs::rename(directory.join("clock-offset.next"), path)?;
    Ok(())
}
fn delivery(directory: &Path) -> Result<Value> {
    Ok(serde_json::from_slice(&fs::read(
        directory.join("authenticator-delivery.json"),
    )?)?)
}
fn phone(directory: &Path, expected: &Value, action: &str) -> Result<()> {
    let number = field(expected, "number")?.parse::<u8>()?;
    ensure!(
        (10..100).contains(&number),
        "invalid number matching challenge"
    );
    if action == "pending" {
        return Ok(());
    }
    let number = if action == "wrong-number" {
        10 + (number - 9) % 90
    } else {
        number
    };
    let value = json!({"transaction":expected["transaction"],"number":number.to_string(),"decision":if action=="deny" {"deny"} else {"approve"}});
    let mut file = fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(directory.join("authenticator-action.json.next"))?;
    file.write_all(serde_json::to_string(&value)?.as_bytes())?;
    drop(file);
    fs::rename(
        directory.join("authenticator-action.json.next"),
        directory.join("authenticator-action.json"),
    )?;
    Ok(())
}
fn displayed(directory: &Path, state: &MFAAuthContinue, action: &str) -> Result<Value> {
    let expected = delivery(directory)?;
    ensure!(
        state
            .msg
            .contains(&format!("number '{}'", field(&expected, "number")?)),
        "SDK did not display the delivered matching number"
    );
    if let Some(entropy) = state.entropy {
        ensure!(
            entropy.to_string() == field(&expected, "number")?,
            "Remote NGC entropy differs from delivery"
        );
    }
    phone(directory, &expected, action)?;
    Ok(expected)
}
async fn initiate(
    app: &PublicClientApplication,
    remote: bool,
    passwordless: bool,
    method: &str,
) -> std::result::Result<MFAAuthContinue, MsalError> {
    let mut options = vec![AuthOption::NoDAGFallback, AuthOption::ForceMFA];
    if remote || passwordless {
        options.push(AuthOption::Passwordless);
    }
    app.initiate_acquire_token_by_mfa_flow(
        USER,
        if remote { None } else { Some(PASSWORD) },
        vec!["https://graph.microsoft.com/User.Read"],
        None,
        &options,
        None,
        Some(method),
    )
    .await
}
async fn poll(
    app: &PublicClientApplication,
    state: &mut MFAAuthContinue,
) -> std::result::Result<UserToken, MsalError> {
    app.acquire_token_by_mfa_flow(USER, None, Some(1), state)
        .await
}
async fn pending(app: &PublicClientApplication, state: &mut MFAAuthContinue) -> Result<()> {
    ensure!(
        matches!(poll(app, state).await, Err(MsalError::MFAPollContinue)),
        "notification did not remain pending before phone approval"
    );
    Ok(())
}
fn assurance(token: &UserToken, remote: bool) -> Result<()> {
    ensure!(
        token.amr_mfa().map_err(client_error)? && token.amr_ngcmfa().map_err(client_error)?,
        "Authenticator lost MFA/ngcmfa assurance"
    );
    let claims = mittelblau::crypto::inspect_jwt(
        token
            .access_token
            .as_ref()
            .context("missing access token")?,
    )?
    .1;
    let pwd = claims["amr"]
        .as_array()
        .context("missing amr")?
        .contains(&json!("pwd"));
    ensure!(
        pwd != remote,
        "passwordless/password-first assurance was changed"
    );
    Ok(())
}
async fn finish(
    app: &PublicClientApplication,
    directory: &Path,
    state: &mut MFAAuthContinue,
    remote: bool,
) -> Result<UserToken> {
    displayed(directory, state, "approve")?;
    clock(directory, 5)?;
    let token = poll(app, state).await.map_err(client_error)?;
    assurance(&token, remote)?;
    Ok(token)
}
fn completion(state: &MFAAuthContinue) -> Result<Vec<(String, String)>> {
    Ok(vec![
        ("code", state.session_id.clone()),
        ("psRNGCSLK", state.session_id.clone()),
        (
            "psRNGCEntropy",
            state
                .entropy
                .context("missing Remote NGC entropy")?
                .to_string(),
        ),
        ("login", USER.into()),
        ("loginfmt", USER.into()),
        ("flowToken", state.flow_token.clone()),
        ("ctx", state.ctx.clone()),
        ("canary", state.canary.clone()),
    ]
    .into_iter()
    .map(|(k, v)| (k.into(), v))
    .collect())
}
async fn rejected(response: reqwest::Response) -> Result<()> {
    ensure!(
        response.status().as_u16() == 400,
        "expected explicit HTTP 400 protocol rejection"
    );
    let value: Value = response.json().await?;
    ensure!(
        matches!(
            value["error"].as_str(),
            Some("invalid_grant" | "invalid_request")
        ),
        "unexpected OAuth rejection"
    );
    Ok(())
}
pub async fn run(directory: &Path, case: &str) -> Result<()> {
    let profile = config(case)?;
    let remote = profile["primary"] == "authenticator";
    if case == "authenticator-ngc-binding" {
        return browser_binding(directory).await;
    }
    if case == "authenticator-ngc-disabled" {
        return disabled(directory).await;
    }
    let application = app()?;
    let method = profile["method"].as_str().unwrap_or("PhoneAppNotification");
    let mark = request_rows(directory)?.len();
    let result = initiate(
        &application,
        remote,
        profile["passwordless"] == true,
        method,
    )
    .await;
    // This published SDK exposes operation HTTP failures as GeneralFailure(String).
    // Keep narrow diagnostics and verify the corresponding method-bound HTTP witness.
    if profile["delivery_failure"] == true {
        ensure!(
            matches!(result, Err(MsalError::MFADAGFallbackDisabled))
                || matches!(&result,Err(MsalError::GeneralFailure(m)) if m=="BeginAuth Authentication request failed"),
            "delivery failure did not produce its expected SDK denial"
        );
        let endpoint = if remote {
            "/common/GetOneTimeCode"
        } else {
            "/common/SAS/BeginAuth"
        };
        ensure!(
            request_rows(directory)?[mark..]
                .iter()
                .any(|r| r["path"] == endpoint
                    && r["status"] == 400
                    && r["auth_method"] == "PhoneAppNotification"),
            "no new push delivery rejection"
        );
        let events: Vec<Value> = serde_json::from_slice(&fs::read(directory.join("events.json"))?)?;
        ensure!(
            events.iter().any(|e| e["event"] == "mfa_delivery_failed"),
            "provider failure not observed"
        );
        ensure!(
            !directory.join("authenticator-delivery.json").exists(),
            "failed provider delivered a notification"
        );
        return Ok(());
    }
    let mut state = result.map_err(client_error)?;
    if method == "PhoneAppOTP" {
        ensure!(state.mfa_method() == method, "fallback did not select TOTP");
        let token = application
            .acquire_token_by_mfa_flow(USER, Some(&totp()?), None, &mut state)
            .await
            .map_err(client_error)?;
        ensure!(
            token.amr_mfa().map_err(client_error)? && !token.amr_ngcmfa().map_err(client_error)?,
            "TOTP fallback gained Authenticator assurance"
        );
        let attempts = request_rows(directory)?;
        let starts: Vec<_> = attempts[mark..]
            .iter()
            .filter(|r| r["path"] == "/common/GetOneTimeCode")
            .collect();
        if profile["push_delivery_failure"] == true {
            ensure!(
                starts.iter().any(|r| r["status"] == 400),
                "missing failed passwordless push before fallback"
            );
        } else {
            ensure!(starts.is_empty(), "unenrolled Authenticator was attempted");
        }
        return Ok(());
    }
    ensure!(
        state.mfa_method() == "PhoneAppNotification",
        "wrong notification method"
    );
    displayed(directory, &state, "pending")?;
    if case == "authenticator-number-as-code" {
        let response=http()?.post(state.url_end_auth.as_ref().context("missing EndAuth")?).header("canary",&state.canary).json(&json!({"Method":"EndAuth","SessionId":state.session_id,"AuthMethodId":"PhoneAppNotification","FlowToken":state.flow_token,"Ctx":state.ctx,"AdditionalAuthData":delivery(directory)?["number"]})).send().await?;
        rejected(response).await?;
    }
    if profile["authenticator_action"] == "session-binding" {
        return binding(&application, directory, state, remote).await;
    }
    if profile["immediate_approval"] == true {
        displayed(directory, &state, "approve")?;
        let token = poll(&application, &mut state).await.map_err(client_error)?;
        assurance(&token, remote)?;
        let token = application
            .acquire_token_by_refresh_token(
                &token.refresh_token,
                vec!["https://graph.microsoft.com/User.Read"],
            )
            .await
            .map_err(client_error)?;
        assurance(&token, remote)?;
        return Ok(());
    }
    pending(&application, &mut state).await?;
    let action = profile["authenticator_action"]
        .as_str()
        .unwrap_or("approve");
    if action == "expired" {
        clock(directory, 301)?;
        // A late approval must not revive the expired authentication session.
        displayed(directory, &state, "approve")?;
        let mark = request_rows(directory)?.len();
        ensure!(
            matches!(poll(&application,&mut state).await,Err(MsalError::GeneralFailure(ref m)) if m=="EndAuth Authentication request failed"),
            "expired push did not produce expected SDK rejection"
        );
        let endpoint = if remote {
            "/common/GetSessionState"
        } else {
            "/common/SAS/EndAuth"
        };
        ensure!(
            request_rows(directory)?[mark..]
                .iter()
                .any(|r| r["path"] == endpoint && r["status"] == 400),
            "no new expired notification rejection"
        );
        state = initiate(&application, remote, false, "PhoneAppNotification")
            .await
            .map_err(client_error)?;
        displayed(directory, &state, "pending")?;
        pending(&application, &mut state).await?;
    } else if action == "deny" || action == "wrong-number" {
        displayed(directory, &state, action)?;
        clock(directory, 5)?;
        let mark = request_rows(directory)?.len();
        ensure!(
            matches!(
                poll(&application, &mut state).await,
                Err(MsalError::AuthorizationDenied)
            ),
            "phone denial was not terminal"
        );
        ensure!(
            request_rows(directory)?[mark..]
                .iter()
                .any(|r| (r["authorization_state"] == 1
                    || (r["auth_success"] == false && r["auth_result"] == "AuthenticationFailed"))
                    && r["status"] == 200),
            "denial has no terminal server witness"
        );
        state = initiate(&application, remote, false, "PhoneAppNotification")
            .await
            .map_err(client_error)?;
        displayed(directory, &state, "pending")?;
        pending(&application, &mut state).await?;
    } else if action == "pending" {
        clock(directory, 5)?;
        pending(&application, &mut state).await?;
    }
    let replay = if case == "authenticator-ngc-replay" {
        Some((state.url_post.clone(), completion(&state)?))
    } else {
        None
    };
    let token = finish(&application, directory, &mut state, remote).await?;
    let refresh = application
        .acquire_token_by_refresh_token(
            &token.refresh_token,
            vec!["https://graph.microsoft.com/User.Read"],
        )
        .await
        .map_err(client_error)?;
    assurance(&refresh, remote)?;
    if let Some((url, form)) = replay {
        rejected(http()?.post(url).form(&form).send().await?).await?;
    }
    Ok(())
}
async fn binding(
    app: &PublicClientApplication,
    directory: &Path,
    mut first: MFAAuthContinue,
    remote: bool,
) -> Result<()> {
    let a = delivery(directory)?;
    let mut second = initiate(app, remote, false, "PhoneAppNotification")
        .await
        .map_err(client_error)?;
    let b = displayed(directory, &second, "pending")?;
    phone(directory, &a, "approve")?;
    pending(app, &mut second).await?;
    pending(app, &mut first).await?;
    clock(directory, 5)?;
    let token = poll(app, &mut first).await.map_err(client_error)?;
    assurance(&token, remote)?;
    // Even a current number cannot authorize a different notification transaction.
    let mut wrong = b.clone();
    wrong["transaction"] = a["transaction"].clone();
    phone(directory, &wrong, "approve")?;
    pending(app, &mut second).await?;
    clock(directory, 5)?;
    phone(directory, &b, "approve")?;
    let token = poll(app, &mut second).await.map_err(client_error)?;
    assurance(&token, remote)?;
    Ok(())
}
async fn browser_page() -> Result<Value> {
    let text = http()?
        .get(format!("{}/oauth2/authorize", authority()))
        .query(&[
            ("client_id", "ci"),
            ("response_type", "code"),
            ("redirect_uri", CALLBACK),
            ("resource", GRAPH),
            ("amr_values", "mfa"),
        ])
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;
    let source = text
        .split_once("$Config=")
        .context("missing browser config")?
        .1
        .split_once(";\n")
        .context("incomplete browser config")?
        .0;
    Ok(serde_json::from_str(source)?)
}
async fn credentials(page: &Value) -> Result<Value> {
    Ok(http()?.post("https://login.microsoftonline.com/common/GetCredentialType").json(&json!({"username":USER,"flowToken":page["sFT"],"originalRequest":page["sCtx"],"isRemoteNGCSupported":true})).send().await?.error_for_status()?.json().await?)
}
async fn begin(page: &Value) -> Result<reqwest::Response> {
    Ok(http()?.post("https://login.microsoftonline.com/common/GetOneTimeCode").header("canary",field(page,"canary")?).json(&json!({"Channel":"Authenticator","OldDeviceCode":page["sessionId"],"FlowToken":page["sFT"],"OriginalRequest":page["sCtx"]})).send().await?)
}
async fn browser_poll(id: &str, query: &str, canary: &str) -> Result<reqwest::Response> {
    Ok(http()?
        .post("https://login.microsoftonline.com/common/GetSessionState")
        .query(&[("code", query)])
        .header("canary", canary)
        .json(&json!({"DeviceCode":id}))
        .send()
        .await?)
}
async fn disabled(directory: &Path) -> Result<()> {
    let page = browser_page().await?;
    let c = credentials(&page).await?;
    ensure!(
        c["Credentials"]["HasRemoteNGC"] == false,
        "disabled Remote NGC advertised"
    );
    rejected(begin(&page).await?).await?;
    let app = app()?;
    let mut state = initiate(&app, false, false, "PhoneAppNotification")
        .await
        .map_err(client_error)?;
    displayed(directory, &state, "pending")?;
    pending(&app, &mut state).await?;
    finish(&app, directory, &mut state, false).await?;
    Ok(())
}
async fn browser_binding(directory: &Path) -> Result<()> {
    let page = browser_page().await?;
    let c = credentials(&page).await?;
    ensure!(
        c["Credentials"]["HasRemoteNGC"] == true,
        "passwordless enrollment not advertised"
    );
    let challenge: Value = begin(&page).await?.error_for_status()?.json().await?;
    let params = &challenge["RemoteNgcParams"];
    let id = field(params, "SessionIdentifier")?;
    let canary = field(&page, "canary")?;
    let expected = delivery(directory)?;
    // Use another real, approved session rather than malformed stand-in values.
    let other_page = browser_page().await?;
    credentials(&other_page).await?;
    let other: Value = begin(&other_page).await?.error_for_status()?.json().await?;
    let other_id = field(&other["RemoteNgcParams"], "SessionIdentifier")?;
    let other_canary = field(&other_page, "canary")?;
    let other_phone = delivery(directory)?;
    ensure!(id != other_id, "browser sessions unexpectedly collided");
    let other_pending: Value = browser_poll(other_id, other_id, other_canary)
        .await?
        .error_for_status()?
        .json()
        .await?;
    ensure!(
        other_pending["AuthorizationState"] == 0,
        "second browser skipped pending"
    );

    let mut form = vec![
        ("code".to_owned(), id.to_owned()),
        ("psRNGCSLK".into(), id.into()),
        ("psRNGCEntropy".into(), params["Entropy"].to_string()),
        ("login".into(), USER.into()),
        ("loginfmt".into(), USER.into()),
        ("flowToken".into(), field(&page, "sFT")?.into()),
        ("ctx".into(), field(&page, "sCtx")?.into()),
        ("canary".into(), canary.into()),
    ];
    let login = "https://login.microsoftonline.com/common/login";
    rejected(http()?.post(login).form(&form).send().await?).await?;
    rejected(browser_poll(id, other_id, canary).await?).await?;
    rejected(browser_poll(id, id, other_canary).await?).await?;
    let pending: Value = browser_poll(id, id, canary)
        .await?
        .error_for_status()?
        .json()
        .await?;
    ensure!(
        pending["AuthorizationState"] == 0,
        "browser skipped pending"
    );
    rejected(browser_poll(id, id, canary).await?).await?;
    ensure!(
        field(&expected, "number")?.parse::<u64>()?
            == params["Entropy"]
                .as_u64()
                .context("missing browser matching number")?,
        "browser number differs from phone"
    );
    phone(directory, &expected, "approve")?;
    clock(directory, 5)?;
    let approved: Value = browser_poll(id, id, canary)
        .await?
        .error_for_status()?
        .json()
        .await?;
    ensure!(
        approved["AuthorizationState"] == 2,
        "browser approval not observed"
    );
    phone(directory, &other_phone, "approve")?;
    let other_approved: Value = browser_poll(other_id, other_id, other_canary)
        .await?
        .error_for_status()?
        .json()
        .await?;
    ensure!(
        other_approved["AuthorizationState"] == 2,
        "second browser was not approved"
    );
    for i in 0..form.len() {
        let original = form[i].1.clone();
        form[i].1 = match form[i].0.as_str() {
            "code" | "psRNGCSLK" => other_id.into(),
            "psRNGCEntropy" => {
                (10 + (field(&expected, "number")?.parse::<u8>()? - 9) % 90).to_string()
            }
            "login" | "loginfmt" => "other@example.test".into(),
            "flowToken" => field(&other_page, "sFT")?.into(),
            "ctx" => field(&other_page, "sCtx")?.into(),
            "canary" => other_canary.into(),
            _ => unreachable!(),
        };
        rejected(http()?.post(login).form(&form).send().await?).await?;
        form[i].1 = original;
    }
    let response = http()?.post(login).form(&form).send().await?;
    ensure!(
        response.status().as_u16() == 302,
        "correct browser proof did not authorize"
    );
    let url = url::Url::parse(
        response
            .headers()
            .get("location")
            .context("missing callback")?
            .to_str()?,
    )?;
    let mut destination = url.clone();
    destination.set_query(None);
    ensure!(
        destination.as_str() == CALLBACK,
        "wrong callback or fragment"
    );
    ensure!(
        url.query_pairs().filter(|(key, _)| key == "code").count() == 1,
        "ambiguous callback code"
    );
    let query: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
    ensure!(!query.contains_key("error"), "OAuth callback error");
    let code = query
        .get("code")
        .filter(|v| !v.is_empty())
        .context("empty authorization code")?;
    rejected(http()?.post(login).form(&form).send().await?).await?;
    let redeem = [
        ("grant_type", "authorization_code"),
        ("client_id", "ci"),
        ("code", code.as_str()),
        ("redirect_uri", CALLBACK),
    ];
    let token: Value = http()?
        .post(format!("{}/oauth2/token", authority()))
        .form(&redeem)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let claims = mittelblau::crypto::inspect_jwt(field(&token, "access_token")?)?.1;
    let amr = claims["amr"].as_array().context("missing assurance")?;
    ensure!(
        amr.contains(&json!("ngcmfa"))
            && amr.contains(&json!("mfa"))
            && !amr.contains(&json!("pwd")),
        "browser changed passwordless assurance"
    );
    rejected(
        http()?
            .post(format!("{}/oauth2/token", authority()))
            .form(&redeem)
            .send()
            .await?,
    )
    .await?;
    Ok(())
}
