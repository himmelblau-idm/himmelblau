//! Negative cases use the real client and require a protocol-specific failure.
use crate::{
    client::{app, authority, http, totp},
    client_error,
};
use anyhow::{Result, ensure};
use blaud::{adapter::fixtures::USER, profiles::PASSWORD};
use himmelblau::{
    auth::{AuthOption, MFAAuthContinue, PublicClientApplication},
    error::MsalError,
};
use std::{
    fs,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const SCOPE: &str = "https://graph.microsoft.com/User.Read";
async fn flow(app: &PublicClientApplication, method: &str) -> Result<MFAAuthContinue> {
    app.initiate_acquire_token_by_mfa_flow(
        USER,
        Some(PASSWORD),
        vec![SCOPE],
        None,
        &[AuthOption::NoDAGFallback, AuthOption::ForceMFA],
        None,
        Some(method),
    )
    .await
    .map_err(client_error)
}
fn grant_error<T>(result: Result<T, MsalError>, expected: &str) -> Result<()> {
    ensure!(
        matches!(result, Err(MsalError::AcquireTokenFailed(ref error)) if error.error == expected),
        "expected protocol denial {expected}; success, transport errors and unrelated errors fail"
    );
    Ok(())
}
fn totp_at(time: u64) -> Result<String> {
    use openssl::{hash::MessageDigest, pkey::PKey, sign::Signer};
    let key = PKey::hmac(blaud::profiles::TOTP_SECRET)?;
    let mut signer = Signer::new(MessageDigest::sha1(), &key)?;
    let digest = signer.sign_oneshot_to_vec(&(time / 30).to_be_bytes())?;
    let offset = (digest[19] & 15) as usize;
    Ok(format!(
        "{:06}",
        (u32::from_be_bytes(digest[offset..offset + 4].try_into()?) & 0x7fffffff) % 1_000_000
    ))
}
fn advance_clock(directory: &Path, offset: u64) -> Result<()> {
    fs::write(directory.join("clock-offset.next"), offset.to_string())?;
    fs::rename(
        directory.join("clock-offset.next"),
        directory.join("clock-offset"),
    )?;
    Ok(())
}
fn invalid_time_code(now: u64, future: bool) -> Result<String> {
    let valid: Vec<String> = [-60_i64, -30, 0, 30, 60]
        .iter()
        .map(|delta| totp_at((now as i64 + delta) as u64))
        .collect::<Result<_>>()?;
    for offset in [300, 600, 900, 1200] {
        let code = totp_at(if future { now + offset } else { now - offset })?;
        if !valid.contains(&code) {
            return Ok(code);
        }
    }
    anyhow::bail!("unable to obtain a distinct out-of-window OTP")
}
pub async fn run(directory: &Path, case: &str) -> Result<()> {
    let app = app()?;
    if case.starts_with("edge-mfa-expired-") {
        let method = match case {
            "edge-mfa-expired-totp" => "PhoneAppOTP",
            "edge-mfa-expired-sms" => "OneWaySMS",
            "edge-mfa-expired-voice" => "TwoWayVoiceOffice",
            _ => anyhow::bail!("unknown expiry case"),
        };
        let mut state = flow(&app, method).await?;
        let mark = crate::client::request_rows(directory)?.len();
        advance_clock(directory, 301)?;
        let data = if method == "PhoneAppOTP" {
            Some(totp_at(
                SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() + 301,
            )?)
        } else if method == "OneWaySMS" {
            Some(fs::read_to_string(directory.join("delivered-code"))?)
        } else {
            None
        };
        let result = app
            .acquire_token_by_mfa_flow(
                USER,
                data.as_deref(),
                if data.is_none() { Some(1) } else { None },
                &mut state,
            )
            .await;
        ensure!(
            matches!(result, Err(MsalError::GeneralFailure(ref message)) if message == "EndAuth Authentication request failed"),
            "expired MFA did not produce the expected EndAuth denial"
        );
        let rows = crate::client::request_rows(directory)?;
        ensure!(
            rows[mark..]
                .iter()
                .any(|r| r["path"] == "/common/SAS/EndAuth"
                    && r["status"] == 400
                    && r["auth_method"] == method),
            "expired MFA has no new method-bound EndAuth rejection"
        );
        // Expiry removes the MFA session and returns HTTP 400. An invalid OTP
        // instead returns HTTP 200/Success=false (MFAInvalidCode), which cannot
        // satisfy either the SDK error or the request witness above.
        // A fresh session at the same advanced time must still authenticate.
        let mut fresh = flow(&app, method).await?;
        let data = match method {
            "PhoneAppOTP" => Some(totp_at(
                SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() + 301,
            )?),
            "OneWaySMS" => Some(fs::read_to_string(directory.join("delivered-code"))?),
            _ => None,
        };
        if data.is_none() {
            ensure!(
                matches!(
                    app.acquire_token_by_mfa_flow(USER, None, Some(1), &mut fresh)
                        .await,
                    Err(MsalError::MFAPollContinue)
                ),
                "fresh voice session skipped pending"
            );
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        let token = app
            .acquire_token_by_mfa_flow(
                USER,
                data.as_deref(),
                if data.is_none() { Some(2) } else { None },
                &mut fresh,
            )
            .await
            .map_err(client_error)?;
        ensure!(
            token.amr_mfa().map_err(client_error)?,
            "fresh session lost MFA"
        );
        return Ok(());
    }
    if case.starts_with("edge-totp-") {
        let mut state = flow(&app, "PhoneAppOTP").await?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let bad = match case {
            "edge-totp-expired" => invalid_time_code(now, false)?,
            "edge-totp-future" => invalid_time_code(now, true)?,
            "edge-totp-empty" => String::new(),
            "edge-totp-short" => "12345".into(),
            "edge-totp-long" => "1234567".into(),
            "edge-totp-replay" => {
                if now % 30 > 20 {
                    tokio::time::sleep(Duration::from_secs(31 - now % 30)).await;
                }
                let code = totp()?;
                let token = app
                    .acquire_token_by_mfa_flow(USER, Some(&code), None, &mut state)
                    .await
                    .map_err(client_error)?;
                ensure!(
                    token.amr_mfa().map_err(client_error)?,
                    "TOTP lost assurance"
                );
                state = flow(&app, "PhoneAppOTP").await?;
                code
            }
            _ => anyhow::bail!("unknown TOTP edge"),
        };
        ensure!(
            matches!(
                app.acquire_token_by_mfa_flow(USER, Some(&bad), None, &mut state)
                    .await,
                Err(MsalError::MFAInvalidCode(_))
            ),
            "bad/replayed OTP was not specifically rejected"
        );
        if case == "edge-totp-replay" {
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            tokio::time::sleep(Duration::from_secs(31 - now % 30)).await;
        }
        let token = app
            .acquire_token_by_mfa_flow(USER, Some(&totp()?), None, &mut state)
            .await
            .map_err(client_error)?;
        ensure!(token.amr_mfa().map_err(client_error)?, "OTP retry lost MFA");
        return Ok(());
    }
    if case == "edge-sms-session-binding" {
        let mut first = flow(&app, "OneWaySMS").await?;
        let a = fs::read_to_string(directory.join("delivered-code"))?;
        let mut second = flow(&app, "OneWaySMS").await?;
        let mut b = fs::read_to_string(directory.join("delivered-code"))?;
        // Independently generated six-digit codes can coincide; obtain another
        // session rather than introducing a one-in-a-million flaky assertion.
        if a == b {
            second = flow(&app, "OneWaySMS").await?;
            b = fs::read_to_string(directory.join("delivered-code"))?;
        }
        ensure!(a != b, "could not obtain distinct fixture codes");
        ensure!(
            matches!(
                app.acquire_token_by_mfa_flow(USER, Some(&a), None, &mut second)
                    .await,
                Err(MsalError::MFAInvalidCode(_))
            ),
            "code crossed authentication sessions"
        );
        for (state, code) in [(&mut first, a), (&mut second, b)] {
            let token = app
                .acquire_token_by_mfa_flow(USER, Some(&code), None, state)
                .await
                .map_err(client_error)?;
            ensure!(
                token.amr_mfa().map_err(client_error)?,
                "session-bound SMS retry lost MFA"
            );
        }
        return Ok(());
    }
    if case.starts_with("edge-device-") {
        let state = app
            .initiate_device_flow(vec![SCOPE])
            .await
            .map_err(client_error)?;
        match case {
            "edge-device-expired" => {
                advance_clock(directory, 901)?;
                grant_error(
                    app.acquire_token_by_device_flow(state).await,
                    "expired_token",
                )?;
            }
            "edge-device-client-binding" => {
                let other = PublicClientApplication::new(
                    "client",
                    Some(&authority()),
                    crate::client::CLIENT_TIMEOUT,
                )
                .map_err(client_error)?;
                grant_error(
                    other.acquire_token_by_device_flow(state.clone()).await,
                    "invalid_grant",
                )?;
                grant_error(
                    app.acquire_token_by_device_flow(state).await,
                    "authorization_pending",
                )?;
            }
            "edge-device-unauthenticated-approval" => {
                let response = http()?
                    .post("https://login.microsoftonline.com/common/device")
                    .form(&[
                        ("user_code", state.user_code.as_str()),
                        ("decision", "approve"),
                    ])
                    .send()
                    .await?;
                ensure!(
                    matches!(response.status().as_u16(), 400 | 401),
                    "unauthenticated approval not rejected"
                );
                let rejection: serde_json::Value = response.json().await?;
                ensure!(
                    matches!(
                        rejection["error"].as_str(),
                        Some("invalid_grant" | "invalid_request")
                    ),
                    "unexpected approval rejection"
                );
                grant_error(
                    app.acquire_token_by_device_flow(state).await,
                    "authorization_pending",
                )?;
            }
            _ => anyhow::bail!("unknown device edge"),
        }
        return Ok(());
    }
    if case.starts_with("edge-refresh-") {
        let token = app
            .acquire_token_by_username_password(USER, PASSWORD, vec![SCOPE])
            .await
            .map_err(client_error)?;
        match case {
            "edge-refresh-client-binding" => {
                let other = PublicClientApplication::new(
                    "client",
                    Some(&authority()),
                    crate::client::CLIENT_TIMEOUT,
                )
                .map_err(client_error)?;
                grant_error(
                    other
                        .acquire_token_by_refresh_token(&token.refresh_token, vec![SCOPE])
                        .await,
                    "invalid_grant",
                )?;
                let valid = app
                    .acquire_token_by_refresh_token(&token.refresh_token, vec![SCOPE])
                    .await
                    .map_err(client_error)?;
                ensure!(
                    !valid.amr_mfa().map_err(client_error)?,
                    "password refresh gained MFA"
                );
            }
            "edge-refresh-expired" => {
                advance_clock(directory, 86401)?;
                grant_error(
                    app.acquire_token_by_refresh_token(&token.refresh_token, vec![SCOPE])
                        .await,
                    "invalid_grant",
                )?;
            }
            "edge-refresh-revoked" => {
                http()?
                    .post(format!("{}/oauth2/v2.0/revoke", authority()))
                    .form(&[
                        ("client_id", "29d9ed98-a469-4536-ade2-f981bc1d605e"),
                        ("token", token.refresh_token.as_str()),
                    ])
                    .send()
                    .await?
                    .error_for_status()?;
                grant_error(
                    app.acquire_token_by_refresh_token(&token.refresh_token, vec![SCOPE])
                        .await,
                    "invalid_grant",
                )?;
            }
            _ => anyhow::bail!("unknown refresh edge"),
        }
        return Ok(());
    }
    if case == "edge-password-throttle" {
        app.acquire_token_by_username_password(USER, PASSWORD, vec![SCOPE])
            .await
            .map_err(client_error)?;
        for _ in 0..5 {
            grant_error(
                app.acquire_token_by_username_password(USER, "wrong", vec![SCOPE])
                    .await,
                "invalid_grant",
            )?;
        }
        grant_error(
            app.acquire_token_by_username_password(USER, PASSWORD, vec![SCOPE])
                .await,
            "invalid_grant",
        )?;
        advance_clock(directory, 301)?;
        app.acquire_token_by_username_password(USER, PASSWORD, vec![SCOPE])
            .await
            .map_err(client_error)?;
        return Ok(());
    }
    anyhow::bail!("unknown protocol edge {case}")
}
