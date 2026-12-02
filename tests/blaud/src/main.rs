//! Disposable test server executable; never a production daemon.
use anyhow::{Context, Result, bail};
use blaud::{adapter::TestServer, profiles};
use mittelblau::{crypto::inspect_jwt, server::Request};
use std::{
    collections::HashMap,
    fs,
    io::{Read, Write},
    path::Path,
};
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    let directory = Path::new(
        args.get(2)
            .context("usage: mittelblau-test-server pki|serve DIRECTORY [PORT]")?,
    );
    match args.get(1).map(String::as_str) {
        Some("pki") => profiles::initialize(directory),
        Some("serve") => {
            let port = args.get(3).map(|p| p.parse()).transpose()?.unwrap_or(443);
            let scenario = args.get(4).map(String::as_str).unwrap_or("normal");
            let core = profiles::backend(directory, scenario)?;
            let mut backend = TestServer::new(core).with_event_log(&directory.join("events.json"));
            let listener = tiny_http::Server::https(
                ("127.0.0.1", port),
                tiny_http::SslConfig {
                    certificate: fs::read(directory.join("server.pem"))?,
                    private_key: fs::read(directory.join("server.key"))?,
                },
            )
            .map_err(|error| anyhow::anyhow!("{error}"))?;
            let mut capture = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(directory.join("requests.jsonl"))?;
            for mut incoming in listener.incoming_requests() {
                let mut body = vec![];
                incoming
                    .as_reader()
                    .take(1024 * 1024 + 1)
                    .read_to_end(&mut body)?;
                if body.len() > 1024 * 1024 {
                    incoming.respond(tiny_http::Response::empty(413))?;
                    continue;
                }
                let request = Request {
                    method: incoming.method().as_str().into(),
                    target: incoming.url().into(),
                    headers: incoming
                        .headers()
                        .iter()
                        .map(|h| {
                            (
                                h.field.as_str().to_string().to_ascii_lowercase(),
                                h.value.as_str().into(),
                            )
                        })
                        .collect::<HashMap<_, _>>(),
                    body,
                };
                let reply = backend.dispatch(&request)?;
                let path = request.target.split('?').next().unwrap_or("");
                let safe_path = path
                    .split('/')
                    .map(|part| {
                        if part.len() > 256 || part.starts_with("eyJ") {
                            "[redacted]"
                        } else {
                            part
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("/");
                let data: serde_json::Value =
                    serde_json::from_slice(&request.body).unwrap_or_default();
                let reply_data: serde_json::Value =
                    serde_json::from_slice(&reply.body).unwrap_or_default();
                let selected = data["AuthMethodId"]
                    .as_str()
                    .or_else(|| reply_data["AuthMethodId"].as_str())
                    .filter(|m| {
                        matches!(
                            *m,
                            "PhoneAppOTP"
                                | "OneWaySMS"
                                | "ConsolidatedTelephony"
                                | "EmailOTP"
                                | "TwoWayVoiceOffice"
                                | "TwoWayVoiceMobile"
                                | "TwoWayVoiceAlternateMobile"
                        )
                    });
                let form: HashMap<String, String> = url::form_urlencoded::parse(&request.body)
                    .into_owned()
                    .collect();
                let grant = form.get("grant_type").map(String::as_str).filter(|v| {
                    matches!(
                        *v,
                        "password"
                            | "refresh_token"
                            | "authorization_code"
                            | "client_credentials"
                            | "srv_challenge"
                            | "urn:ietf:params:oauth:grant-type:device_code"
                            | "urn:ietf:params:oauth:grant-type:jwt-bearer"
                    )
                });
                let signed = form
                    .get("request")
                    .and_then(|s| inspect_jwt(s).ok())
                    .and_then(|(_, p)| p["grant_type"].as_str().map(str::to_owned))
                    .filter(|v| matches!(v.as_str(), "device_auth" | "refresh_token" | "password"));
                let token_type = form
                    .get("token_type")
                    .filter(|v| matches!(v.as_str(), "ssh-cert" | "pop"));
                let version = form
                    .get("prt_protocol_version")
                    .filter(|v| matches!(v.as_str(), "3.0" | "4.0"));
                let driver = request
                    .headers
                    .get("x-mittelblau-driver")
                    .map(String::as_str)
                    .filter(|v| matches!(*v, "fixture" | "probe"))
                    .unwrap_or("libhimmelblau");
                let auth_success = reply_data["Success"].as_bool();
                let auth_result = reply_data["ResultValue"].as_str().filter(|v| {
                    matches!(
                        *v,
                        "Success" | "AuthenticationPending" | "AuthenticationFailed"
                    )
                });
                let report_scenario = scenario.strip_prefix("sdk-").unwrap_or(scenario);
                writeln!(
                    capture,
                    "{}",
                    serde_json::json!({"scenario":report_scenario,"driver":driver,"method":request.method,"path":safe_path,"status":reply.status,"auth_method":selected,"auth_success":auth_success,"auth_result":auth_result,"grant_type":grant,"signed_grant":signed,"token_type":token_type,"prt_protocol_version":version})
                )?;
                capture.flush()?;
                let mut response =
                    tiny_http::Response::from_data(reply.body).with_status_code(reply.status);
                for (key, value) in reply.headers {
                    response.add_header(
                        tiny_http::Header::from_bytes(key, value)
                            .map_err(|_| anyhow::anyhow!("invalid response header"))?,
                    );
                }
                incoming.respond(response)?;
            }
            Ok(())
        }
        _ => bail!("usage: mittelblau-test-server pki|serve DIRECTORY [PORT]"),
    }
}
