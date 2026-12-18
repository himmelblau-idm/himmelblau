//! Disposable test server executable; never a production daemon.
use anyhow::{Context, Result, bail};
use blaud::{adapter::TestServer, profiles};
use mittelblau::crypto::inspect_jwt;
use std::{collections::HashMap, fs, io::Write, path::Path};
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
            let scenarios: Vec<serde_json::Value> = serde_json::from_str(include_str!(
                "../../../.github/scripts/auth_smoke_scenarios.json"
            ))?;
            let origin = if scenarios
                .iter()
                .any(|row| row["name"] == scenario && row["driver"] == "sdk")
            {
                "sdk"
            } else {
                "installed"
            };
            let core = profiles::backend(directory, scenario)?;
            let backend = TestServer::new(core).with_event_log(&directory.join("events.json"));
            use openssl::ssl::{SslAcceptor, SslFiletype, SslMethod};
            let mut tls = SslAcceptor::mozilla_intermediate(SslMethod::tls())?;
            tls.set_certificate_chain_file(directory.join("server.pem"))?;
            tls.set_private_key_file(directory.join("server.key"), SslFiletype::PEM)?;
            tls.check_private_key()?;
            let tls = tls.build();
            let listener = std::net::TcpListener::bind(("127.0.0.1", port))?;
            let capture = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(directory.join("requests.jsonl"))?;
            fs::write(
                directory.join(".listen-address.next"),
                listener.local_addr()?.to_string(),
            )?;
            fs::rename(
                directory.join(".listen-address.next"),
                directory.join("listen-address"),
            )?;
            let state = std::sync::Mutex::new((backend, capture));
            // Fixed worker count bounds stalled connections without holding the
            // backend/capture lock during TLS, request reads or response writes.
            std::thread::scope(|scope| {
                for _ in 0..blaud::transport::WORKERS {
                    scope.spawn(|| {
                        for socket in listener.incoming() {
                            let socket = match socket {
                                Ok(socket) => socket,
                                Err(error) => {
                                    eprintln!("fixture accept error: {error}");
                                    std::thread::sleep(std::time::Duration::from_millis(100));
                                    continue;
                                }
                            };
                            if let Err(error) =
                                serve_connection(socket, &tls, &state, scenario, origin)
                            {
                                eprintln!("fatal fixture dispatch/capture error: {error:#}");
                                std::process::exit(1);
                            }
                        }
                    });
                }
            });
            Ok(())
        }
        _ => bail!("usage: mittelblau-test-server pki|serve DIRECTORY [PORT]"),
    }
}
fn serve_connection(
    socket: std::net::TcpStream,
    tls: &openssl::ssl::SslAcceptor,
    state: &std::sync::Mutex<(TestServer, fs::File)>,
    scenario: &str,
    origin: &str,
) -> Result<()> {
    // Untrusted disconnects and TLS timeouts do not invalidate fixture evidence.
    let Ok(mut stream) = blaud::transport::accept(tls, socket) else {
        return Ok(());
    };
    let request = match blaud::transport::receive(&mut stream) {
        Ok(request) => request,
        Err(status) => {
            let _ = blaud::transport::respond(
                &mut stream,
                mittelblau::server::Reply {
                    status,
                    headers: vec![],
                    body: vec![],
                },
            );
            let _ = stream.shutdown();
            return Ok(());
        }
    };
    let reply = dispatch_and_capture(&request, state, scenario, origin)?;
    let _ = blaud::transport::respond(&mut stream, reply);
    let _ = stream.shutdown();
    Ok(())
}

fn dispatch_and_capture(
    request: &mittelblau::server::Request,
    state: &std::sync::Mutex<(TestServer, fs::File)>,
    scenario: &str,
    origin: &str,
) -> Result<mittelblau::server::Reply> {
    let mut state = state.lock().unwrap_or_else(|error| {
        eprintln!("fatal fixture state poisoned by a backend panic: {error}");
        std::process::exit(1);
    });
    let (backend, capture) = &mut *state;
    let reply = backend
        .dispatch(request)
        .context("fixture backend dispatch")?;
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
    let data: serde_json::Value = serde_json::from_slice(&request.body).unwrap_or_default();
    let reply_data: serde_json::Value = serde_json::from_slice(&reply.body).unwrap_or_default();
    let query: HashMap<String, String> = url::form_urlencoded::parse(
        request
            .target
            .split_once('?')
            .map(|(_, q)| q)
            .unwrap_or("")
            .as_bytes(),
    )
    .into_owned()
    .collect();
    let selected = data["AuthMethodId"]
        .as_str()
        .or_else(|| reply_data["AuthMethodId"].as_str())
        .or_else(|| query.get("authMethodId").map(String::as_str))
        .or_else(|| {
            if (path == "/common/GetOneTimeCode" && data["Channel"] == "Authenticator")
                || path == "/common/GetSessionState"
            {
                Some("PhoneAppNotification")
            } else {
                None
            }
        })
        .filter(|m| {
            matches!(
                *m,
                "PhoneAppOTP"
                    | "PhoneAppNotification"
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
    let signed_payload = form
        .get("request")
        .and_then(|s| inspect_jwt(s).ok())
        .map(|(_, p)| p);
    let request_client = form
        .get("client_id")
        .map(String::as_str)
        .or_else(|| {
            signed_payload
                .as_ref()
                .and_then(|p| p["client_id"].as_str())
        })
        .and_then(|id| match id {
            "04b07795-8ddb-461a-bbee-02f9e1bf7b46" => Some("azure-cli"),
            "29d9ed98-a469-4536-ade2-f981bc1d605e" | "b743a22d-6705-4147-8670-d92fa515ee2b" => {
                Some("broker")
            }
            _ => None,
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
        serde_json::json!({"scenario":report_scenario,"origin":origin,"driver":driver,"method":request.method,"path":safe_path,"status":reply.status,"auth_method":selected,"auth_success":auth_success,"authorization_state":reply_data["AuthorizationState"].as_u64().filter(|n| *n <= 2),"tap_available":reply_data["Credentials"]["HasAccessPass"].as_bool(),"auth_result":auth_result,"grant_type":grant,"signed_grant":signed,"request_client":request_client,"token_type":token_type,"prt_protocol_version":version})
    ).context("writing requests.jsonl")?;
    capture.flush().context("flushing requests.jsonl")?;
    Ok(reply)
}
