// Adapted from Mittelblau 9804a7e tests/test-server/src/lib.rs (GPL-3.0-or-later).
//! Explicitly test-only consumer of Mittelblau's public protocol API.
//! Fixture credentials, control routes and failure injection live in this crate.
use anyhow::Result;
use mittelblau::server::{EntraServer, Reply, Request};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
};

#[path = "fixtures.rs"]
pub mod fixtures;

pub struct TestServer {
    backend: EntraServer,
    events: Vec<Value>,
    event_log: Option<PathBuf>,
    failure: Option<String>,
}
fn json_reply(status: u16, value: Value) -> Result<Reply> {
    Ok(Reply {
        status,
        headers: vec![("content-type".into(), "application/json".into())],
        body: serde_json::to_vec(&value)?,
    })
}
impl TestServer {
    pub fn new(backend: EntraServer) -> Self {
        Self {
            backend,
            events: vec![],
            event_log: None,
            failure: None,
        }
    }
    pub fn with_event_log(mut self, path: &Path) -> Self {
        self.event_log = Some(path.into());
        self
    }
    fn event(&mut self, event: Value) {
        if self.events.len() == 4096 {
            self.events.remove(0);
        }
        self.events.push(event);
        if let Some(path) = &self.event_log
            && let Err(error) = serde_json::to_vec_pretty(&self.events)
                .map_err(anyhow::Error::from)
                .and_then(|bytes| fs::write(path, bytes).map_err(Into::into))
        {
            eprintln!("test event log unavailable: {error}");
        }
    }
    /// Test controls are intercepted here; the dependency's EntraServer never
    /// recognizes them, even if its legacy test-support feature is enabled.
    pub fn dispatch(&mut self, request: &Request) -> Result<Reply> {
        let path = request.target.split('?').next().unwrap_or("");
        if request.method == "POST" && path == "/__control" {
            let Ok(data) = serde_json::from_slice::<Value>(&request.body) else {
                return json_reply(400, json!({"error":"invalid control"}));
            };
            let failure = match data.get("failure") {
                Some(Value::Null) => None,
                Some(Value::String(value))
                    if matches!(
                        value.as_str(),
                        "token" | "key" | "post-provision" | "post-provision-consent"
                    ) =>
                {
                    Some(value.as_str())
                }
                _ => return json_reply(400, json!({"error":"invalid control"})),
            };
            self.failure = failure.map(str::to_owned);
            return json_reply(200, json!({}));
        }
        if request.method == "GET" && path == "/__events" {
            return json_reply(200, json!(self.events));
        }
        let form: std::collections::HashMap<String, String> =
            url::form_urlencoded::parse(&request.body)
                .into_owned()
                .collect();
        let fault = if request.method == "POST"
            && path == "/EnrollmentServer/key/"
            && self.failure.as_deref() == Some("key")
        {
            Some(("key_rejected", 90014))
        } else if request.method == "POST"
            && path.to_ascii_lowercase().ends_with("/token")
            && form.get("grant_type").map(String::as_str) != Some("srv_challenge")
        {
            match self.failure.as_deref() {
                Some("token") => Some(("token_rejected", 50173)),
                Some("post-provision-consent") => Some(("post_provision_consent_rejected", 65002)),
                Some("post-provision")
                    if form.get("prt_protocol_version").map(String::as_str) == Some("3.0") =>
                {
                    Some(("post_provision_prt_rejected", 90014))
                }
                _ => None,
            }
        } else {
            None
        };
        if let Some((event, code)) = fault {
            self.event(json!({"event":event}));
            return json_reply(
                400,
                json!({"error":"invalid_grant","error_description":"Test-injected failure","error_codes":[code]}),
            );
        }
        let reply = self.backend.dispatch(request);
        for event in self.backend.take_protocol_events() {
            self.event(event);
        }
        reply
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    fn request(method: &str, path: &str, body: Value) -> Request {
        Request {
            method: method.into(),
            target: path.into(),
            headers: HashMap::from([
                ("host".into(), fixtures::HOSTS[0].into()),
                ("content-type".into(), "application/json".into()),
            ]),
            body: serde_json::to_vec(&body).unwrap(),
        }
    }
    #[test]
    fn test_controls_are_owned_by_the_test_consumer_not_the_dependency() -> Result<()> {
        let directory = tempfile::tempdir()?;
        fixtures::make_pki(directory.path())?;
        let mut core = EntraServer::new(directory.path(), fixtures::fixture())?;
        assert_eq!(
            core.dispatch(&request("POST", "/__control", json!({"failure":"token"})))?
                .status,
            404
        );
        let mut fixture = TestServer::new(core);
        assert_eq!(
            fixture
                .dispatch(&request("POST", "/__control", json!({"failure":"token"})))?
                .status,
            200
        );
        let mut token = request("POST", "/common/oauth2/token", Value::Null);
        token.headers.insert(
            "content-type".into(),
            "application/x-www-form-urlencoded".into(),
        );
        token.body = b"grant_type=refresh_token".to_vec();
        let reply = fixture.dispatch(&token)?;
        assert_eq!(reply.status, 400);
        assert_eq!(
            serde_json::from_slice::<Value>(&reply.body)?["error_codes"][0],
            50173
        );
        let events = fixture.dispatch(&request("GET", "/__events", Value::Null))?;
        assert!(
            serde_json::from_slice::<Vec<Value>>(&events.body)?
                .iter()
                .any(|e| e["event"] == "token_rejected")
        );
        for invalid in [
            b"not json".as_slice(),
            b"{}",
            b"[]",
            b"null",
            br#"{"failure":"unknown"}"#,
            br#"{"failure":false}"#,
            br#"{"failure":1}"#,
            br#"{"failure":[]}"#,
            br#"{"failure":{}}"#,
        ] {
            let mut control = request("POST", "/__control", Value::Null);
            control.body = invalid.to_vec();
            assert_eq!(fixture.dispatch(&control)?.status, 400);
            // Invalid controls neither terminate dispatch nor reset the fault.
            let reply = fixture.dispatch(&token)?;
            assert_eq!(reply.status, 400);
            assert_eq!(
                serde_json::from_slice::<Value>(&reply.body)?["error_codes"][0],
                50173
            );
            assert_eq!(
                fixture
                    .dispatch(&request("GET", "/__events", Value::Null))?
                    .status,
                200
            );
        }
        assert_eq!(
            fixture
                .dispatch(&request("POST", "/__control", json!({"failure":null})))?
                .status,
            200
        );
        assert!(fixture.failure.is_none());
        fixture.dispatch(&request(
            "POST",
            "/__control",
            json!({"failure":"post-provision-consent"}),
        ))?;
        let reply = fixture.dispatch(&token)?;
        assert_eq!(reply.status, 400);
        assert_eq!(
            serde_json::from_slice::<Value>(&reply.body)?["error_codes"][0],
            65002
        );
        Ok(())
    }
}
