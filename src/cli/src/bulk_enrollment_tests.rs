#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use crate::HimmelblauUnixParser;
use clap::Parser;
use himmelblau::error::ErrorResponse;
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::os::unix::fs::symlink;

struct TestDirectory(PathBuf);
impl TestDirectory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("aad-bulk-test-{}", Uuid::new_v4()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn output(&self) -> PathBuf {
        self.0.join("package")
    }
}
impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn metadata() -> BulkEnrollmentMetadata {
    BulkEnrollmentMetadata {
        tenant_id: Uuid::new_v4(),
        package_id: Uuid::new_v4(),
        display_name: "Test Linux deployment".into(),
        expires: "2099-01-01".parse().unwrap(),
    }
}
fn package(metadata: BulkEnrollmentMetadata) -> BulkEnrollmentPackage {
    BulkEnrollmentPackage::import(metadata, "SECRET-BPRT-SENTINEL").unwrap()
}
fn pending_error(error: &str) -> MsalError {
    MsalError::AcquireTokenFailed(ErrorResponse {
        error: error.into(),
        error_description: "SECRET-RESPONSE-SENTINEL".into(),
        suberror: None,
        error_codes: vec![70000],
    })
}
fn token() -> UserToken {
    serde_json::from_value(serde_json::json!({
        "token_type": "Bearer", "expires_in": 3600, "ext_expires_in": 3600,
        "access_token": "SECRET-ACCESS-SENTINEL", "refresh_token": "SECRET-REFRESH-SENTINEL",
        "id_token": {"name": "Operator", "oid": "22222222-2222-2222-2222-222222222222", "preferred_username": "operator@example.com", "tid": "11111111-1111-1111-1111-111111111111"}
    })).unwrap()
}

#[test]
fn cli_defaults_to_device_code_and_requires_complete_package_options() {
    let args = [
        "aad-tool",
        "create-bulk-enrollment",
        "--tenant-id",
        "11111111-1111-1111-1111-111111111111",
        "--display-name",
        "Deployment",
        "--expires",
        "2099-01-01",
        "--output",
        "new-package",
    ];
    assert!(HimmelblauUnixParser::try_parse_from(args).is_ok());
    assert!(HimmelblauUnixParser::try_parse_from(
        args.into_iter().chain(["--name", "operator@example.com"])
    )
    .is_ok());
    assert!(
        HimmelblauUnixParser::try_parse_from(args.into_iter().chain(["--device-code"])).is_ok()
    );
    for flag in ["--tenant-id", "--display-name", "--expires", "--output"] {
        let mut missing = args.to_vec();
        let index = missing.iter().position(|arg| *arg == flag).unwrap();
        missing.drain(index..index + 2);
        assert!(
            HimmelblauUnixParser::try_parse_from(missing).is_err(),
            "missing {flag}"
        );
    }
    let mut invalid = args;
    invalid[3] = "not-a-uuid";
    assert!(HimmelblauUnixParser::try_parse_from(invalid).is_err());
}

#[test]
fn metadata_input_excludes_explicit_fields_and_requires_bulk_mode() {
    let args = [
        "aad-tool",
        "enroll-device",
        "--bprt-stdin",
        "--package-metadata",
        "metadata.json",
    ];
    assert!(HimmelblauUnixParser::try_parse_from(args).is_ok());
    for extra in [
        vec!["--tenant-id", "11111111-1111-1111-1111-111111111111"],
        vec!["--package-id", "22222222-2222-2222-2222-222222222222"],
        vec!["--package-expires", "2099-01-01"],
        vec!["--password-stdin"],
        vec!["--name", "a@b.com"],
    ] {
        assert!(HimmelblauUnixParser::try_parse_from(args.into_iter().chain(extra)).is_err());
    }
    assert!(HimmelblauUnixParser::try_parse_from([
        "aad-tool",
        "enroll-device",
        "--package-metadata",
        "metadata.json"
    ])
    .is_err());
}

#[tokio::test]
async fn successful_export_is_private_and_publishes_returned_metadata() {
    let directory = TestDirectory::new();
    let output = PackageOutput::new(&directory.output()).unwrap();
    let requested = metadata();
    let mut returned = requested.clone();
    returned.expires = "2098-12-31".parse().unwrap();
    issue_and_export(&output, &requested, async { Ok(package(returned.clone())) })
        .await
        .unwrap();
    assert_eq!(
        read_metadata(&directory.output().join("metadata.json")).unwrap(),
        returned
    );
    assert_eq!(
        fs::read_to_string(directory.output().join("bprt")).unwrap(),
        "SECRET-BPRT-SENTINEL\n"
    );
    assert_eq!(
        fs::metadata(directory.output()).unwrap().mode() & 0o777,
        0o700
    );
    for name in ["metadata.json", "bprt"] {
        assert_eq!(
            fs::metadata(directory.output().join(name)).unwrap().mode() & 0o777,
            0o600
        );
    }
    assert!(
        !fs::read_to_string(directory.output().join("metadata.json"))
            .unwrap()
            .contains("SECRET")
    );
}

#[tokio::test]
async fn uncertain_issuance_keeps_pending_id_and_does_not_retry() {
    let directory = TestDirectory::new();
    let output = PackageOutput::new(&directory.output()).unwrap();
    let requested = metadata();
    let calls = Cell::new(0);
    let error = issue_and_export(&output, &requested, async {
        calls.set(calls.get() + 1);
        let inventory: Inventory =
            serde_json::from_slice(&fs::read(output.path("metadata.json")).unwrap()).unwrap();
        assert_eq!(inventory.package_id, requested.package_id);
        assert!(inventory.state == PackageState::Pending);
        Err(anyhow!("Request timed out"))
    })
    .await
    .unwrap_err();
    assert_eq!(calls.get(), 1);
    assert!(error
        .to_string()
        .contains(&requested.package_id.to_string()));
    assert!(read_metadata(&directory.output().join("metadata.json")).is_err());
    assert!(!directory.output().join("bprt").exists());
}

#[tokio::test]
async fn failed_secret_export_never_marks_metadata_ready_or_overwrites() {
    let directory = TestDirectory::new();
    let output = PackageOutput::new(&directory.output()).unwrap();
    fs::write(output.path("bprt"), "keep existing credential").unwrap();
    let requested = metadata();
    assert!(issue_and_export(&output, &requested, async {
        Ok(package(requested.clone()))
    })
    .await
    .is_err());
    assert_eq!(
        fs::read_to_string(output.path("bprt")).unwrap(),
        "keep existing credential"
    );
    assert!(read_metadata(&directory.output().join("metadata.json")).is_err());
}

#[test]
fn export_refuses_existing_directories_and_symlinks() {
    let directory = TestDirectory::new();
    assert!(PackageOutput::new(&directory.0).is_err());
    symlink(&directory.0, directory.0.join("link")).unwrap();
    assert!(PackageOutput::new(&directory.0.join("link")).is_err());
    let output = PackageOutput::new(&directory.output()).unwrap();
    let moved = directory.0.join("moved");
    fs::rename(directory.output(), &moved).unwrap();
    symlink(&directory.0, directory.output()).unwrap();
    output.pending(&metadata()).unwrap();
    assert!(moved.join("metadata.json").exists());
    assert!(!directory.0.join("metadata.json").exists());
}

#[test]
fn metadata_rejects_unsupported_pending_expired_nil_and_malformed_inventory() {
    let directory = TestDirectory::new();
    let path = directory.0.join("metadata.json");
    let valid = serde_json::to_value(Inventory::new(&metadata(), PackageState::Ready)).unwrap();
    for (field, value) in [
        ("version", serde_json::json!(2)),
        ("state", serde_json::json!("pending")),
        ("tenant_id", serde_json::json!(Uuid::nil())),
        ("package_id", serde_json::json!(Uuid::nil())),
        ("expires", serde_json::json!("2000-01-01")),
        ("expires", serde_json::json!("2099-02-30")),
    ] {
        let mut invalid = valid.clone();
        invalid[field] = value;
        fs::write(&path, serde_json::to_vec(&invalid).unwrap()).unwrap();
        assert!(read_metadata(&path).is_err(), "accepted invalid {field}");
    }
    fs::write(&path, b"not json SECRET-BPRT-SENTINEL").unwrap();
    assert!(!format!("{:#}", read_metadata(&path).unwrap_err()).contains("SECRET"));
    fs::write(&path, vec![b' '; 16385]).unwrap();
    assert!(read_metadata(&path).is_err());
}

#[test]
fn upstream_error_details_are_never_exposed() {
    for error in [
        pending_error("SECRET"),
        MsalError::GeneralFailure("SECRET".into()),
        MsalError::RequestFailed("https://example.com?flowToken=SECRET".into()),
        MsalError::InvalidJson("SECRET".into()),
        MsalError::AADSTSError(himmelblau::error::AADSTSError::new(
            12345,
            Some("SECRET".into()),
        )),
    ] {
        let error = safe_error(error);
        assert!(!format!("{error:#} {error:?}").contains("SECRET"));
    }
}

#[test]
fn bulk_authorization_error_keeps_nested_codes_and_correlation_ids() {
    let error = safe_error(MsalError::AcquireTokenFailed(ErrorResponse {
        error: "invalid_request".into(),
        error_description: concat!(
            "AADSTS240004: Authorization code not received. Error: AADSTS135010: KeyNotFound ",
            "Trace ID: 33333333-3333-3333-3333-333333333333 ",
            "Correlation ID: 11111111-1111-1111-1111-111111111111 Timestamp: 2026-12-18 21:54:50Z ",
            "Correlation ID: 11111111-1111-1111-1111-111111111111\r\n",
            "Correlation ID: 22222222-2222-2222-2222-222222222222\r\n",
            "Correlation ID: SECRET-SENTINEL",
        )
        .into(),
        suberror: None,
        error_codes: vec![240004],
    }));
    let message = error.to_string();
    assert!(message.contains("authorization code during bulk token issuance"));
    assert!(message.contains("[240004, 135010]"));
    assert!(message.contains(
        "Entra correlation IDs: [11111111-1111-1111-1111-111111111111, 22222222-2222-2222-2222-222222222222]"
    ));
    assert!(!message.contains("33333333-3333-3333-3333-333333333333"));
    assert!(!message.contains("SECRET-SENTINEL"));
}

struct MockClient {
    results: RefCell<VecDeque<std::result::Result<UserToken, MsalError>>>,
    calls: RefCell<Vec<Instant>>,
    device_expires: u32,
}
impl MockClient {
    fn new(results: Vec<std::result::Result<UserToken, MsalError>>) -> Self {
        Self {
            results: RefCell::new(results.into()),
            calls: RefCell::new(Vec::new()),
            device_expires: 100,
        }
    }
}
impl DeviceCodeClient for MockClient {
    async fn device_flow(&self) -> std::result::Result<DeviceAuthorizationResponse, MsalError> {
        Ok(DeviceAuthorizationResponse {
            device_code: "SECRET-DEVICE-CODE".into(),
            user_code: "TEST-CODE".into(),
            verification_uri: "https://microsoft.com/devicelogin".into(),
            verification_uri_complete: None,
            interval: Some(5),
            expires_in: self.device_expires,
            message: None,
        })
    }
    async fn device_token(
        &self,
        _: DeviceAuthorizationResponse,
    ) -> std::result::Result<UserToken, MsalError> {
        self.calls.borrow_mut().push(Instant::now());
        self.results
            .borrow_mut()
            .pop_front()
            .expect("unexpected token request")
    }
}

#[tokio::test(start_paused = true)]
async fn device_auth_waits_and_slows_down_before_success() {
    let client = MockClient::new(vec![
        Err(pending_error("authorization_pending")),
        Err(pending_error("slow_down")),
        Ok(token()),
    ]);
    let start = Instant::now();
    assert!(authenticate(&client, None, false).await.is_ok());
    let times: Vec<_> = client
        .calls
        .borrow()
        .iter()
        .map(|call| call.duration_since(start).as_secs())
        .collect();
    assert_eq!(times, [5, 10, 20]);
}

#[tokio::test(start_paused = true)]
async fn device_auth_stops_at_expiry_before_polling() {
    let mut client = MockClient::new(vec![]);
    client.device_expires = 3;
    assert!(device_authenticate(&client, false).await.is_err());
    assert!(client.calls.borrow().is_empty());
}

#[tokio::test(start_paused = true)]
async fn device_auth_denial_is_terminal() {
    let client = MockClient::new(vec![Err(pending_error("access_denied"))]);
    assert!(device_authenticate(&client, false).await.is_err());
    assert_eq!(client.calls.borrow().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn expected_account_mismatch_is_rejected() {
    let client = MockClient::new(vec![Ok(token())]);
    let error = authenticate(&client, Some("different@example.com"), false)
        .await
        .err()
        .unwrap();
    assert!(error.to_string().contains("did not match"));
}

#[test]
fn export_refuses_multiline_credentials() {
    let directory = TestDirectory::new();
    let output = PackageOutput::new(&directory.output()).unwrap();
    let package = BulkEnrollmentPackage::import(metadata(), "secret\nsecond-line").unwrap();
    assert!(output.publish(&package).is_err());
    assert!(!directory.output().join("bprt").exists());
}
#[tokio::test]
async fn cancelled_issuance_retains_pending_inventory() {
    let directory = TestDirectory::new();
    let output = PackageOutput::new(&directory.output()).unwrap();
    let requested = metadata();
    let error = issue_and_export(
        &output,
        &requested,
        until_cancelled(
            std::future::pending::<Result<BulkEnrollmentPackage>>(),
            async { Ok(()) },
        ),
    )
    .await
    .unwrap_err();
    assert!(format!("{error:#}").contains("Cancelled"));
    assert!(error
        .to_string()
        .contains(&requested.package_id.to_string()));
    assert!(output.path("metadata.json").exists());
    assert!(!output.path("bprt").exists());
    assert!(read_metadata(&output.path("metadata.json")).is_err());
}

#[tokio::test]
async fn invalid_request_is_rejected_before_creating_output_or_authenticating() {
    let directory = TestDirectory::new();
    for (tenant, name, expires) in [
        (Uuid::nil(), "Test", "2099-01-01"),
        (Uuid::new_v4(), "", "2099-01-01"),
        (Uuid::new_v4(), "Test", "2000-01-01"),
        (Uuid::new_v4(), "Test", "2099-02-30"),
    ] {
        let options = CreateOptions {
            debug: false,
            tenant_id: tenant,
            account: None,
            _device_code: false,
            display_name: name.into(),
            expires: expires.into(),
            output: directory.output(),
        };
        assert!(create(options).await.is_err());
        assert!(!directory.output().exists());
    }
}

#[derive(Clone, Default)]
struct Capture(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
    type Writer = Self;
    fn make_writer(&'a self) -> Self {
        self.clone()
    }
}
#[test]
fn debug_prints_entra_error_details_but_keeps_transport_errors_private() {
    for debug in [false, true] {
        let capture = Capture::default();
        let subscriber = tracing_subscriber::fmt()
            .with_env_filter(log_filter(debug))
            .with_ansi(false)
            .without_time()
            .with_writer(capture.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            tracing::error!(target: "himmelblau::auth", "SECRET upstream response");
            tracing::debug!(target: "reqwest", "SECRET flow-token URL");
            let transport_error = command_error(
                MsalError::RequestFailed("https://example.com?flowToken=SECRET".into()),
                debug,
            );
            tracing::error!(target: "aad_tool::bulk_enrollment", "{transport_error}");
            let entra_error = command_error(
                MsalError::AcquireTokenFailed(ErrorResponse {
                    error: "invalid_request".into(),
                    error_description: "AADSTS135010: Missing user key detail\u{1b}".into(),
                    suberror: Some("test_suberror".into()),
                    error_codes: vec![135010],
                }),
                debug,
            );
            tracing::error!(target: "aad_tool::bulk_enrollment", "{entra_error}");
        });
        let bytes = capture.0.lock().unwrap();
        let output = std::str::from_utf8(&bytes).unwrap();
        assert!(output.contains("request failed"));
        assert!(output.contains("135010"));
        assert_eq!(output.contains("Missing user key detail"), debug);
        assert_eq!(output.contains("test_suberror"), debug);
        assert!(!output.contains('\u{1b}'));
        assert!(!output.contains("SECRET"));
    }
}
