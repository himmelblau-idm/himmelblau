#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use crate::HimmelblauUnixParser;
use clap::Parser;
use himmelblau::auth::MfaMethodInfo;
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
fn cli_requires_operator_or_device_code_and_complete_package_options() {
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
    assert!(HimmelblauUnixParser::try_parse_from(args).is_err());
    assert!(
        HimmelblauUnixParser::try_parse_from(args.into_iter().chain(["--device-code"])).is_ok()
    );
    assert!(HimmelblauUnixParser::try_parse_from(
        args.into_iter().chain(["--name", "operator@example.com"])
    )
    .is_ok());
    for flag in ["--tenant-id", "--display-name", "--expires", "--output"] {
        let mut missing = args.to_vec();
        let index = missing.iter().position(|arg| *arg == flag).unwrap();
        missing.drain(index..index + 2);
        missing.push("--device-code");
        assert!(
            HimmelblauUnixParser::try_parse_from(missing).is_err(),
            "missing {flag}"
        );
    }
    let mut invalid = args;
    invalid[3] = "not-a-uuid";
    assert!(
        HimmelblauUnixParser::try_parse_from(invalid.into_iter().chain(["--device-code"])).is_err()
    );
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

struct MockClient {
    native: RefCell<Option<MFAAuthContinue>>,
    results: RefCell<VecDeque<std::result::Result<UserToken, MsalError>>>,
    calls: RefCell<Vec<(Instant, Option<String>, Option<u32>)>>,
    device_expires: u32,
}
impl MockClient {
    fn new(method: Option<&str>, results: Vec<std::result::Result<UserToken, MsalError>>) -> Self {
        let mut flow = MFAAuthContinue::default();
        if let Some(method) = method {
            flow.mfa_method_details.push(MfaMethodInfo {
                auth_method_id: method.into(),
                display: "Test method".into(),
                is_default: true,
            });
        } else {
            flow.auth_code = Some("SECRET-CODE".into());
        }
        flow.polling_interval = Some(5000);
        Self {
            native: RefCell::new(Some(flow)),
            results: RefCell::new(results.into()),
            calls: RefCell::new(Vec::new()),
            device_expires: 100,
        }
    }
    fn next(
        &self,
        code: Option<&str>,
        attempt: Option<u32>,
    ) -> std::result::Result<UserToken, MsalError> {
        self.calls
            .borrow_mut()
            .push((Instant::now(), code.map(str::to_owned), attempt));
        self.results
            .borrow_mut()
            .pop_front()
            .expect("unexpected token request")
    }
}
impl OperatorClient for MockClient {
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
        self.next(None, None)
    }
    async fn password_flow(
        &self,
        account: &str,
        password: &str,
    ) -> std::result::Result<MFAAuthContinue, MsalError> {
        assert_eq!(account, "operator@example.com");
        assert_eq!(password, "test-password");
        Ok(self.native.borrow_mut().take().unwrap())
    }
    async fn continue_mfa(
        &self,
        _: &str,
        code: Option<&str>,
        attempt: Option<u32>,
        _: &mut MFAAuthContinue,
    ) -> std::result::Result<UserToken, MsalError> {
        self.next(code, attempt)
    }
}
struct MockPrompt(RefCell<VecDeque<&'static str>>);
impl SecretPrompt for MockPrompt {
    async fn secret(&self, _: &str) -> Result<Zeroizing<String>> {
        Ok(Zeroizing::new(
            self.0
                .borrow_mut()
                .pop_front()
                .expect("unexpected credential prompt")
                .to_string(),
        ))
    }
}
fn prompts(values: &[&'static str]) -> MockPrompt {
    MockPrompt(RefCell::new(values.iter().copied().collect()))
}

#[tokio::test(start_paused = true)]
async fn device_auth_waits_and_slows_down_before_success() {
    let client = MockClient::new(
        None,
        vec![
            Err(pending_error("authorization_pending")),
            Err(pending_error("slow_down")),
            Ok(token()),
        ],
    );
    let start = Instant::now();
    assert!(device_authenticate(&client).await.is_ok());
    let times: Vec<_> = client
        .calls
        .borrow()
        .iter()
        .map(|call| call.0.duration_since(start).as_secs())
        .collect();
    assert_eq!(times, [5, 10, 20]);
}

#[tokio::test(start_paused = true)]
async fn device_auth_stops_at_expiry_before_polling() {
    let mut client = MockClient::new(None, vec![]);
    client.device_expires = 3;
    assert!(device_authenticate(&client).await.is_err());
    assert!(client.calls.borrow().is_empty());
}

#[tokio::test(start_paused = true)]
async fn device_auth_denial_is_terminal() {
    let client = MockClient::new(None, vec![Err(pending_error("access_denied"))]);
    assert!(device_authenticate(&client).await.is_err());
    assert_eq!(client.calls.borrow().len(), 1);
}

#[tokio::test]
async fn native_password_only_needs_no_mfa_prompt() {
    let client = MockClient::new(None, vec![Ok(token())]);
    let prompt = prompts(&["test-password"]);
    assert!(
        password_authenticate(&client, &prompt, "operator@example.com")
            .await
            .is_ok()
    );
    assert!(prompt.0.borrow().is_empty());
    assert!(client.calls.borrow()[0].1.is_none());
}

#[tokio::test]
async fn native_code_rejection_allows_correct_code_without_restarting_authentication() {
    let client = MockClient::new(
        Some("PhoneAppOTP"),
        vec![Err(MsalError::MFAInvalidCode("SECRET".into())), Ok(token())],
    );
    let prompt = prompts(&["test-password", "wrong-code", "right-code"]);
    assert!(
        password_authenticate(&client, &prompt, "operator@example.com")
            .await
            .is_ok()
    );
    let codes: Vec<_> = client
        .calls
        .borrow()
        .iter()
        .map(|call| call.1.clone())
        .collect();
    assert_eq!(
        codes,
        [Some("wrong-code".into()), Some("right-code".into())]
    );
}

#[tokio::test(start_paused = true)]
async fn native_approval_polls_asynchronously_and_preserves_attempts() {
    let client = MockClient::new(
        Some("PhoneAppNotification"),
        vec![Err(MsalError::MFAPollContinue), Ok(token())],
    );
    let start = Instant::now();
    assert!(password_authenticate(
        &client,
        &prompts(&["test-password"]),
        "operator@example.com"
    )
    .await
    .is_ok());
    let calls = client.calls.borrow();
    assert_eq!(calls[0].2, Some(1));
    assert_eq!(calls[1].2, Some(2));
    assert_eq!(calls[1].0.duration_since(start), Duration::from_secs(5));
}

#[tokio::test]
async fn native_fido_exits_with_device_code_guidance() {
    let client = MockClient::new(Some("FidoKey"), vec![]);
    let error = password_authenticate(
        &client,
        &prompts(&["test-password"]),
        "operator@example.com",
    )
    .await
    .err()
    .unwrap();
    assert!(error.to_string().contains("--device-code"));
    assert!(client.calls.borrow().is_empty());
}

#[tokio::test]
async fn expected_account_mismatch_is_rejected() {
    let client = MockClient::new(None, vec![Ok(token())]);
    let options = CreateOptions {
        debug: false,
        tenant_id: Uuid::new_v4(),
        account: Some("different@example.com".into()),
        device_code: true,
        display_name: "Test".into(),
        expires: "2099-01-01".into(),
        output: PathBuf::new(),
    };
    let error = authenticate(&client, &prompts(&[]), &options)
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

#[tokio::test(start_paused = true)]
async fn authentication_timeout_interrupts_an_unanswered_prompt() {
    struct UnansweredPrompt;
    impl SecretPrompt for UnansweredPrompt {
        async fn secret(&self, _: &str) -> Result<Zeroizing<String>> {
            std::future::pending().await
        }
    }
    let client = MockClient::new(None, vec![]);
    let start = Instant::now();
    assert!(timeout(
        AUTH_TIMEOUT,
        password_authenticate(&client, &UnansweredPrompt, "operator@example.com")
    )
    .await
    .is_err());
    assert_eq!(Instant::now().duration_since(start), AUTH_TIMEOUT);
    assert!(client.calls.borrow().is_empty());
}

#[tokio::test]
async fn native_approval_denial_does_not_retry() {
    let client = MockClient::new(
        Some("PhoneAppNotification"),
        vec![Err(MsalError::AuthorizationDenied)],
    );
    let error = password_authenticate(
        &client,
        &prompts(&["test-password"]),
        "operator@example.com",
    )
    .await
    .err()
    .unwrap();
    assert!(error.to_string().contains("denied"));
    assert_eq!(client.calls.borrow().len(), 1);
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
            device_code: true,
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
fn normal_and_debug_logging_hide_upstream_tokens_and_response_bodies() {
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
            tracing::error!(target: "aad_tool::bulk_enrollment", "{}", safe_error(MsalError::GeneralFailure("SECRET raw response".into())));
        });
        let bytes = capture.0.lock().unwrap();
        let output = std::str::from_utf8(&bytes).unwrap();
        assert!(output.contains("request failed"));
        assert!(!output.contains("SECRET"));
    }
}

fn pseudo_terminal() -> (File, File) {
    use std::os::fd::FromRawFd;
    let mut master = -1;
    let mut slave = -1;
    // SAFETY: openpty initializes both descriptors on success; each is owned by
    // exactly one File below. Null pointers request default name/terminal settings.
    assert_eq!(
        unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            )
        },
        0
    );
    let master = unsafe { File::from_raw_fd(master) };
    let slave = unsafe { File::from_raw_fd(slave) };
    for file in [&master, &slave] {
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
        assert!(flags >= 0);
        assert_eq!(
            unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) },
            0
        );
    }
    (master, slave)
}

fn terminal_flags(file: &File) -> libc::tcflag_t {
    let mut settings = std::mem::MaybeUninit::<libc::termios>::uninit();
    assert_eq!(
        unsafe { libc::tcgetattr(file.as_raw_fd(), settings.as_mut_ptr()) },
        0
    );
    unsafe { settings.assume_init() }.c_lflag
}

#[tokio::test]
async fn terminal_prompt_hides_password_and_restores_echo_after_success() {
    let (mut master, slave) = pseudo_terminal();
    let observer = slave.try_clone().unwrap();
    let original = terminal_flags(&observer);
    let (result, ()) = tokio::join!(read_secret(slave, "Password: "), async {
        tokio::task::yield_now().await;
        assert_eq!(terminal_flags(&observer) & libc::ECHO, 0);
        master.write_all(b"SECRET-TERMINAL\n").unwrap();
    });
    assert_eq!(result.unwrap().as_str(), "SECRET-TERMINAL");
    assert_eq!(terminal_flags(&observer), original);
    let mut output = [0_u8; 256];
    let len = master.read(&mut output).unwrap();
    assert_eq!(&output[..len], b"Password: ");
}

#[tokio::test]
async fn cancelled_terminal_prompt_restores_echo_immediately() {
    let (_master, slave) = pseudo_terminal();
    let observer = slave.try_clone().unwrap();
    let original = terminal_flags(&observer);
    let error = until_cancelled(read_secret(slave, "Password: "), async {
        tokio::task::yield_now().await;
        assert_eq!(terminal_flags(&observer) & libc::ECHO, 0);
        Ok(())
    })
    .await
    .unwrap_err();
    assert!(error.to_string().contains("Cancelled"));
    assert_eq!(terminal_flags(&observer), original);
}

#[tokio::test]
async fn companion_app_approval_uses_the_native_polling_flow() {
    let client = MockClient::new(Some("CompanionAppsNotification"), vec![Ok(token())]);
    assert!(password_authenticate(
        &client,
        &prompts(&["test-password"]),
        "operator@example.com"
    )
    .await
    .is_ok());
    assert_eq!(client.calls.borrow()[0].2, Some(1));
}
