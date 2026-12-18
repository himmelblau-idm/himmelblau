//! Standalone operator authentication and protected export of bulk packages.
use anyhow::{anyhow, bail, Context, Result};
use clap::Args;
use himmelblau::auth::{
    BulkEnrollmentMetadata, BulkEnrollmentPackage, BulkEnrollmentRequest,
    DeviceAuthorizationResponse, MFAAuthContinue,
};
use himmelblau::{error::MsalError, AuthOption, PublicClientApplication, UserToken};
use serde::{Deserialize, Serialize};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::unix::AsyncFd;
use tokio::time::{sleep, timeout, Instant};
use uuid::Uuid;
use zeroize::Zeroizing;

const CLIENT_ID: &str = "1b730954-1685-4b74-9bfd-dac224a7b894";
const DRS_RESOURCE: &str = "urn:ms-drs:enterpriseregistration.windows.net";
const DRS_SCOPE: &str = "urn:ms-drs:enterpriseregistration.windows.net/.default";
const AUTH_TIMEOUT: Duration = Duration::from_secs(900);
const ISSUE_TIMEOUT: Duration = Duration::from_secs(120);

pub fn log_filter(debug: bool) -> &'static str {
    if debug {
        "off,aad_tool=debug"
    } else {
        "off,aad_tool=info"
    }
}

#[derive(Debug, Args)]
pub struct CreateOptions {
    #[arg(short, long)]
    pub debug: bool,
    /// Microsoft Entra tenant UUID (public cloud only).
    #[arg(long)]
    tenant_id: Uuid,
    /// Operator UPN; required for password authentication, optional for device code.
    #[arg(long = "name", required_unless_present = "device_code")]
    account: Option<String>,
    /// Authenticate in a browser using a device code instead of password/MFA prompts.
    #[arg(long)]
    device_code: bool,
    /// Display name for the new provisioning package account.
    #[arg(long)]
    display_name: String,
    /// UTC expiration date (YYYY-MM-DD), 1-90 days in the future.
    #[arg(long)]
    expires: String,
    /// New private directory for bprt and metadata.json; must not already exist.
    #[arg(long)]
    output: PathBuf,
}

#[derive(Deserialize, Serialize)]
struct Inventory {
    version: u32,
    state: PackageState,
    tenant_id: Uuid,
    package_id: Uuid,
    display_name: String,
    expires: String,
}

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum PackageState {
    Pending,
    Ready,
}

impl Inventory {
    fn new(metadata: &BulkEnrollmentMetadata, state: PackageState) -> Self {
        Self {
            version: 1,
            state,
            tenant_id: metadata.tenant_id,
            package_id: metadata.package_id,
            display_name: metadata.display_name.clone(),
            expires: metadata.expires.format("%Y-%m-%d").to_string(),
        }
    }

    fn into_metadata(self) -> Result<BulkEnrollmentMetadata> {
        if self.version != 1 || self.state != PackageState::Ready {
            bail!("Expected ready bulk package metadata with version 1");
        }
        if self.display_name.trim().is_empty() || self.display_name.chars().count() > 256 {
            bail!("Invalid bulk package display name");
        }
        let metadata = BulkEnrollmentMetadata {
            tenant_id: self.tenant_id,
            package_id: self.package_id,
            display_name: self.display_name,
            expires: self
                .expires
                .parse()
                .context("Expected expiration YYYY-MM-DD")?,
        };
        // Use the library's import validation without requiring the real BPRT.
        BulkEnrollmentPackage::import(metadata.clone(), "metadata validation")
            .map_err(|_| anyhow!("Bulk package metadata is expired or has missing IDs"))?;
        Ok(metadata)
    }
}

pub fn read_metadata(path: &Path) -> Result<BulkEnrollmentMetadata> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .context("Could not open bulk package metadata")?;
    if !file.metadata()?.is_file() {
        bail!("Bulk package metadata must be a regular file");
    }
    let mut bytes = Vec::new();
    file.take(16385).read_to_end(&mut bytes)?;
    if bytes.len() > 16384 {
        bail!("Bulk package metadata exceeds 16384 bytes");
    }
    let inventory: Inventory = serde_json::from_slice(&bytes)
        .map_err(|_| anyhow!("Invalid bulk package metadata JSON"))?;
    inventory.into_metadata()
}

/// Hold the directory open so a renamed/replaced output path cannot redirect writes.
struct PackageOutput {
    directory: File,
}

impl PackageOutput {
    fn new(path: &Path) -> Result<Self> {
        DirBuilder::new()
            .mode(0o700)
            .create(path)
            .context("Could not create new package output directory; existing paths are refused")?;
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(path)?;
        let metadata = directory.metadata()?;
        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o777 != 0o700 {
            bail!("Package output directory must be owned by the caller with mode 0700");
        }
        // Persist the new directory entry before any remote package is created.
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        File::open(parent)?.sync_all()?;
        Ok(Self { directory })
    }

    fn path(&self, name: &str) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.directory.as_raw_fd())).join(name)
    }

    fn write_new(&self, name: &str, bytes: &[u8]) -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.path(name))?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(bytes)?;
        file.sync_all()?;
        self.directory.sync_all()?;
        Ok(())
    }

    fn pending(&self, metadata: &BulkEnrollmentMetadata) -> Result<()> {
        let inventory = Inventory::new(metadata, PackageState::Pending);
        self.write_new("metadata.json", &serde_json::to_vec_pretty(&inventory)?)
    }

    fn publish(&self, package: &BulkEnrollmentPackage) -> Result<()> {
        if package.refresh_token().contains(['\r', '\n']) || package.refresh_token().len() > 65536 {
            bail!("Bulk package credential must be a single line of at most 65536 bytes");
        }
        let line = Zeroizing::new(format!("{}\n", package.refresh_token()));
        self.write_new("bprt", line.as_bytes())?;
        let inventory = Inventory::new(package.metadata(), PackageState::Ready);
        self.write_new(
            ".metadata-ready.json",
            &serde_json::to_vec_pretty(&inventory)?,
        )?;
        fs::rename(
            self.path(".metadata-ready.json"),
            self.path("metadata.json"),
        )?;
        self.directory.sync_all()?;
        Ok(())
    }
}

pub async fn create(options: CreateOptions) -> Result<()> {
    if let Some(account) = &options.account {
        if !himmelblau_unix_common::config::split_username(account)
            .is_some_and(|(name, domain)| !name.is_empty() && !domain.is_empty())
            || account.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            bail!("Supply a full operator UPN with --name");
        }
    }
    let request = BulkEnrollmentRequest::new(
        options.tenant_id,
        &options.display_name,
        options
            .expires
            .parse()
            .context("Expected expiration YYYY-MM-DD")?,
    )
    .map_err(safe_error)?;
    let output = PackageOutput::new(&options.output)?;
    let authority = format!("https://login.microsoftonline.com/{}", options.tenant_id);
    let app =
        PublicClientApplication::new(CLIENT_ID, Some(&authority), Duration::from_secs(30), &[])
            .map_err(safe_error)?;
    let token = cancellable(async {
        timeout(AUTH_TIMEOUT, authenticate(&app, &TerminalPrompt, &options))
            .await
            .context("Operator authentication timed out")?
    })
    .await?;
    let access_token = token
        .access_token
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .context("Operator authentication returned no access token")?;
    issue_and_export(
        &output,
        request.metadata(),
        cancellable(async {
            app.create_bulk_enrollment_token(access_token, &request, ISSUE_TIMEOUT)
                .await
                .map_err(safe_error)
        }),
    )
    .await?;
    let package_id = request.metadata().package_id;
    println!("Created bulk package {package_id}");
    println!("BPRT: {}", options.output.join("bprt").display());
    println!(
        "Metadata: {}",
        options.output.join("metadata.json").display()
    );
    Ok(())
}

async fn issue_and_export(
    output: &PackageOutput,
    metadata: &BulkEnrollmentMetadata,
    issuance: impl std::future::Future<Output = Result<BulkEnrollmentPackage>>,
) -> Result<()> {
    output.pending(metadata)?;
    let package_id = metadata.package_id;
    eprintln!("Requesting bulk package {package_id}");
    let package = issuance.await.with_context(|| {
        format!("Package {package_id} may have been created in Entra. Retain metadata.json and reconcile package_{package_id} before retrying; creation was not retried")
    })?;
    output.publish(&package).with_context(|| {
        format!("Package {package_id} was created but export failed. Retain the output directory and reconcile package_{package_id} before retrying")
    })
}

async fn cancellable<T>(work: impl std::future::Future<Output = Result<T>>) -> Result<T> {
    until_cancelled(work, tokio::signal::ctrl_c()).await
}

async fn until_cancelled<T>(
    work: impl std::future::Future<Output = Result<T>>,
    cancellation: impl std::future::Future<Output = std::io::Result<()>>,
) -> Result<T> {
    tokio::select! {
        result = work => result,
        signal = cancellation => {
            signal.context("Could not listen for cancellation")?;
            bail!("Cancelled");
        }
    }
}

// Mock only the SDK boundary in orchestration tests. Production always uses the
// tenant-specific public client, without a broker session or machine keys.
trait OperatorClient {
    async fn device_flow(&self) -> std::result::Result<DeviceAuthorizationResponse, MsalError>;
    async fn device_token(
        &self,
        flow: DeviceAuthorizationResponse,
    ) -> std::result::Result<UserToken, MsalError>;
    async fn password_flow(
        &self,
        account: &str,
        password: &str,
    ) -> std::result::Result<MFAAuthContinue, MsalError>;
    async fn continue_mfa(
        &self,
        account: &str,
        code: Option<&str>,
        attempt: Option<u32>,
        flow: &mut MFAAuthContinue,
    ) -> std::result::Result<UserToken, MsalError>;
}

impl OperatorClient for PublicClientApplication {
    async fn device_flow(&self) -> std::result::Result<DeviceAuthorizationResponse, MsalError> {
        self.initiate_device_flow(vec![DRS_SCOPE]).await
    }
    async fn device_token(
        &self,
        flow: DeviceAuthorizationResponse,
    ) -> std::result::Result<UserToken, MsalError> {
        self.acquire_token_by_device_flow(flow).await
    }
    async fn password_flow(
        &self,
        account: &str,
        password: &str,
    ) -> std::result::Result<MFAAuthContinue, MsalError> {
        self.initiate_acquire_token_by_mfa_flow(
            account,
            Some(password),
            vec![DRS_SCOPE],
            Some(DRS_RESOURCE),
            &[AuthOption::NoDAGFallback],
            None,
            None,
        )
        .await
    }
    async fn continue_mfa(
        &self,
        account: &str,
        code: Option<&str>,
        attempt: Option<u32>,
        flow: &mut MFAAuthContinue,
    ) -> std::result::Result<UserToken, MsalError> {
        self.acquire_token_by_mfa_flow(account, code, attempt, flow)
            .await
    }
}

trait SecretPrompt {
    async fn secret(&self, prompt: &str) -> Result<Zeroizing<String>>;
}
struct TerminalPrompt;
impl SecretPrompt for TerminalPrompt {
    async fn secret(&self, prompt: &str) -> Result<Zeroizing<String>> {
        prompt_secret(prompt).await
    }
}

async fn authenticate(
    app: &impl OperatorClient,
    prompt: &impl SecretPrompt,
    options: &CreateOptions,
) -> Result<UserToken> {
    let token = if options.device_code {
        device_authenticate(app).await?
    } else {
        let account = options.account.as_deref().context("--name is required")?;
        password_authenticate(app, prompt, account).await?
    };
    if let Some(account) = &options.account {
        if !token
            .spn()
            .map_err(safe_error)?
            .eq_ignore_ascii_case(account)
        {
            bail!("The authenticating account did not match --name");
        }
    }
    Ok(token)
}

/// Return the next interval only for the two recoverable device-code responses.
fn device_poll_interval(error: &MsalError, interval: Duration) -> Option<Duration> {
    match error {
        MsalError::AcquireTokenFailed(response) => match response.error.as_str() {
            "authorization_pending" => Some(interval),
            "slow_down" => interval.checked_add(Duration::from_secs(5)),
            _ => None,
        },
        _ => None,
    }
}

async fn device_authenticate(app: &impl OperatorClient) -> Result<UserToken> {
    let flow = app.device_flow().await.map_err(safe_error)?;
    eprintln!(
        "Open {} and enter code {}",
        flow.verification_uri, flow.user_code
    );
    let deadline = Instant::now() + Duration::from_secs(flow.expires_in.into());
    let mut interval = Duration::from_secs(flow.interval.unwrap_or(5).max(1).into());
    timeout(deadline.saturating_duration_since(Instant::now()), async {
        loop {
            sleep(interval).await;
            match app.device_token(flow.clone()).await {
                Ok(token) => return Ok(token),
                Err(error) => match device_poll_interval(&error, interval) {
                    Some(next) => interval = next,
                    None => return Err(safe_error(error)),
                },
            }
        }
    })
    .await
    .context("Device-code authentication expired")?
}

async fn password_authenticate(
    app: &impl OperatorClient,
    prompt: &impl SecretPrompt,
    account: &str,
) -> Result<UserToken> {
    let password = prompt.secret(&format!("{account} password: ")).await?;
    let mut flow = app
        .password_flow(account, &password)
        .await
        .map_err(safe_error)?;
    drop(password);
    if flow.dag.is_some() {
        bail!("Browser authentication is required; retry with --device-code");
    }
    // A password-only result has an authorization code and needs no MFA prompt.
    if flow.auth_code.is_some() {
        return app
            .continue_mfa(account, None, None, &mut flow)
            .await
            .map_err(safe_error);
    }
    eprintln!("{}", flow.msg);
    let method = flow
        .get_default_mfa_method_details()
        .map(|method| method.auth_method_id);
    match method.as_deref() {
        Some("FidoKey") => {
            bail!("Native FIDO authentication is unavailable here; retry with --device-code")
        }
        Some("AccessPass" | "PhoneAppOTP" | "OneWaySMS" | "ConsolidatedTelephony" | "EmailOTP") => {
            loop {
                let code = prompt.secret("Authentication code: ").await?;
                match app
                    .continue_mfa(account, Some(&code), None, &mut flow)
                    .await
                {
                    Ok(token) => break Ok(token),
                    Err(MsalError::MFAInvalidCode(_)) => {
                        eprintln!("Invalid or expired authentication code; try again")
                    }
                    Err(error) => break Err(safe_error(error)),
                }
            }
        }
        Some(
            "PhoneAppNotification"
            | "CompanionAppsNotification"
            | "RemoteNGC"
            | "TwoWayVoiceOffice"
            | "TwoWayVoiceMobile"
            | "TwoWayVoiceAlternateMobile",
        )
        | None => {
            let interval =
                Duration::from_millis(flow.polling_interval.unwrap_or(5000).max(1).into());
            let max_attempts = flow.max_poll_attempts.unwrap_or(u32::MAX);
            for attempt in 1..=max_attempts {
                match app
                    .continue_mfa(account, None, Some(attempt), &mut flow)
                    .await
                {
                    Ok(token) => return Ok(token),
                    Err(MsalError::MFAPollContinue) => sleep(interval).await,
                    Err(error) => return Err(safe_error(error)),
                }
            }
            bail!("MFA approval timed out; retry with --device-code")
        }
        _ => bail!("Unsupported MFA challenge; retry with --device-code"),
    }
}

/// Never format upstream errors: their free-form strings may contain response bodies or URLs.
fn safe_error(error: MsalError) -> anyhow::Error {
    match error {
        MsalError::AcquireTokenFailed(response) => {
            anyhow!("Entra rejected the request (AADSTS codes: {:?}); check tenant permissions and consent, or retry authentication with --device-code", response.error_codes)
        }
        MsalError::AADSTSError(error) => anyhow!("Entra rejected the request (AADSTS{}); check tenant permissions and consent, or retry authentication with --device-code", error.code),
        MsalError::AuthorizationDenied => anyhow!("Operator authentication was denied"),
        MsalError::ConfigError(_) => anyhow!("Invalid bulk enrollment request or operator token: verify tenant, DRS audience, name, and expiration 1-90 days in the future"),
        MsalError::MFARequired | MsalError::PasswordRequired | MsalError::ConsentRequested(_)
        | MsalError::ChangePassword | MsalError::MFADAGFallbackDisabled => {
            anyhow!("Authentication requires an additional or unsupported step; retry with --device-code")
        }
        _ => anyhow!("Entra authentication or bulk package request failed; verify tenant policy, consent and connectivity, or retry authentication with --device-code"),
    }
}

// A nonblocking terminal keeps prompts cancellable and restores echo on every exit path.
struct SecretTerminal {
    file: File,
    original: libc::termios,
}

impl AsRawFd for SecretTerminal {
    fn as_raw_fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }
}

impl Drop for SecretTerminal {
    fn drop(&mut self) {
        unsafe {
            libc::tcsetattr(self.as_raw_fd(), libc::TCSANOW, &self.original);
        }
        eprintln!();
    }
}

async fn prompt_secret(prompt: &str) -> Result<Zeroizing<String>> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open("/dev/tty")
        .context("A terminal is required for password/MFA prompts; use --device-code")?;
    read_secret(file, prompt).await
}

async fn read_secret(file: File, prompt: &str) -> Result<Zeroizing<String>> {
    let mut original = std::mem::MaybeUninit::<libc::termios>::uninit();
    if unsafe { libc::tcgetattr(file.as_raw_fd(), original.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error()).context("Could not inspect terminal");
    }
    let original = unsafe { original.assume_init() };
    let terminal = SecretTerminal { file, original };
    let mut hidden = original;
    hidden.c_lflag &= !(libc::ECHO | libc::ECHONL);
    if unsafe { libc::tcsetattr(terminal.as_raw_fd(), libc::TCSANOW, &hidden) } != 0 {
        return Err(std::io::Error::last_os_error()).context("Could not hide terminal input");
    }
    (&terminal.file).write_all(prompt.as_bytes())?;
    // SAFETY: SecretTerminal owns its descriptor and never replaces or exposes it.
    let terminal = unsafe { AsyncFd::register(terminal) }?;
    let mut bytes = Zeroizing::new(Vec::new());
    loop {
        let mut ready = terminal.readable().await?;
        let mut byte = [0_u8; 1];
        match ready.try_io(|inner| (&inner.get_ref().file).read(&mut byte)) {
            Ok(Ok(0)) => bail!("Terminal input ended"),
            Ok(Ok(_)) => {
                if byte[0] == b'\n' {
                    break;
                }
                bytes.push(byte[0]);
                if bytes.len() > 4096 {
                    bail!("Terminal input exceeds 4096 bytes");
                }
            }
            Ok(Err(error)) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Ok(Err(error)) => return Err(error.into()),
            Err(_) => continue,
        }
    }
    let input = std::str::from_utf8(&bytes).context("Terminal input must be UTF-8")?;
    if input.is_empty() {
        bail!("Empty terminal input");
    }
    Ok(Zeroizing::new(input.to_owned()))
}

#[cfg(test)]
#[path = "bulk_enrollment_tests.rs"]
mod tests;
