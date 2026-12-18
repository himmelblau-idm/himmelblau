//! Standalone operator authentication and protected export of bulk packages.
use anyhow::{anyhow, bail, Context, Result};
use clap::Args;
use himmelblau::auth::{
    BulkEnrollmentMetadata, BulkEnrollmentPackage, BulkEnrollmentRequest,
    DeviceAuthorizationResponse,
};
use himmelblau::{error::MsalError, PublicClientApplication, UserToken};
use serde::{Deserialize, Serialize};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::time::{sleep, timeout, Instant};
use uuid::Uuid;
use zeroize::Zeroizing;

const CLIENT_ID: &str = "1b730954-1685-4b74-9bfd-dac224a7b894";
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
    /// Include the full Entra error details returned by the authentication library.
    #[arg(short, long)]
    pub debug: bool,
    /// Microsoft Entra tenant UUID (public cloud only).
    #[arg(long)]
    tenant_id: Uuid,
    /// Expected operator UPN. The command checks the account after browser sign-in.
    #[arg(long = "name")]
    account: Option<String>,
    // Accept the old explicit flag so existing invocations still work.
    #[arg(long = "device-code", hide = true)]
    _device_code: bool,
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
        timeout(
            AUTH_TIMEOUT,
            authenticate(&app, options.account.as_deref(), options.debug),
        )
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
                .map_err(|error| command_error(error, options.debug))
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
trait DeviceCodeClient {
    async fn device_flow(&self) -> std::result::Result<DeviceAuthorizationResponse, MsalError>;
    async fn device_token(
        &self,
        flow: DeviceAuthorizationResponse,
    ) -> std::result::Result<UserToken, MsalError>;
}

impl DeviceCodeClient for PublicClientApplication {
    async fn device_flow(&self) -> std::result::Result<DeviceAuthorizationResponse, MsalError> {
        self.initiate_device_flow(vec![DRS_SCOPE]).await
    }
    async fn device_token(
        &self,
        flow: DeviceAuthorizationResponse,
    ) -> std::result::Result<UserToken, MsalError> {
        self.acquire_token_by_device_flow(flow).await
    }
}

async fn authenticate(
    app: &impl DeviceCodeClient,
    expected_account: Option<&str>,
    debug: bool,
) -> Result<UserToken> {
    let token = device_authenticate(app, debug).await?;
    if let Some(account) = expected_account {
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

async fn device_authenticate(app: &impl DeviceCodeClient, debug: bool) -> Result<UserToken> {
    let flow = app
        .device_flow()
        .await
        .map_err(|error| command_error(error, debug))?;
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
                    None => return Err(command_error(error, debug)),
                },
            }
        }
    })
    .await
    .context("Device-code authentication expired")?
}

/// Keep numeric error codes, including any cause nested inside AADSTS240004.
fn entra_error(mut codes: Vec<u32>, description: &str) -> anyhow::Error {
    for (index, prefix) in description.match_indices("AADSTS").take(8) {
        let tail = &description[index + prefix.len()..];
        let digits = tail.bytes().take_while(u8::is_ascii_digit).count();
        if (5..=8).contains(&digits) && tail[digits..].starts_with(':') {
            if let Ok(code) = tail[..digits].parse() {
                if !codes.contains(&code) {
                    codes.push(code);
                }
            }
        }
    }
    let message = if codes.contains(&240004) {
        format!("Entra did not receive an authorization code during bulk token issuance (AADSTS codes: {codes:?}). Check the nested code or the Entra sign-in logs for the underlying error")
    } else if codes.is_empty() {
        "Entra rejected the request. Check the Entra sign-in logs for details".to_owned()
    } else {
        format!("Entra rejected the request (AADSTS codes: {codes:?}). Check the Entra sign-in logs for details")
    };
    // A wrapped authorization error can contain IDs for both the inner and
    // outer requests. Entra can put the labels inline or on separate lines.
    let mut correlation_ids = Vec::new();
    for id in description
        .split("Correlation ID:")
        .skip(1)
        .filter_map(|value| value.split_ascii_whitespace().next())
        .filter_map(|value| Uuid::parse_str(value).ok())
        .take(4)
    {
        if !correlation_ids.contains(&id) {
            correlation_ids.push(id);
        }
    }
    if correlation_ids.is_empty() {
        anyhow!(message)
    } else {
        anyhow!("{message}. Entra correlation IDs: {correlation_ids:?}")
    }
}

fn command_error(error: MsalError, debug: bool) -> anyhow::Error {
    // Only show typed Entra rejections. Transport and parsing errors can
    // include request URLs, bearer credentials, or bulk polling tokens.
    let details = match (debug, &error) {
        (true, MsalError::AcquireTokenFailed(response)) => Some(format!("{response:#?}")),
        (true, MsalError::AADSTSError(response)) => Some(format!("{response:#?}")),
        _ => None,
    };
    let summary = safe_error(error);
    if let Some(details) = details {
        anyhow!("{summary}\nEntra error response:\n{details}")
    } else {
        summary
    }
}

/// Summarize errors without printing free-form response text.
fn safe_error(error: MsalError) -> anyhow::Error {
    match error {
        MsalError::AcquireTokenFailed(response) => match response.error.as_str() {
            "authorization_declined" | "access_denied" if response.error_codes.is_empty() => {
                anyhow!("Operator authentication was denied")
            }
            "expired_token" => anyhow!("Device-code authentication expired"),
            _ => entra_error(response.error_codes, &response.error_description),
        },
        MsalError::AADSTSError(error) => entra_error(vec![error.code], ""),
        MsalError::AuthorizationDenied => anyhow!("Operator authentication was denied"),
        MsalError::ConfigError(_) => anyhow!("Invalid bulk enrollment request or operator token: verify tenant, DRS audience, name, and expiration 1-90 days in the future"),
        _ => anyhow!("Entra authentication or bulk package request failed. Check connectivity and the Entra sign-in logs"),
    }
}

#[cfg(test)]
#[path = "bulk_enrollment_tests.rs"]
mod tests;
