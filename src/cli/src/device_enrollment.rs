use anyhow::{anyhow, bail, Context, Result};
use himmelblau_unix_common::config::{split_username, HimmelblauConfig, JoinType};
use himmelblau_unix_common::constants::{DEFAULT_CONFIG_PATH, SERVER_CONFIG_PATH};
use himmelblau_unix_common::db::{Cache, CacheTxn, Db};
use himmelblau_unix_common::idprovider::himmelblau::{
    existing_device_enrollment, DeviceEnrollmentSecret,
};
use himmelblau_unix_common::idprovider::IdProviderProxy;
use himmelblau_unix_common::{tpm_init, tpm_loadable_machine_key, tpm_machine_key};
use kanidm_hsm_crypto::provider::Tpm;
use std::fs::{self, Metadata, OpenOptions};
use std::io::{self, IsTerminal};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use uuid::Uuid;

const DAEMON_UNITS: [&str; 4] = [
    "himmelblaud.service",
    "himmelblaud.socket",
    "himmelblaud-tasks.socket",
    "himmelblaud-broker.socket",
];
const DEFAULT_SOCKETS: [&str; 3] = [
    "/run/himmelblaud/socket",
    "/run/himmelblaud/task_sock",
    "/run/himmelblaud/broker_sock",
];

pub async fn enroll(
    account: &str,
    password_stdin: bool,
    bprt_stdin: bool,
    tenant_id: Option<Uuid>,
    package_id: Option<Uuid>,
    package_expires: Option<&str>,
    package_metadata: Option<&Path>,
) -> Result<()> {
    // Run the standalone enrollment with the full authority of the root caller.
    if unsafe { libc::getuid() != 0 || libc::geteuid() != 0 } {
        bail!("Device enrollment requires root");
    }
    if password_stdin == bprt_stdin || io::stdin().is_terminal() {
        bail!("Use exactly one of --password-stdin or --bprt-stdin with redirected input");
    }
    if !bprt_stdin
        && (!split_username(account)
            .is_some_and(|(name, domain)| !name.is_empty() && !domain.is_empty())
            || account
                .chars()
                .any(|ch| ch.is_whitespace() || ch.is_control()))
    {
        bail!("Supply a full Entra UPN with --name");
    }

    let metadata = if let Some(path) = package_metadata {
        Some(crate::bulk_enrollment::read_metadata(path)?)
    } else if bprt_stdin {
        Some(::himmelblau::auth::BulkEnrollmentMetadata {
            tenant_id: tenant_id.context("--tenant-id is required")?,
            package_id: package_id.context("--package-id is required")?,
            display_name: "Imported provisioning package".into(),
            expires: package_expires
                .context("--package-expires is required")?
                .parse()
                .context("Expected package expiration YYYY-MM-DD")?,
        })
    } else {
        None
    };
    let server_config = Path::new(SERVER_CONFIG_PATH);
    enrollment_file(server_config)?;
    let cfg = HimmelblauConfig::new(Some(DEFAULT_CONFIG_PATH)).map_err(|err| anyhow!(err))?;
    let domain = cfg
        .get_configured_entra_domain()
        .filter(|_| cfg.get_oidc_issuer_url().is_none())
        .ok_or_else(|| anyhow!("Configure a Microsoft Entra domain before enrollment"))?;
    if cfg.get_join_type() != JoinType::Join {
        bail!("Set join_type = join before enrollment");
    }
    require_stopped_daemon(&cfg)?;

    let db_path = PathBuf::from(cfg.get_db_path());
    let storage_lock = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&db_path)
        .context("An initialized Himmelblau database is required")?;
    let db_metadata = storage_lock.metadata()?;
    validate_enrollment_metadata(&db_path, &db_metadata)?;
    // SQLite uses byte-range locks. This separate lock coordinates enroll-device
    // invocations while the daemon and its activation sockets are stopped.
    if unsafe { libc::flock(storage_lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(io::Error::last_os_error()).context("Could not lock the enrollment database");
    }
    let ownership = (db_metadata.uid(), db_metadata.gid());
    let config_dir = server_config
        .parent()
        .ok_or_else(|| anyhow!("No generated enrollment directory"))?;
    let config_dir_metadata = fs::metadata(config_dir)
        .context("The generated enrollment directory must already exist")?;
    if !config_dir_metadata.is_dir()
        || config_dir_metadata.mode() & 0o022 != 0
        || !matches!(config_dir_metadata.uid(), 0) && config_dir_metadata.uid() != ownership.0
    {
        bail!("The generated enrollment directory must be owned by root or the database owner and writable only by its owner");
    }
    verify_enrollment_files(&db_path, server_config, ownership)?;

    let db = Db::new(&cfg.get_db_path())
        .map_err(|_| anyhow!("Could not open the enrollment database"))?;
    let result = enroll_with_storage(&cfg, &domain, account, &db, ownership, metadata).await;
    drop(db);
    verify_enrollment_files(&db_path, server_config, ownership)?;
    let (id, enrolled) = result?;
    if enrolled {
        println!("Enrolled this machine in Microsoft Entra ID as device {id}.");
    } else {
        println!("Already enrolled in Microsoft Entra ID as device {id}.");
    }
    Ok(())
}

async fn enroll_with_storage(
    cfg: &HimmelblauConfig,
    domain: &str,
    account: &str,
    db: &Db,
    ownership: (u32, u32),
    metadata: Option<::himmelblau::auth::BulkEnrollmentMetadata>,
) -> Result<(Uuid, bool)> {
    let mut keystore = db.write().await;
    let existing =
        existing_device_enrollment(cfg, domain, &mut keystore).map_err(|err| anyhow!(err))?;
    keystore
        .commit()
        .map_err(|_| anyhow!("Could not inspect the enrollment database"))?;

    let failure = || anyhow!("Could not load the initialized Himmelblau machine key");
    let (auth_value, mut hsm) =
        tpm_init!(cfg, db.get_loadable_hsm_key(), false, return Err(failure()));
    let loadable = tpm_loadable_machine_key!(db, hsm, auth_value, false, return Err(failure()));
    let machine_key = tpm_machine_key!(hsm, auth_value, loadable, cfg, return Err(failure()));
    if let Some(id) = existing {
        return Ok((id, false));
    }

    let password = if metadata.is_some() {
        DeviceEnrollmentSecret::read_bulk_from(io::stdin().lock())
    } else {
        DeviceEnrollmentSecret::read_from(io::stdin().lock())
    }
    .context("Could not read the enrollment credential from stdin")?;
    let package = metadata
        .map(|metadata| password.bulk_package(metadata))
        .transpose()
        .map_err(|_| anyhow!("Invalid or expired bulk enrollment package"))?;
    require_stopped_daemon(cfg)?;
    let mut keystore = db.write().await;
    let provider = IdProviderProxy::new(&cfg.get_config_file(), &mut keystore).await?;
    let id = provider
        .enroll_device_for_provisioning(
            account,
            &password,
            package.as_ref(),
            &mut keystore,
            &mut hsm,
            &machine_key,
            ownership,
        )
        .await
        .map_err(|err| anyhow!(err))?;
    keystore
        .commit()
        .map_err(|_| anyhow!("Could not persist the Entra device keys"))?;
    Ok((id, true))
}

fn require_stopped_daemon(cfg: &HimmelblauConfig) -> Result<()> {
    if Path::new("/run/systemd/system").is_dir() {
        let status = Command::new("systemctl")
            .args(["show", "--no-pager", "--property=ActiveState", "--value"])
            .args(DAEMON_UNITS)
            .output()
            .context("Could not check Himmelblau service and socket status")?;
        let mut states = std::str::from_utf8(&status.stdout)?.split_whitespace();
        if !status.status.success()
            || states.clone().count() != DAEMON_UNITS.len()
            || states.any(|state| !matches!(state, "inactive" | "failed"))
        {
            bail!("Stop himmelblaud and its activation sockets before device enrollment");
        }
    }

    let socket_table =
        fs::read("/proc/net/unix").context("Could not check the bound Unix sockets")?;
    for socket in [
        cfg.get_socket_path(),
        cfg.get_task_socket_path(),
        cfg.get_broker_socket_path(),
    ]
    .into_iter()
    .chain(DEFAULT_SOCKETS.map(str::to_owned))
    {
        let path = Path::new(&socket);
        let canonical = path.canonicalize().ok();
        if socket_is_bound(&socket_table, path)
            || canonical
                .as_deref()
                .is_some_and(|path| socket_is_bound(&socket_table, path))
        {
            bail!("Stop the Himmelblau process listening on {socket} before enrollment");
        }
    }
    Ok(())
}

fn socket_is_bound(table: &[u8], path: &Path) -> bool {
    table.split(|byte| *byte == b'\n').skip(1).any(|line| {
        // Linux emits seven fixed columns before the optional filesystem path.
        line.splitn(8, |byte| *byte == b' ').nth(7) == Some(path.as_os_str().as_bytes())
    })
}

fn enrollment_file(path: &Path) -> Result<Option<Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            validate_enrollment_metadata(path, &metadata)?;
            Ok(Some(metadata))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).with_context(|| format!("Could not inspect {}", path.display())),
    }
}

fn validate_enrollment_metadata(path: &Path, metadata: &Metadata) -> Result<()> {
    if !metadata.is_file() || metadata.mode() & 0o622 != 0o600 {
        bail!(
            "{} must be a regular file with owner read/write and no group or other write permission",
            path.display()
        );
    }
    Ok(())
}

fn verify_enrollment_files(db: &Path, server_config: &Path, ownership: (u32, u32)) -> Result<()> {
    let journal_paths = ["-wal", "-shm", "-journal"].map(|suffix| {
        let mut name = db.as_os_str().to_os_string();
        name.push(suffix);
        PathBuf::from(name)
    });
    for path in std::iter::once(server_config).chain(journal_paths.iter().map(PathBuf::as_path)) {
        if let Some(metadata) = enrollment_file(path)? {
            if (metadata.uid(), metadata.gid()) != ownership {
                bail!(
                    "{} does not have the database owner's UID and GID",
                    path.display()
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{socket_is_bound, Path};
    use crate::HimmelblauUnixParser;
    use clap::Parser;

    #[test]
    fn bulk_enrollment_requires_inventory_and_excludes_password_mode() {
        let args = [
            "aad-tool",
            "enroll-device",
            "--bprt-stdin",
            "--tenant-id",
            "11111111-1111-1111-1111-111111111111",
            "--package-id",
            "22222222-2222-2222-2222-222222222222",
            "--package-expires",
            "2099-01-01",
        ];
        assert!(HimmelblauUnixParser::try_parse_from(args).is_ok());
        for end in [3, 5, 7, 8] {
            assert!(HimmelblauUnixParser::try_parse_from(&args[..end]).is_err());
        }
        for extra in [vec!["--password-stdin"], vec!["--name", "svc@example.com"]] {
            assert!(HimmelblauUnixParser::try_parse_from(args.into_iter().chain(extra)).is_err());
        }
        let mut invalid = args;
        invalid[4] = "not-a-uuid";
        assert!(HimmelblauUnixParser::try_parse_from(invalid).is_err());
    }

    #[test]
    fn enrollment_requires_redirected_password_opt_in() {
        assert!(HimmelblauUnixParser::try_parse_from([
            "aad-tool",
            "enroll-device",
            "--name",
            "service@example.com",
        ])
        .is_err());
        assert!(HimmelblauUnixParser::try_parse_from([
            "aad-tool",
            "enroll-device",
            "--name",
            "service@example.com",
            "--password-stdin",
        ])
        .is_ok());
    }

    #[test]
    fn detects_only_the_exact_configured_unix_socket() {
        let table = b"Num RefCount Protocol Flags Type St Inode Path\n\
            00000000: 00000002 00000000 00010000 0001 01 123 /run/himmelblaud/socket\n\
            00000000: 00000003 00000000 00000000 0001 03 124\n\
            00000000: 00000002 00000000 00010000 0001 01 125 /run/a custom/socket\n";
        assert!(socket_is_bound(table, Path::new("/run/himmelblaud/socket")));
        assert!(socket_is_bound(table, Path::new("/run/a custom/socket")));
        assert!(!socket_is_bound(table, Path::new("/run/himmelblaud/other")));
        assert!(!socket_is_bound(table, Path::new("/run/himmelblaud")));
    }
}
