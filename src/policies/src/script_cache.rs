// SPDX-License-Identifier: GPL-3.0-or-later

use anyhow::{bail, Context, Result};
use himmelblau_unix_common::constants::LEGACY_POLICIES_DB_DIR;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use tokio::fs;

pub(crate) async fn ensure_directory(path: &Path, create: bool) -> Result<bool> {
    // A previous service could have handed this entire tree to an unprivileged user.
    if !path.is_absolute()
        || path == Path::new("/")
        || path.starts_with(LEGACY_POLICIES_DB_DIR)
        || path.components().any(|part| part == Component::ParentDir)
    {
        bail!("Unsafe policy cache path {}", path.display());
    }

    // Check each parent before following it. A sticky directory (such as /tmp)
    // protects trusted entries from replacement, but the cache itself must be private to writes.
    let uid = unsafe { libc::geteuid() };
    let normalized: PathBuf = path.components().collect();
    let ancestors: Vec<_> = normalized.ancestors().collect();
    for directory in ancestors.into_iter().rev() {
        let metadata = match fs::symlink_metadata(directory).await {
            Err(e) if e.kind() == ErrorKind::NotFound && !create => return Ok(false),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                let mut builder = fs::DirBuilder::new();
                builder.mode(0o755);
                match builder.create(directory).await {
                    Ok(()) => (),
                    Err(e) if e.kind() == ErrorKind::AlreadyExists => (),
                    Err(e) => {
                        return Err(e).with_context(|| format!("Creating {}", directory.display()))
                    }
                }
                fs::symlink_metadata(directory).await
            }
            result => result,
        }
        .with_context(|| format!("Inspecting {}", directory.display()))?;
        let mode = metadata.mode();
        if !metadata.is_dir()
            || (metadata.uid() != 0 && metadata.uid() != uid)
            || (mode & 0o022 != 0 && (directory == path || mode & 0o1000 == 0))
        {
            bail!("Untrusted policy cache directory {}", directory.display());
        }
    }
    Ok(true)
}

pub(crate) async fn read_definition(path: &Path) -> Result<Option<String>> {
    let metadata = match fs::symlink_metadata(path).await {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("Inspecting {}", path.display())),
    };
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o022 != 0
    {
        bail!("Untrusted policy cache file {}", path.display());
    }
    Ok(Some(
        fs::read_to_string(path)
            .await
            .with_context(|| format!("Reading {}", path.display()))?,
    ))
}
