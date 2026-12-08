/*
   Unix Azure Entra ID implementation
   Copyright (C) David Mulder <dmulder@samba.org> 2024

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License for more details.

   You should have received a copy of the GNU General Public License
   along with this program.  If not, see <http://www.gnu.org/licenses/>.
*/
use crate::cse::CSE;
use crate::script_cache::{ensure_directory, read_definition};
use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use himmelblau::intune::{IntuneStatus, PolicyStatus};
use himmelblau_unix_common::config::HimmelblauConfig;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;
use tokio::fs;
use tracing::debug;

const CRON_DIR: &str = "/etc/cron.d";
const SCRIPT_SETTING: &str = "linux_customconfig_script";

fn validate_policy_id(id: &str) -> Result<()> {
    // System cron accepts only letters, digits, underscores and hyphens in job names.
    if id.is_empty()
        || id.len() > 200
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        bail!("Invalid Intune script policy ID: {id:?}");
    }
    Ok(())
}

async fn remove_if_exists(path: &Path) -> Result<()> {
    match fs::remove_file(path).await {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("Removing {}", path.display())),
    }
}

async fn write_file(path: PathBuf, data: Vec<u8>, mode: u32) -> Result<()> {
    tokio::task::spawn_blocking(move || {
        let parent = path
            .parent()
            .context("Missing policy file parent directory")?;
        let mut file = NamedTempFile::new_in(parent)?;
        file.write_all(&data)?;
        file.as_file()
            .set_permissions(std::fs::Permissions::from_mode(mode))?;
        file.persist(&path)?;
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

fn cron_path(policy_id: &str) -> PathBuf {
    Path::new(CRON_DIR).join(format!("himmelblau_intune_{policy_id}"))
}

async fn remove_legacy_cron_jobs(cron_dir: &Path) -> Result<()> {
    let mut entries = match fs::read_dir(cron_dir).await {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).context("Failed to inspect legacy policy cron jobs"),
    };
    while let Some(entry) = entries.next_entry().await? {
        let file_name = entry.file_name();
        let Some(id) = file_name
            .to_str()
            .and_then(|name| name.strip_prefix("policy_"))
        else {
            continue;
        };
        if !entry.file_type().await?.is_file() {
            continue;
        }
        let path = entry.path();
        let contents = match fs::read_to_string(&path).await {
            Ok(contents) => contents,
            Err(e) if matches!(e.kind(), ErrorKind::InvalidData | ErrorKind::NotFound) => continue,
            Err(e) => return Err(e).with_context(|| format!("Reading {}", path.display())),
        };
        // Old jobs executed a cached wrapper directly, including with custom cache paths.
        let suffix = format!("/bin/policy_{id}_wrapper.sh");
        if contents.lines().any(|line| {
            line.split_whitespace()
                .nth(6)
                .is_some_and(|command| command.starts_with('/'))
                && line.trim_end().ends_with(&suffix)
        }) {
            remove_if_exists(&path).await?;
        }
    }
    Ok(())
}

pub async fn retire_legacy_configuration_policy_schedules() -> Result<()> {
    remove_legacy_cron_jobs(Path::new(CRON_DIR)).await
}

/// A simple persistent cache mapping usernames to the set of applied policy IDs.
#[derive(Serialize, Deserialize, Default)]
pub struct PolicyCache {
    pub user_policies: HashMap<String, HashSet<String>>,
}

impl PolicyCache {
    /// Loads the cache from the given file path. If the file does not exist, returns an empty cache.
    pub async fn load(path: &Path) -> Result<Self> {
        match read_definition(path).await? {
            Some(data) => Ok(serde_json::from_str(&data)?),
            None => Ok(Self::default()),
        }
    }

    /// Saves the cache to the given file path.
    pub async fn save(&self, path: &Path) -> Result<()> {
        write_file(path.to_path_buf(), serde_json::to_vec_pretty(self)?, 0o600).await
    }

    /// Returns the set of applied policy IDs for the specified user.
    pub fn get_for_user(&self, username: &str) -> HashSet<String> {
        self.user_policies
            .get(username)
            .cloned()
            .unwrap_or_default()
    }

    /// Updates the cache for the given user.
    pub fn update_for_user(&mut self, username: &str, applied_policy_ids: HashSet<String>) {
        self.user_policies
            .insert(username.to_string(), applied_policy_ids);
    }
}

pub struct ScriptsCSE {
    username: String,
    config: HimmelblauConfig,
}

#[async_trait]
impl CSE for ScriptsCSE {
    fn new(config: &HimmelblauConfig, username: &str) -> Self {
        ScriptsCSE {
            username: username.to_string(),
            config: config.clone(),
        }
    }

    async fn process_group_policy(&self, policies: &mut IntuneStatus) -> Result<bool> {
        let directory = PathBuf::from(self.config.get_policies_db_path());
        ensure_directory(&directory, true).await?;
        let scripts = directory.join("bin");
        ensure_directory(&scripts, true).await?;

        if self.username.contains(['/', '\0']) {
            bail!("Invalid Intune script cache username");
        }
        let cache_path = directory.join(format!("cache_{}_scripts.json", self.username));
        let mut cache = PolicyCache::load(&cache_path).await?;
        let cached_policy_ids = cache.get_for_user(&self.username);

        let mut new_policy_ids = HashSet::new();
        for policy in &mut policies.policy_statuses {
            if policy
                .details
                .iter()
                .any(|detail| detail.setting_definition_item_id == SCRIPT_SETTING)
            {
                validate_policy_id(&policy.policy_id)?;
                self.apply_policy(policy, &scripts).await?;
                new_policy_ids.insert(policy.policy_id.clone());
            }
        }

        for id in cached_policy_ids.difference(&new_policy_ids) {
            validate_policy_id(id)?;
            remove_if_exists(&cron_path(id)).await?;
            remove_if_exists(&scripts.join(format!("policy_{id}_script.sh"))).await?;
            remove_if_exists(&scripts.join(format!("policy_{id}_wrapper.sh"))).await?;
        }

        // Update and save the cache.
        cache.update_for_user(&self.username, new_policy_ids);
        cache
            .save(&cache_path)
            .await
            .map_err(|e| anyhow!("Failed to save policy cache: {}", e))?;

        Ok(true)
    }
}

impl ScriptsCSE {
    async fn apply_policy(&self, policy: &mut PolicyStatus, scripts: &Path) -> Result<()> {
        let mut execution_context = "root".to_string();
        let mut frequency = "1hour".to_string();
        let mut retries = 0;
        let mut script_b64: Option<String> = None;

        // Process each setting.
        for detail in policy.details.iter_mut() {
            match detail.setting_definition_item_id.as_str() {
                "linux_customconfig_executioncontext" => match detail.expected_value.as_str() {
                    "root" => {
                        execution_context = detail.expected_value.clone();
                        detail.actual_value = detail.expected_value.clone();
                        detail.new_compliance_state = "Compliant".to_string();
                    }
                    "user" => {
                        execution_context = self.username.to_string();
                        detail.actual_value = detail.expected_value.clone();
                        detail.new_compliance_state = "Compliant".to_string();
                    }
                    _ => {
                        return Err(anyhow!(
                            "Unrecognized execution context '{}'",
                            detail.expected_value
                        ))
                    }
                },
                "linux_customconfig_executionfrequency" => {
                    frequency = detail.expected_value.clone();
                    detail.actual_value = detail.expected_value.clone();
                    detail.new_compliance_state = "Compliant".to_string();
                }
                "linux_customconfig_executionretries" => {
                    if let Ok(val) = detail.expected_value.parse::<u32>() {
                        retries = val;
                        detail.actual_value = detail.expected_value.clone();
                        detail.new_compliance_state = "Compliant".to_string();
                    } else {
                        return Err(anyhow!("Failed to parse script execution retries"));
                    }
                }
                SCRIPT_SETTING => {
                    script_b64 = Some(detail.expected_value.clone());
                    detail.actual_value = detail.expected_value.clone();
                    detail.new_compliance_state = "Compliant".to_string();
                }
                _ => {}
            }
        }

        let cron_schedule = match frequency.as_str() {
            "15" => "*/15 * * * *",  // Every 15 minutes
            "30" => "*/30 * * * *",  // Every 30 minutes
            "60" => "0 * * * *",     // At the top of every hour
            "120" => "0 */2 * * *",  // Every 2 hours at minute 0
            "180" => "0 */3 * * *",  // Every 3 hours at minute 0
            "360" => "0 */6 * * *",  // Every 6 hours at minute 0
            "720" => "0 */12 * * *", // Every 12 hours at minute 0
            "1440" => "0 0 * * *",   // Every day at midnight
            "10080" => "0 0 * * 0",  // Every week on Sunday at midnight
            _ => {
                return Err(anyhow!(
                    "Unknown script application frequency '{}' for policy {}.",
                    frequency,
                    policy.policy_id
                ))
            }
        };

        if execution_context.is_empty()
            || execution_context
                .chars()
                .any(|ch| ch.is_whitespace() || ch.is_control() || matches!(ch, '%' | '#'))
        {
            bail!("Invalid Intune policy execution user");
        }
        let id = &policy.policy_id;
        let script_path = scripts.join(format!("policy_{id}_script.sh"));
        let wrapper_path = scripts.join(format!("policy_{id}_wrapper.sh"));
        let wrapper_command = wrapper_path
            .to_str()
            .context("Invalid policy wrapper path")?;
        if wrapper_command.contains(['%', '\n', '\r']) {
            bail!("Invalid path for an Intune cron policy");
        }
        let script_command = script_path.to_str().context("Invalid policy script path")?;
        let script_command = format!("'{}'", script_command.replace('\'', "'\\''"));
        let wrapper_command = format!("'{}'", wrapper_command.replace('\'', "'\\''"));

        let script_b64 = script_b64.context("Missing Intune policy script")?;
        let script = STANDARD
            .decode(script_b64)
            .context("Failed to decode policy script")?;
        let script = String::from_utf8(script).context("Policy script is not UTF-8")?;
        let wrapper = format!(
            r#"#!/bin/bash
retries={retries}
attempts=0
while [ $attempts -le $retries ]; do
    {script_command}
    exit_code=$?
    if [ $exit_code -eq 0 ]; then
        exit 0
    fi
    attempts=$((attempts+1))
done
exit $exit_code
"#
        );
        let job = format!("{cron_schedule} {execution_context} {wrapper_command}\n");
        let cron_file = cron_path(id);
        write_file(script_path, script.into_bytes(), 0o755).await?;
        write_file(wrapper_path, wrapper.into_bytes(), 0o755).await?;
        write_file(cron_file, job.into_bytes(), 0o644).await?;

        debug!(policy_id = %id, user = %self.username, "Installed Intune cron policy");
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn legacy_cron_cleanup_keeps_current_and_unrelated_jobs() {
        let dir = tempfile::tempdir().unwrap();
        let old = dir.path().join("policy_old");
        let custom = dir.path().join("policy_custom");
        let current = dir.path().join("himmelblau_intune_current");
        let unrelated = dir.path().join("policy_unrelated");
        for (path, command) in [
            (
                &old,
                "/var/cache/himmelblau-policies/bin/policy_old_wrapper.sh",
            ),
            (
                &custom,
                "/var/lib/custom-intune/bin/policy_custom_wrapper.sh",
            ),
            (
                &current,
                "/var/cache/himmelblau-intune/bin/policy_current_wrapper.sh",
            ),
            (&unrelated, "/usr/bin/true"),
        ] {
            fs::write(path, format!("0 * * * * root {command}\n"))
                .await
                .unwrap();
        }

        remove_legacy_cron_jobs(dir.path()).await.unwrap();
        remove_legacy_cron_jobs(dir.path()).await.unwrap();
        assert!(!old.exists());
        assert!(!custom.exists());
        assert!(current.exists());
        assert!(unrelated.exists());
    }

    #[tokio::test]
    async fn policy_cache_requires_trusted_directory_and_definition() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache_test_scripts.json");
        assert!(ensure_directory(dir.path(), false).await.unwrap());
        assert!(PolicyCache::load(&cache).await.is_ok());

        let definition = dir.path().join("definition.json");
        fs::write(&definition, r#"{"user_policies":{}}"#)
            .await
            .unwrap();
        symlink(&definition, &cache).unwrap();
        assert!(PolicyCache::load(&cache).await.is_err());

        fs::set_permissions(&definition, std::fs::Permissions::from_mode(0o666))
            .await
            .unwrap();
        assert!(PolicyCache::load(&definition).await.is_err());

        fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777))
            .await
            .unwrap();
        assert!(ensure_directory(dir.path(), false).await.is_err());
    }
}
