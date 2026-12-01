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
use crate::config::{IdAttr, JoinType};
use crate::unix_config::HomeAttr;

pub const DEFAULT_CONFIG_PATH: &str = "/etc/himmelblau/himmelblau.conf";
pub const RUNTIME_CONFIG_PATH: &str = "/run/himmelblau/himmelblau.conf";
pub const VENDOR_CONFIG_PATH: &str = "/usr/lib/himmelblau/himmelblau.conf";
pub const DEFAULT_SOCK_PATH: &str = "/var/run/himmelblaud/socket";
pub const DEFAULT_TASK_SOCK_PATH: &str = "/var/run/himmelblaud/task_sock";
pub const DEFAULT_BROKER_SOCK_PATH: &str = "/var/run/himmelblaud/broker_sock";
pub const DEFAULT_ORCHESTRATOR_SOCK_PATH: &str = "/var/run/himmelblaud/orchestrator.sock";
pub const DEFAULT_DB_PATH: &str = "/var/cache/himmelblaud/himmelblau.cache.db";
pub const DEFAULT_POLICIES_DB_DIR: &str = "/var/cache/himmelblau-intune/";
pub const LEGACY_POLICIES_DB_DIR: &str = "/var/cache/himmelblau-policies";
pub const MAPPED_NAME_CACHE: &str = "/var/cache/nss-himmelblau/mapping.cache.db";
pub const NSS_CACHE: &str = "/var/cache/nss-himmelblau/cache.db";
pub const ID_MAP_CACHE: &str = "/var/cache/nss-himmelblau/idmap.cache.db";
pub const POLICY_CACHE: &str = "/var/cache/nss-himmelblau/policies.cache.db";
pub const SERVER_CONFIG_PATH: &str = "/var/cache/himmelblaud/himmelblau.conf";
pub const DEFAULT_USER_MAP_FILE: &str = "/etc/himmelblau/user-map";
pub const DEFAULT_HOME_PREFIX: &str = "/home/";
pub const DEFAULT_HOME_ATTR: HomeAttr = HomeAttr::Uuid;
pub const DEFAULT_HOME_ALIAS: Option<HomeAttr> = Some(HomeAttr::Spn);
pub const DEFAULT_USE_ETC_SKEL: bool = false;
pub const DEFAULT_SHELL: &str = "/bin/bash";
pub const DEFAULT_ODC_PROVIDER: &str = "odc.officeapps.live.com";
pub const DEFAULT_AUTHORITY_HOST: &str = "login.microsoftonline.com";
pub const DEFAULT_GRAPH: &str = "https://graph.microsoft.com";
pub const DEFAULT_APP_ID: &str = "b743a22d-6705-4147-8670-d92fa515ee2b";
pub const DRS_APP_ID: &str = "01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9";
/// Wall-clock timeout for an Intune policy-apply task, set to the
/// five-minute runtime limit Microsoft documents for custom compliance
/// discovery scripts on Linux. Callers waiting on a compliance result
/// should use this value (plus a small buffer) as their timeout floor.
pub const INTUNE_POLICY_TASK_TIMEOUT_SECS: u64 = 300;
pub const DEFAULT_CONN_TIMEOUT: u64 = 30;
pub const DEFAULT_REQUEST_TIMEOUT: u64 = 10;
pub const DEFAULT_LOGON_SCRIPT_TIMEOUT: u64 = 60;
pub const DEFAULT_CACHE_TIMEOUT: u64 = 300;
pub const DEFAULT_LOCAL_GROUPS_RECONCILE_INTERVAL: u64 = 300;
pub const DEFAULT_SELINUX: bool = true;
pub const DEFAULT_HSM_PIN_PATH: &str = "/var/lib/himmelblaud/hsm-pin";
pub const DEFAULT_HSM_PIN_PATH_ENC: &str = "/var/lib/himmelblaud/hsm-pin-nopcr.enc";
pub const DEFAULT_HELLO_ENABLED: bool = true;
pub const DEFAULT_ALLOW_REMOTE_HELLO: bool = false;
pub const DEFAULT_SFA_FALLBACK_ENABLED: bool = false;
pub const DEFAULT_CONSOLE_PASSWORD_ONLY: bool = true;
// Remote access services that should always require MFA (not password-only).
// These are substring patterns matched via contains(), so "ssh" matches "sshd", "openssh", etc.
pub const DEFAULT_PASSWORD_ONLY_REMOTE_SERVICES_DENY_LIST: &str =
    "ssh,telnet,ftp,rsh,rlogin,rexec,vnc,xrdp,cockpit,mosh";
// PAM services that need an input prompt to flush/display MFA poll messages.
pub const DEFAULT_MFA_POLL_PROMPT_SERVICES: &str = "ssh,cockpit";
pub const DEFAULT_ID_ATTR_MAP: IdAttr = IdAttr::Name;
pub const BROKER_APP_ID: &str = "29d9ed98-a469-4536-ade2-f981bc1d605e";
pub const BROKER_CLIENT_IDENT: &str = "38aa3b87-a06d-4817-b275-7a316988d93b";
pub const CN_NAME_MAPPING: bool = true;
// Local-only names that must never be mapped to a UPN / looked up in Entra.
// See himmelblau-idm/himmelblau#1392.
pub const NSS_IGNORE_EXACT: &[&str] = &["gdm", "sssd", "systemd-coredump", "gnome-initial-setup"];
pub const NSS_IGNORE_PREFIX: &[&str] = &["gdm-greeter", "pam_unix_non_existent"]; // variable suffix
pub const DEFAULT_HELLO_PIN_MIN_LEN: usize = 6;
pub const DEFAULT_HELLO_PIN_RETRY_COUNT: u32 = 3;
pub const DEFAULT_KERBEROS_CONF_DIR: &str = "/etc/krb5.conf.d/";

/// Persistent kernel-keyring collection used by `himmelblaud_tasks`.
///
/// `KRB5CCNAME` is not expanded the way `krb5.conf` expands `%{uid}`, so
/// callers pass the login uid. This is the cache for one Himmelblau login,
/// not a system-wide `default_ccache_name`.
pub fn persistent_keyring_ccache(uid: u32) -> String {
    format!("KEYRING:persistent:{uid}")
}

pub const EDGE_BROWSER_CLIENT_ID: &str = "d7b530a4-7680-4c23-a8bf-c52c121d2e87";
pub const DEFAULT_TPM_TCTI_NAME: &str = "device:/dev/tpmrm0";
pub const CONFIDENTIAL_CLIENT_CERT_KEY_TAG: &str = "confidential_client_certificate_key";
pub const CONFIDENTIAL_CLIENT_SECRET_TAG: &str = "confidential_client_secret";
pub const CONFIDENTIAL_CLIENT_CERT_TAG: &str = "confidential_client_certificate";
pub const DEFAULT_JOIN_TYPE: JoinType = JoinType::Join;
pub const DEFAULT_OFFLINE_BREAKGLASS_TTL: u64 = 7200;
pub const DEFAULT_FIDO_TIMEOUT: u64 = 25;
pub const DEFAULT_HELLO_TOTP_ENABLED: bool = false;

#[cfg(test)]
mod tests {
    use super::persistent_keyring_ccache;

    #[test]
    fn persistent_keyring_ccache_uses_the_numeric_uid() {
        assert_eq!(persistent_keyring_ccache(1000), "KEYRING:persistent:1000");
        assert!(!persistent_keyring_ccache(0).contains("%{"));
    }
}
