/*
 * Unix Azure Entra ID implementation
 * Copyright (C) William Brown <william@blackhats.net.au> and the Kanidm team 2018-2024
 * Copyright (C) David Mulder <dmulder@samba.org> 2024
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
use himmelblau_unix_common::client_sync::{
    should_skip_daemon_call as daemon_is_starting, DaemonClientBlocking,
};
use himmelblau_unix_common::config::HimmelblauConfig;
use himmelblau_unix_common::constants::{DEFAULT_CONFIG_PATH, NSS_CACHE};
use himmelblau_unix_common::idprovider::interface::Id;
use himmelblau_unix_common::nss_cache::{Mode, NssCache};
use himmelblau_unix_common::unix_passwd::parse_etc_group;
use himmelblau_unix_common::unix_proto::{ClientRequest, ClientResponse, NssGroup, NssUser};
use himmelblau_unix_common::user_map::UserMap;
use libnss::group::{Group, GroupHooks};
use libnss::interop::Response;
use libnss::passwd::{Passwd, PasswdHooks};
use libnss::shadow::{Shadow, ShadowHooks};
use std::fs::File;
use std::io::Read;
use uuid::Uuid;

// NSS status codes from <nss.h>.
const NSS_STATUS_SUCCESS: libc::c_int = 1;
const NSS_STATUS_NOTFOUND: libc::c_int = 0;
const NSS_STATUS_UNAVAIL: libc::c_int = -1;
const NSS_STATUS_TRYAGAIN: libc::c_int = -2;

struct HimmelblauPasswd;
libnss_passwd_hooks!(himmelblau, HimmelblauPasswd);

fn should_skip_daemon_call() -> bool {
    crate::recursion_guard::_nss_himmelblau_is_blocked() || daemon_is_starting()
}

fn is_local_group(name: &str) -> bool {
    let contents = read_etc_group();
    is_group_name_in_groups(name, &contents)
}

fn is_group_name_in_groups(name: &str, group_contents: &[u8]) -> bool {
    parse_etc_group(group_contents)
        .unwrap_or_default()
        .iter()
        .any(|g| g.name == name)
}

fn read_etc_group() -> Vec<u8> {
    let mut contents = vec![];
    if let Ok(mut file) = File::open("/etc/group") {
        let _ = file.read_to_end(&mut contents);
    }
    contents
}

macro_rules! try_nss_cache {
    () => {
        match NssCache::new(NSS_CACHE, &Mode::ReadWrite) {
            Ok(cache) => Some(cache),
            Err(_) => None,
        }
    };
}

macro_rules! fetch_cached_user {
    ($cache:expr, $cfg:ident, $id:expr, $ret:expr) => {{
        fetch_cached_user!($cache, $cfg, $id, $ret, None::<String>)
    }};
    ($cache:expr, $cfg:ident, $id:expr, $ret:expr, $local_name:expr) => {{
        match $cache {
            Some(ref c) => match c.get_user(&$id) {
                Some(nu) => {
                    let mut passwd = passwd_from_nssuser(nu);
                    // Use local_name override if provided, otherwise use cn_name_mapping
                    passwd.name = $local_name.unwrap_or_else(|| $cfg.map_upn_to_name(&passwd.name));
                    return Response::Success(passwd);
                }
                None => return $ret,
            },
            None => return $ret,
        }
    }};
}

macro_rules! insert_cached_user {
    ($cache:expr, $nu:ident) => {{
        if let Some(ref cache) = $cache {
            let _ = cache.insert_user(&$nu);
        }
    }};
}

macro_rules! fetch_all_cached_users {
    ($cache:expr, $cfg:ident, $user_map:expr) => {{
        match $cache {
            Some(ref c) => c
                .get_users()
                .into_iter()
                .filter_map(|nu| {
                    // Skip users whose UPN is mapped to a local user
                    if $user_map
                        .get_local_from_upn(&nu.name.to_lowercase())
                        .is_some()
                    {
                        return None;
                    }
                    let mut passwd = passwd_from_nssuser(nu);
                    passwd.name = $cfg.map_upn_to_name(&passwd.name);
                    Some(passwd)
                })
                .collect(),
            None => Vec::new(),
        }
    }};
}

impl PasswdHooks for HimmelblauPasswd {
    fn get_all_entries() -> Response<Vec<Passwd>> {
        if should_skip_daemon_call() {
            return Response::Unavail;
        }
        let cfg = match HimmelblauConfig::new(Some(DEFAULT_CONFIG_PATH)) {
            Ok(c) => c,
            Err(_) => {
                return Response::Unavail;
            }
        };
        let req = ClientRequest::NssAccounts;

        let nss_cache = try_nss_cache!();

        // Load user map to filter out mapped users (they are handled by local NSS)
        let user_map = UserMap::new(&cfg.get_user_map_file());

        let mut daemon_client = match DaemonClientBlocking::new(cfg.get_socket_path().as_str()) {
            Ok(dc) => dc,
            Err(_) => {
                return Response::Success(fetch_all_cached_users!(nss_cache, cfg, user_map));
            }
        };

        daemon_client
            .call_and_wait(&req, cfg.get_unix_sock_timeout())
            .map(|r| match r {
                ClientResponse::NssAccounts(l) => l
                    .into_iter()
                    .filter_map(|nu| {
                        // Skip users whose UPN is mapped to a local user
                        // (the local NSS module handles these)
                        if user_map
                            .get_local_from_upn(&nu.name.to_lowercase())
                            .is_some()
                        {
                            return None;
                        }
                        insert_cached_user!(nss_cache, nu);
                        let mut passwd = passwd_from_nssuser(nu);
                        passwd.name = cfg.map_upn_to_name(&passwd.name);
                        Some(passwd)
                    })
                    .collect(),
                _ => fetch_all_cached_users!(nss_cache, cfg, user_map),
            })
            .map(Response::Success)
            .unwrap_or_else(|_| {
                Response::Success(fetch_all_cached_users!(nss_cache, cfg, user_map))
            })
    }

    fn get_entry_by_uid(uid: libc::uid_t) -> Response<Passwd> {
        if should_skip_daemon_call() {
            return Response::Unavail;
        }
        let cfg = match HimmelblauConfig::new(Some(DEFAULT_CONFIG_PATH)) {
            Ok(c) => c,
            Err(_) => {
                return Response::Unavail;
            }
        };
        let req = ClientRequest::NssAccountByUid(uid);

        let nss_cache = try_nss_cache!();

        let mut daemon_client = match DaemonClientBlocking::new(cfg.get_socket_path().as_str()) {
            Ok(dc) => dc,
            Err(_) => {
                fetch_cached_user!(nss_cache, cfg, Id::Gid(uid), Response::Unavail);
            }
        };

        daemon_client
            .call_and_wait(&req, cfg.get_unix_sock_timeout())
            .map(|r| match r {
                ClientResponse::NssAccount(opt) => opt
                    .map(|nu| {
                        insert_cached_user!(nss_cache, nu);
                        let mut passwd = passwd_from_nssuser(nu);
                        passwd.name = cfg.map_upn_to_name(&passwd.name);
                        Response::Success(passwd)
                    })
                    .unwrap_or_else(|| {
                        fetch_cached_user!(nss_cache, cfg, Id::Gid(uid), Response::NotFound)
                    }),
                _ => fetch_cached_user!(nss_cache, cfg, Id::Gid(uid), Response::NotFound),
            })
            .unwrap_or_else(|_| {
                fetch_cached_user!(nss_cache, cfg, Id::Gid(uid), Response::NotFound)
            })
    }

    fn get_entry_by_name(name: String) -> Response<Passwd> {
        if should_skip_daemon_call() {
            return Response::Unavail;
        }
        let cfg = match HimmelblauConfig::new(Some(DEFAULT_CONFIG_PATH)) {
            Ok(c) => c,
            Err(_) => {
                return Response::Unavail;
            }
        };

        // Check if this is a mapped local user or a UPN mapped to a local user.
        // We still need to handle these lookups (not return NotFound), but we
        // need to look up the UPN and return the result with the local name.
        let user_map = UserMap::new(&cfg.get_user_map_file());
        let (upn, local_name) = if let Some(mapped_upn) = user_map.get_upn_from_local(&name) {
            // Local name is mapped to a UPN - look up the UPN
            (mapped_upn, Some(name.clone()))
        } else if let Some(local) = user_map.get_local_from_upn(&name.to_lowercase()) {
            // UPN is mapped to a local name - look up the UPN, return as local name
            (name.to_lowercase(), Some(local))
        } else {
            // No mapping - use standard cn_name_mapping
            match cfg.map_name_to_upn(&name) {
                Some(upn) => (upn, None),
                None => return Response::NotFound,
            }
        };

        let req = ClientRequest::NssAccountByName(upn.clone());

        let nss_cache = try_nss_cache!();

        let mut daemon_client = match DaemonClientBlocking::new(cfg.get_socket_path().as_str()) {
            Ok(dc) => dc,
            Err(_) => {
                fetch_cached_user!(nss_cache, cfg, Id::Name(upn), Response::Unavail, local_name);
            }
        };

        daemon_client
            .call_and_wait(&req, cfg.get_unix_sock_timeout())
            .map(|r| match r {
                ClientResponse::NssAccount(opt) => opt
                    .map(|nu| {
                        insert_cached_user!(nss_cache, nu);
                        let mut passwd = passwd_from_nssuser(nu);
                        // Use the local name from user_map if present, otherwise use cn_name_mapping
                        passwd.name = local_name
                            .clone()
                            .unwrap_or_else(|| cfg.map_upn_to_name(&passwd.name));
                        Response::Success(passwd)
                    })
                    .unwrap_or_else(|| {
                        fetch_cached_user!(
                            nss_cache,
                            cfg,
                            Id::Name(upn.clone()),
                            Response::NotFound,
                            local_name.clone()
                        )
                    }),
                _ => fetch_cached_user!(
                    nss_cache,
                    cfg,
                    Id::Name(upn.clone()),
                    Response::NotFound,
                    local_name.clone()
                ),
            })
            .unwrap_or_else(|_| {
                fetch_cached_user!(
                    nss_cache,
                    cfg,
                    Id::Name(upn),
                    Response::NotFound,
                    local_name
                )
            })
    }
}

struct HimmelblauGroup;
libnss_group_hooks!(himmelblau, HimmelblauGroup);

impl GroupHooks for HimmelblauGroup {
    fn get_all_entries() -> Response<Vec<Group>> {
        if should_skip_daemon_call() {
            return Response::Unavail;
        }
        let cfg = match HimmelblauConfig::new(Some(DEFAULT_CONFIG_PATH)) {
            Ok(c) => c,
            Err(_) => {
                return Response::Unavail;
            }
        };
        let req = ClientRequest::NssGroups;
        let mut daemon_client = match DaemonClientBlocking::new(cfg.get_socket_path().as_str()) {
            Ok(dc) => dc,
            Err(_) => {
                return Response::Unavail;
            }
        };

        daemon_client
            .call_and_wait(&req, cfg.get_unix_sock_timeout())
            .map(|r| match r {
                ClientResponse::NssGroups(l) => l
                    .into_iter()
                    .map(|ng| {
                        let mut group = group_from_nssgroup(ng);
                        group.name = cfg.map_upn_to_name(&group.name);
                        group.members = group
                            .members
                            .into_iter()
                            .map(|member| cfg.map_upn_to_name(&member))
                            .collect();
                        group
                    })
                    .collect(),
                _ => Vec::new(),
            })
            .map(Response::Success)
            .unwrap_or_else(|_| Response::Success(vec![]))
    }

    fn get_entry_by_gid(gid: libc::gid_t) -> Response<Group> {
        if should_skip_daemon_call() {
            return Response::Unavail;
        }
        let cfg = match HimmelblauConfig::new(Some(DEFAULT_CONFIG_PATH)) {
            Ok(c) => c,
            Err(_) => {
                return Response::Unavail;
            }
        };
        let req = ClientRequest::NssGroupByGid(gid);
        let mut daemon_client = match DaemonClientBlocking::new(cfg.get_socket_path().as_str()) {
            Ok(dc) => dc,
            Err(_) => {
                return Response::Unavail;
            }
        };

        daemon_client
            .call_and_wait(&req, cfg.get_unix_sock_timeout())
            .map(|r| match r {
                ClientResponse::NssGroup(opt) => opt
                    .map(|ng| {
                        let mut group = group_from_nssgroup(ng);
                        group.name = cfg.map_upn_to_name(&group.name);
                        group.members = group
                            .members
                            .into_iter()
                            .map(|member| cfg.map_upn_to_name(&member))
                            .collect();
                        Response::Success(group)
                    })
                    .unwrap_or_else(|| Response::NotFound),
                _ => Response::NotFound,
            })
            .unwrap_or_else(|_| Response::NotFound)
    }

    fn get_entry_by_name(name: String) -> Response<Group> {
        if should_skip_daemon_call() {
            return Response::Unavail;
        }
        let cfg = match HimmelblauConfig::new(Some(DEFAULT_CONFIG_PATH)) {
            Ok(c) => c,
            Err(_) => {
                return Response::Unavail;
            }
        };
        // Don't let fake primary groups shadow local groups
        if is_local_group(&cfg.map_upn_to_name(&name)) {
            return Response::NotFound;
        }
        let upn = match cfg.map_name_to_upn(&name) {
            Some(upn) => upn,
            None => return Response::NotFound,
        };
        let mut daemon_client = match DaemonClientBlocking::new(cfg.get_socket_path().as_str()) {
            Ok(dc) => dc,
            Err(_) => {
                return Response::Unavail;
            }
        };

        // Attempt to respond to a request for the fake primary group name.
        match if upn.contains("@") {
            let req = ClientRequest::NssGroupByName(upn);
            daemon_client
                .call_and_wait(&req, cfg.get_unix_sock_timeout())
                .map(|r| match r {
                    ClientResponse::NssGroup(opt) => opt
                        .map(|ng| {
                            let mut group = group_from_nssgroup(ng);
                            group.name = cfg.map_upn_to_name(&group.name);
                            group.members = group
                                .members
                                .into_iter()
                                .map(|member| cfg.map_upn_to_name(&member))
                                .collect();
                            Response::Success(group)
                        })
                        .unwrap_or_else(|| Response::NotFound),
                    _ => Response::NotFound,
                })
                .unwrap_or_else(|_| Response::NotFound)
        } else {
            Response::NotFound
        } {
            Response::NotFound => {
                // If the mapped UPN name isn't found, then this is probably a
                // real Entra Id group, instead of a fake primary group.
                //
                // If this appears to be a GUID, we can respond to that request (but
                // we have to validate that GUID wasn't the Group name!).
                if Uuid::parse_str(&name).is_ok() {
                    let req = ClientRequest::NssGroupByName(name.clone());
                    daemon_client
                        .call_and_wait(&req, cfg.get_unix_sock_timeout())
                        .map(|r| match r {
                            ClientResponse::NssGroup(opt) => opt
                                .map(|ng| {
                                    let group = group_from_nssgroup(ng);
                                    // We can only respond if the request was not by name
                                    if name.to_lowercase() != group.name.to_lowercase() {
                                        Response::Success(group)
                                    } else {
                                        Response::NotFound
                                    }
                                })
                                .unwrap_or_else(|| Response::NotFound),
                            _ => Response::NotFound,
                        })
                        .unwrap_or_else(|_| Response::NotFound)
                } else {
                    // Never ever EVER respond to a group request by Entra Id group
                    // name. This is a SECURITY RISK! See CVE-2025-49012. Group
                    // names ARE NOT unique in Entra Id. Responding to this name
                    // request could expose SUDO and other privileged commands to
                    // an attacker. Admins should only ever specify group names in
                    // configuration via the Object Id GUID or the GID. Ignoring
                    // this request will still permit commands such as `ls`, etc
                    // to display the group name, while prohibiting dangerous
                    // behavior.
                    Response::NotFound
                }
            }
            other => other,
        }
    }
}

fn passwd_from_nssuser(nu: NssUser) -> Passwd {
    Passwd {
        name: nu.name,
        gecos: nu.gecos,
        passwd: "x".to_string(),
        uid: nu.uid,
        gid: nu.gid,
        dir: nu.homedir,
        shell: nu.shell,
    }
}

fn group_from_nssgroup(ng: NssGroup) -> Group {
    Group {
        name: ng.name,
        passwd: "x".to_string(),
        gid: ng.gid,
        members: ng.members,
    }
}

fn shadow_from_nssuser(nu: &NssUser) -> Shadow {
    Shadow {
        name: nu.name.clone(),
        passwd: "x".to_string(), // Hash invalid - passwords handled by pam_himmelblau
        last_change: -1,         // Disable Unix password aging; auth is handled by pam_himmelblau.
        change_min_days: 0,
        change_max_days: 99999,
        change_warn_days: 7,
        change_inactive_days: -1,
        expire_date: -1, // Could map from Azure AD account expiry
        reserved: 0,
    }
}

fn mapped_shadow_from_nssuser(
    nu: &NssUser,
    cfg: &HimmelblauConfig,
    local_name: Option<String>,
) -> Shadow {
    let mut shadow = shadow_from_nssuser(nu);
    shadow.name = local_name.unwrap_or_else(|| cfg.map_upn_to_name(&shadow.name));
    shadow
}

fn initgroups_member_matches(
    member: &str,
    account_id: &str,
    cfg: &HimmelblauConfig,
    user_map: &UserMap,
) -> bool {
    let matches_account = |upn: &str| {
        // Entra stores UPNs using Unicode lowercase. OIDC can select native
        // Okta at runtime, whose identity comparison is only ASCII-insensitive.
        // Do not broaden that policy, or normalize unmapped local names.
        if cfg.get_oidc_issuer_url().is_none() && upn.contains('@') {
            upn.to_lowercase() == account_id.to_lowercase()
        } else {
            upn.eq_ignore_ascii_case(account_id)
        }
    };
    // UPNs name identities, not display aliases. Never reduce a different UPN
    // to a CN that can collide with an explicitly mapped local account.
    if member.contains('@') {
        return matches_account(member);
    }
    // Resolve local aliases in the same precedence order as the NSS entrypoint.
    user_map
        .get_upn_from_local(member)
        .or_else(|| cfg.map_name_to_upn(member))
        .is_some_and(|upn| matches_account(&upn))
}

fn fallback_initgroups_gids(
    daemon_client: &mut DaemonClientBlocking,
    cfg: &HimmelblauConfig,
    account_id: &str,
) -> Option<Vec<libc::gid_t>> {
    let user_map = UserMap::new(&cfg.get_user_map_file());
    match daemon_client.call_and_wait(&ClientRequest::NssGroups, cfg.get_unix_sock_timeout()) {
        Ok(ClientResponse::NssGroups(groups)) => {
            let gids = groups
                .into_iter()
                .filter(|group| {
                    group
                        .members
                        .iter()
                        .any(|member| initgroups_member_matches(member, account_id, cfg, &user_map))
                })
                .map(|group| group.gid)
                .collect();
            Some(gids)
        }
        Ok(_) | Err(_) => None,
    }
}

unsafe fn append_initgroups_gids(
    gids: impl IntoIterator<Item = libc::gid_t>,
    primary_gid: libc::gid_t,
    start: &mut libc::c_long,
    size: &mut libc::c_long,
    groupsp: &mut *mut libc::gid_t,
    limit: libc::c_long,
    errnop: &mut libc::c_int,
) -> Result<usize, libc::c_int> {
    let mut cur_start = *start;
    let mut cur_size = *size;
    let mut groups = *groupsp;
    if cur_start < 0 || cur_size < 0 || cur_start > cur_size || (cur_size > 0 && groups.is_null()) {
        *errnop = libc::EINVAL;
        return Err(NSS_STATUS_UNAVAIL);
    }

    let mut added = 0;
    for gid in gids {
        // Skip primary GID, glibc already includes it.
        if gid == primary_gid {
            continue;
        }
        // Skip duplicates already in the array.
        let already_present = (0..cur_start).any(|i| *groups.offset(i as isize) == gid);
        if already_present {
            continue;
        }
        // Hard cap reached, stop adding, don't signal an error, like
        // glibc's add_group() does.
        if limit > 0 && cur_start >= limit {
            break;
        }
        // Grow the array if needed.
        if cur_start >= cur_size {
            let new_size = if limit > 0 {
                std::cmp::min(limit, std::cmp::max(16, cur_size.saturating_mul(2)))
            } else {
                std::cmp::max(16, cur_size.saturating_mul(2))
            };
            let alloc_bytes = match usize::try_from(new_size)
                .ok()
                .and_then(|n| n.checked_mul(std::mem::size_of::<libc::gid_t>()))
            {
                Some(b) if b > 0 => b,
                _ => {
                    *errnop = libc::ENOMEM;
                    *start = cur_start;
                    return Err(NSS_STATUS_TRYAGAIN);
                }
            };
            let new_groups =
                libc::realloc(groups as *mut libc::c_void, alloc_bytes) as *mut libc::gid_t;
            if new_groups.is_null() {
                *errnop = libc::ENOMEM;
                *start = cur_start;
                return Err(NSS_STATUS_TRYAGAIN);
            }
            groups = new_groups;
            *groupsp = groups;
            cur_size = new_size;
            *size = cur_size;
        }
        *groups.offset(cur_start as isize) = gid;
        cur_start += 1;
        added += 1;
    }

    *start = cur_start;
    Ok(added)
}

/// Implement the glibc "initgroups_dyn" NSS interface.
///
/// When glibc needs the supplementary groups for a user (e.g. via
/// initgroups()), it prefers calling _nss_MODULE_initgroups_dyn() if
/// the module exports it. Otherwise it falls back to enumerating all
/// groups via getgrent_r(), which can be very slow for Entra ID users
/// who may belong to hundreds of groups.
///
/// This function first sends a targeted "NssInitgroups" request to the
/// daemon. If that path cannot append any supplemental groups, it falls
/// back to the pre-fast-path behavior of enumerating cached NSS groups
/// and selecting the groups that list this user as a member.
///
/// # Safety
///
/// Called by glibc's NSS machinery. All pointer arguments must be valid,
/// aligned, writable, and non-overlapping for the duration of this call.
/// When non-null, `*groupsp` must point to at least `*size` entries in an
/// allocation compatible with `realloc`; the array may be reallocated.
#[no_mangle]
pub unsafe extern "C" fn _nss_himmelblau_initgroups_dyn(
    user: *const libc::c_char,
    primary_gid: libc::gid_t,
    start: *mut libc::c_long,
    size: *mut libc::c_long,
    groupsp: *mut *mut libc::gid_t,
    limit: libc::c_long,
    errnop: *mut libc::c_int,
) -> libc::c_int {
    // Validate all pointer arguments before any dereference.
    if user.is_null() || start.is_null() || size.is_null() || groupsp.is_null() || errnop.is_null()
    {
        return NSS_STATUS_UNAVAIL;
    }

    if should_skip_daemon_call() {
        return NSS_STATUS_UNAVAIL;
    }

    // Keep raw pointer handling at the FFI boundary. The helper receives
    // references so it cannot dereference unchecked state pointers.
    let start = &mut *start;
    let size = &mut *size;
    let groupsp = &mut *groupsp;
    let errnop = &mut *errnop;

    let c_user = match std::ffi::CStr::from_ptr(user).to_str() {
        Ok(s) => s,
        Err(_) => {
            *errnop = libc::EINVAL;
            return NSS_STATUS_UNAVAIL;
        }
    };

    let cfg = match HimmelblauConfig::new(Some(DEFAULT_CONFIG_PATH)) {
        Ok(c) => c,
        Err(_) => return NSS_STATUS_UNAVAIL,
    };

    let user_map = UserMap::new(&cfg.get_user_map_file());
    let account_id = match user_map.get_upn_from_local(c_user) {
        Some(upn) => upn,
        None => match cfg.map_name_to_upn(c_user) {
            Some(upn) => upn,
            None => return NSS_STATUS_NOTFOUND,
        },
    };
    initgroups_for_account(
        &cfg,
        &account_id,
        primary_gid,
        start,
        size,
        groupsp,
        limit,
        errnop,
    )
}

// Keep the daemon protocol path testable without changing global NSS configuration.
#[allow(clippy::too_many_arguments)]
unsafe fn initgroups_for_account(
    cfg: &HimmelblauConfig,
    account_id: &str,
    primary_gid: libc::gid_t,
    start: &mut libc::c_long,
    size: &mut libc::c_long,
    groupsp: &mut *mut libc::gid_t,
    limit: libc::c_long,
    errnop: &mut libc::c_int,
) -> libc::c_int {
    let req = ClientRequest::NssInitgroups(account_id.to_string());

    let mut daemon_client = match DaemonClientBlocking::new(cfg.get_socket_path().as_str()) {
        Ok(dc) => dc,
        Err(_) => return NSS_STATUS_UNAVAIL,
    };

    let (fast_gids, reconnect_for_fallback) =
        match daemon_client.call_and_wait(&req, cfg.get_unix_sock_timeout()) {
            Ok(ClientResponse::NssInitgroups(Some(g))) => (Some(g), false),
            // User not found in himmelblau: let glibc try the next
            // nsswitch source so that local groups are preserved.
            Ok(ClientResponse::NssInitgroups(None)) => return NSS_STATUS_NOTFOUND,
            Ok(_) | Err(_) => (None, true),
        };

    if let Some(gids) = fast_gids {
        match append_initgroups_gids(gids, primary_gid, start, size, groupsp, limit, errnop) {
            Ok(0) => {}
            Ok(_) => return NSS_STATUS_SUCCESS,
            Err(status) => return status,
        }
    }

    if reconnect_for_fallback {
        daemon_client = match DaemonClientBlocking::new(cfg.get_socket_path().as_str()) {
            Ok(dc) => dc,
            Err(_) => return NSS_STATUS_UNAVAIL,
        };
    }
    let fallback_gids = match fallback_initgroups_gids(&mut daemon_client, cfg, account_id) {
        Some(gids) => gids,
        None => return NSS_STATUS_UNAVAIL,
    };

    match append_initgroups_gids(
        fallback_gids,
        primary_gid,
        start,
        size,
        groupsp,
        limit,
        errnop,
    ) {
        Ok(0) => NSS_STATUS_NOTFOUND,
        Ok(_) => NSS_STATUS_SUCCESS,
        Err(status) => status,
    }
}

struct HimmelblauShadow;
libnss_shadow_hooks!(himmelblau, HimmelblauShadow);

impl ShadowHooks for HimmelblauShadow {
    fn get_all_entries() -> Response<Vec<Shadow>> {
        if should_skip_daemon_call() {
            return Response::Unavail;
        }
        let cfg = match HimmelblauConfig::new(Some(DEFAULT_CONFIG_PATH)) {
            Ok(c) => c,
            Err(_) => {
                return Response::Unavail;
            }
        };
        let req = ClientRequest::NssAccounts;

        let nss_cache = try_nss_cache!();

        // Load user map to filter out mapped users (they are handled by local NSS)
        let user_map = UserMap::new(&cfg.get_user_map_file());

        let mut daemon_client = match DaemonClientBlocking::new(cfg.get_socket_path().as_str()) {
            Ok(dc) => dc,
            Err(_) => {
                // Return cached shadow entries if daemon unavailable
                return match nss_cache {
                    Some(ref c) => Response::Success(
                        c.get_users()
                            .into_iter()
                            .filter_map(|nu| {
                                // Skip users whose UPN is mapped to a local user
                                if user_map
                                    .get_local_from_upn(&nu.name.to_lowercase())
                                    .is_some()
                                {
                                    return None;
                                }
                                Some(mapped_shadow_from_nssuser(&nu, &cfg, None))
                            })
                            .collect(),
                    ),
                    None => Response::Success(Vec::new()),
                };
            }
        };

        daemon_client
            .call_and_wait(&req, cfg.get_unix_sock_timeout())
            .map(|r| match r {
                ClientResponse::NssAccounts(l) => l
                    .into_iter()
                    .filter_map(|nu| {
                        // Skip users whose UPN is mapped to a local user
                        if user_map
                            .get_local_from_upn(&nu.name.to_lowercase())
                            .is_some()
                        {
                            return None;
                        }
                        insert_cached_user!(nss_cache, nu);
                        Some(mapped_shadow_from_nssuser(&nu, &cfg, None))
                    })
                    .collect(),
                _ => match nss_cache {
                    Some(ref c) => c
                        .get_users()
                        .into_iter()
                        .filter_map(|nu| {
                            // Skip users whose UPN is mapped to a local user
                            if user_map
                                .get_local_from_upn(&nu.name.to_lowercase())
                                .is_some()
                            {
                                return None;
                            }
                            Some(mapped_shadow_from_nssuser(&nu, &cfg, None))
                        })
                        .collect(),
                    None => Vec::new(),
                },
            })
            .map(Response::Success)
            .unwrap_or_else(|_| match nss_cache {
                Some(ref c) => Response::Success(
                    c.get_users()
                        .into_iter()
                        .filter_map(|nu| {
                            // Skip users whose UPN is mapped to a local user
                            if user_map
                                .get_local_from_upn(&nu.name.to_lowercase())
                                .is_some()
                            {
                                return None;
                            }
                            Some(mapped_shadow_from_nssuser(&nu, &cfg, None))
                        })
                        .collect(),
                ),
                None => Response::Success(Vec::new()),
            })
    }

    fn get_entry_by_name(name: String) -> Response<Shadow> {
        if should_skip_daemon_call() {
            return Response::Unavail;
        }
        let cfg = match HimmelblauConfig::new(Some(DEFAULT_CONFIG_PATH)) {
            Ok(c) => c,
            Err(_) => {
                return Response::Unavail;
            }
        };

        // Handle user mapping just like passwd lookup
        let user_map = UserMap::new(&cfg.get_user_map_file());
        let (upn, local_name) = if let Some(mapped_upn) = user_map.get_upn_from_local(&name) {
            // Local name is mapped to a UPN - look up the UPN
            (mapped_upn, Some(name.clone()))
        } else if let Some(local) = user_map.get_local_from_upn(&name.to_lowercase()) {
            // UPN is mapped to a local name - look up the UPN, return as local name
            (name.to_lowercase(), Some(local))
        } else {
            // No mapping - use standard cn_name_mapping
            match cfg.map_name_to_upn(&name) {
                Some(upn) => (upn, None),
                None => return Response::NotFound,
            }
        };

        let req = ClientRequest::NssAccountByName(upn.clone());

        let nss_cache = try_nss_cache!();

        let mut daemon_client = match DaemonClientBlocking::new(cfg.get_socket_path().as_str()) {
            Ok(dc) => dc,
            Err(_) => {
                // Try cache if daemon unavailable
                return match nss_cache {
                    Some(ref c) => match c.get_user(&Id::Name(upn)) {
                        Some(nu) => {
                            Response::Success(mapped_shadow_from_nssuser(&nu, &cfg, local_name))
                        }
                        None => Response::Unavail,
                    },
                    None => Response::Unavail,
                };
            }
        };

        daemon_client
            .call_and_wait(&req, cfg.get_unix_sock_timeout())
            .map(|r| match r {
                ClientResponse::NssAccount(opt) => opt
                    .map(|nu| {
                        insert_cached_user!(nss_cache, nu);
                        Response::Success(mapped_shadow_from_nssuser(&nu, &cfg, local_name.clone()))
                    })
                    .unwrap_or_else(|| {
                        // Check cache on NotFound
                        match nss_cache {
                            Some(ref c) => match c.get_user(&Id::Name(upn.clone())) {
                                Some(nu) => Response::Success(mapped_shadow_from_nssuser(
                                    &nu,
                                    &cfg,
                                    local_name.clone(),
                                )),
                                None => Response::NotFound,
                            },
                            None => Response::NotFound,
                        }
                    }),
                _ => {
                    // Check cache on unexpected response
                    match nss_cache {
                        Some(ref c) => match c.get_user(&Id::Name(upn.clone())) {
                            Some(nu) => Response::Success(mapped_shadow_from_nssuser(
                                &nu,
                                &cfg,
                                local_name.clone(),
                            )),
                            None => Response::NotFound,
                        },
                        None => Response::NotFound,
                    }
                }
            })
            .unwrap_or_else(|_| {
                // Check cache on error
                match nss_cache {
                    Some(ref c) => match c.get_user(&Id::Name(upn)) {
                        Some(nu) => {
                            Response::Success(mapped_shadow_from_nssuser(&nu, &cfg, local_name))
                        }
                        None => Response::NotFound,
                    },
                    None => Response::NotFound,
                }
            })
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)] // Unexpected errors should fail these tests immediately.
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn blocked_nss_hooks_do_not_contact_daemon() {
        use crate::recursion_guard::_nss_himmelblau_block;

        assert_eq!(_nss_himmelblau_block(true), 1);
        assert!(should_skip_daemon_call());
        assert!(matches!(
            HimmelblauPasswd::get_all_entries(),
            Response::Unavail
        ));
        assert!(matches!(
            HimmelblauPasswd::get_entry_by_uid(1000),
            Response::Unavail
        ));
        assert!(matches!(
            HimmelblauPasswd::get_entry_by_name("mapped".into()),
            Response::Unavail
        ));
        assert!(matches!(
            HimmelblauGroup::get_all_entries(),
            Response::Unavail
        ));
        assert!(matches!(
            HimmelblauGroup::get_entry_by_gid(1000),
            Response::Unavail
        ));
        assert!(matches!(
            HimmelblauGroup::get_entry_by_name("mapped".into()),
            Response::Unavail
        ));
        assert!(matches!(
            HimmelblauShadow::get_all_entries(),
            Response::Unavail
        ));
        assert!(matches!(
            HimmelblauShadow::get_entry_by_name("mapped".into()),
            Response::Unavail
        ));
        let (mut start, mut size, mut error) = (0, 0, 0);
        let mut groups = std::ptr::null_mut();
        assert_eq!(
            unsafe {
                _nss_himmelblau_initgroups_dyn(
                    c"mapped".as_ptr(),
                    1000,
                    &mut start,
                    &mut size,
                    &mut groups,
                    0,
                    &mut error,
                )
            },
            NSS_STATUS_UNAVAIL
        );
        assert_eq!(_nss_himmelblau_block(false), 0);
    }

    unsafe fn collect_groups(groups: *mut libc::gid_t, len: libc::c_long) -> Vec<libc::gid_t> {
        (0..len).map(|idx| *groups.offset(idx as isize)).collect()
    }

    fn create_temp_config(contents: &str) -> Result<String, String> {
        let file_path = format!(
            "/tmp/himmelblau_nss_test_config_{}.ini",
            uuid::Uuid::new_v4()
        );
        fs::write(&file_path, contents)
            .map_err(|e| format!("Failed to write temporary config file: {e}"))?;
        Ok(file_path)
    }

    fn test_config() -> Result<HimmelblauConfig, String> {
        let config_data = r#"
            [global]
            domains = contoso.com,fabrikam.com
            cn_name_mapping = true
        "#;

        let temp_file = create_temp_config(config_data)?;
        let config = HimmelblauConfig::new(Some(&temp_file))
            .map_err(|e| format!("Failed to create test config: {e}"));
        fs::remove_file(&temp_file).ok();
        config
    }

    fn test_nss_user(name: &str) -> NssUser {
        NssUser {
            name: name.to_string(),
            uid: 1000,
            gid: 1000,
            gecos: "Test User".to_string(),
            homedir: "/home/test".to_string(),
            shell: "/bin/bash".to_string(),
            cacheable: true,
        }
    }

    #[allow(clippy::unwrap_used, clippy::panic)]
    fn run_initgroups_daemon_case(
        fast: Option<Vec<u32>>,
        conflicting_map: bool,
        fallback_ok: bool,
        expected_status: i32,
        expected_gids: &[u32],
    ) {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixListener;
        use std::time::Duration;
        let socket_path = format!("/tmp/himmelblau-nss-{}.sock", uuid::Uuid::new_v4());
        let listener = UnixListener::bind(&socket_path).unwrap();
        let user_map_path = create_temp_config(if conflicting_map {
            "alice:bob@contoso.com\n"
        } else {
            ""
        })
        .unwrap();
        let config_path = create_temp_config(&format!("[global]\ndomains = contoso.com\ncn_name_mapping = true\nuser_map_file = {}\nsocket_path = {}\nunix_sock_timeout = 2\n", user_map_path, socket_path)).unwrap();
        let account_id = if conflicting_map {
            "bob@contoso.com"
        } else {
            "alice@contoso.com"
        };
        let cfg = HimmelblauConfig::new(Some(&config_path)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let server = std::thread::spawn(move || {
            let accept = || {
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            assert!(
                                std::time::Instant::now() < deadline,
                                "daemon connection timed out"
                            );
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(e) => panic!("mock daemon accept failed: {e}"),
                    }
                }
            };
            let mut stream = accept();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut buffer = [0; 1024];
            let count = stream.read(&mut buffer).unwrap();
            assert!(matches!(
                serde_json::from_slice::<ClientRequest>(&buffer[..count]).unwrap(),
                ClientRequest::NssInitgroups(ref requested) if requested == account_id
            ));
            if let Some(gids) = fast {
                stream
                    .write_all(
                        &serde_json::to_vec(&ClientResponse::NssInitgroups(Some(gids))).unwrap(),
                    )
                    .unwrap();
            } else {
                // A malformed response invalidates this connection. The fallback
                // must reconnect rather than trying to reuse a desynchronized stream.
                stream.write_all(b"invalid JSON").unwrap();
                drop(stream);
                stream = accept();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
            }
            let count = stream.read(&mut buffer).unwrap();
            assert!(matches!(
                serde_json::from_slice::<ClientRequest>(&buffer[..count]).unwrap(),
                ClientRequest::NssGroups
            ));
            let response = if fallback_ok {
                ClientResponse::NssGroups(vec![
                    NssGroup {
                        name: "primary".into(),
                        gid: 1000,
                        members: vec!["alice@contoso.com".into()],
                    },
                    NssGroup {
                        name: "project".into(),
                        gid: 2000,
                        members: vec!["alice@contoso.com".into()],
                    },
                    NssGroup {
                        name: "other".into(),
                        gid: 3000,
                        members: vec!["bob@contoso.com".into()],
                    },
                ])
            } else {
                ClientResponse::NssInitgroups(None)
            };
            stream
                .write_all(&serde_json::to_vec(&response).unwrap())
                .unwrap();
        });
        let mut start = 0;
        let mut size = 0;
        let mut groups = std::ptr::null_mut();
        let mut errno = 0;
        unsafe {
            let status = initgroups_for_account(
                &cfg,
                account_id,
                1000,
                &mut start,
                &mut size,
                &mut groups,
                0,
                &mut errno,
            );
            assert_eq!(status, expected_status);
            assert_eq!(collect_groups(groups, start), expected_gids);
            libc::free(groups.cast());
        }
        server.join().unwrap();
        fs::remove_file(socket_path).unwrap();
        fs::remove_file(config_path).unwrap();
        fs::remove_file(user_map_path).unwrap();
    }

    #[test]
    fn initgroups_conflicting_alias_does_not_grant_other_users_groups() {
        for fast in [Some(vec![]), Some(vec![1000]), None] {
            run_initgroups_daemon_case(fast, true, true, NSS_STATUS_SUCCESS, &[3000]);
        }
    }

    #[test]
    fn initgroups_empty_fast_response_uses_fallback() {
        run_initgroups_daemon_case(Some(vec![]), false, true, NSS_STATUS_SUCCESS, &[2000]);
    }

    #[test]
    fn initgroups_primary_only_fast_response_uses_fallback() {
        run_initgroups_daemon_case(Some(vec![1000]), false, true, NSS_STATUS_SUCCESS, &[2000]);
    }

    #[test]
    fn initgroups_protocol_error_reconnects_before_fallback() {
        run_initgroups_daemon_case(None, false, true, NSS_STATUS_SUCCESS, &[2000]);
    }

    #[test]
    fn initgroups_failed_fallback_is_unavailable() {
        run_initgroups_daemon_case(Some(vec![]), false, false, NSS_STATUS_UNAVAIL, &[]);
    }

    #[test]
    fn initgroups_member_matching_requires_same_canonical_identity() -> Result<(), String> {
        let cfg = test_config()?;
        let path = create_temp_config("alice:bob@contoso.com\n")?;
        let user_map = UserMap::new(&path);
        fs::remove_file(path).ok();
        assert!(!initgroups_member_matches(
            "alice@contoso.com",
            "bob@contoso.com",
            &cfg,
            &user_map
        ));
        assert!(initgroups_member_matches(
            "bob@contoso.com",
            "bob@contoso.com",
            &cfg,
            &user_map
        ));
        assert!(initgroups_member_matches(
            "alice",
            "bob@contoso.com",
            &cfg,
            &user_map
        ));
        assert!(!initgroups_member_matches(
            "alice",
            "alice@contoso.com",
            &cfg,
            &user_map
        ));
        assert!(initgroups_member_matches(
            "ALICE@contoso.com",
            "alice@contoso.com",
            &cfg,
            &user_map
        ));
        assert!(!initgroups_member_matches(
            "alice@fabrikam.com",
            "alice@contoso.com",
            &cfg,
            &user_map
        ));
        assert!(initgroups_member_matches(
            "carol",
            "carol@contoso.com",
            &cfg,
            &user_map
        ));
        Ok(())
    }

    #[test]
    fn initgroups_member_matching_normalizes_entra_upns() -> Result<(), String> {
        let mut cfg = test_config()?;
        let path = create_temp_config("JorgLocal:JÖRG@CONTOSO.COM\n")?;
        let user_map = UserMap::new(&path);
        fs::remove_file(path).ok();

        for (member, account_id, expected) in [
            ("JÖRG@CONTOSO.COM", "jörg@contoso.com", true),
            ("jörg@contoso.com", "JÖRG@CONTOSO.COM", true),
            ("JorgLocal", "JÖRG@contoso.com", true),
            ("JÖRG", "jörg@contoso.com", true),
            ("JÖRG@fabrikam.com", "jörg@contoso.com", false),
            ("JÖRG@contoso.com", "alice@contoso.com", false),
            ("straße@contoso.com", "strasse@contoso.com", false),
        ] {
            assert_eq!(
                initgroups_member_matches(member, account_id, &cfg, &user_map),
                expected,
                "member {member}, account {account_id}"
            );
        }

        cfg.set("global", "cn_name_mapping", "false");
        assert!(!initgroups_member_matches("JÖRG", "jörg", &cfg, &user_map));
        Ok(())
    }

    #[test]
    fn initgroups_member_matching_preserves_local_alias_case() -> Result<(), String> {
        let cfg = test_config()?;
        let path = create_temp_config("JÖRG:alice@contoso.com\njörg:bob@contoso.com\n")?;
        let user_map = UserMap::new(&path);
        fs::remove_file(path).ok();

        for (member, account_id, expected) in [
            ("JÖRG", "alice@contoso.com", true),
            ("jörg", "bob@contoso.com", true),
            ("JÖRG", "bob@contoso.com", false),
            ("jörg", "alice@contoso.com", false),
            ("JÖRG@contoso.com", "alice@contoso.com", false),
            ("jörg@contoso.com", "bob@contoso.com", false),
        ] {
            assert_eq!(
                initgroups_member_matches(member, account_id, &cfg, &user_map),
                expected,
                "member {member}, account {account_id}"
            );
        }
        Ok(())
    }

    #[test]
    fn initgroups_member_matching_does_not_broaden_oidc_identity() -> Result<(), String> {
        let mut cfg = test_config()?;
        cfg.set("global", "oidc_issuer_url", "https://example.okta.com");
        let path = create_temp_config("JorgLocal:JÖRG@contoso.com\n")?;
        let user_map = UserMap::new(&path);
        fs::remove_file(path).ok();

        for (member, account_id, expected) in [
            ("JÖRG@contoso.com", "jörg@contoso.com", false),
            ("JorgLocal", "JÖRG@contoso.com", false),
            ("JorgLocal", "jörg@contoso.com", true),
            ("JÖRG@CONTOSO.COM", "JÖRG@contoso.com", true),
            ("ALICE@contoso.com", "alice@contoso.com", true),
        ] {
            assert_eq!(
                initgroups_member_matches(member, account_id, &cfg, &user_map),
                expected,
                "member {member}, account {account_id}"
            );
        }
        Ok(())
    }

    #[test]
    fn append_initgroups_gids_skips_primary_and_duplicates() {
        unsafe {
            let mut err = 0;
            let mut start: libc::c_long = 1;
            let mut size: libc::c_long = 2;
            let groups =
                libc::calloc(size as usize, std::mem::size_of::<libc::gid_t>()) as *mut libc::gid_t;
            assert!(!groups.is_null());
            *groups = 1000;
            let mut groupsp = groups;

            let added = append_initgroups_gids(
                vec![1000, 2000, 2000, 3000],
                1000,
                &mut start,
                &mut size,
                &mut groupsp,
                0,
                &mut err,
            )
            .expect("append should succeed");

            assert_eq!(added, 2);
            assert_eq!(start, 3);
            assert!(size >= 3);
            assert_eq!(collect_groups(groupsp, start), vec![1000, 2000, 3000]);
            libc::free(groupsp as *mut libc::c_void);
        }
    }

    #[test]
    fn append_initgroups_gids_reports_zero_added() {
        unsafe {
            let mut err = 0;
            let mut start: libc::c_long = 1;
            let mut size: libc::c_long = 1;
            let groups =
                libc::calloc(size as usize, std::mem::size_of::<libc::gid_t>()) as *mut libc::gid_t;
            assert!(!groups.is_null());
            *groups = 1000;
            let mut groupsp = groups;

            let added = append_initgroups_gids(
                vec![1000],
                1000,
                &mut start,
                &mut size,
                &mut groupsp,
                0,
                &mut err,
            )
            .expect("append should succeed");

            assert_eq!(added, 0);
            assert_eq!(start, 1);
            assert_eq!(size, 1);
            assert_eq!(collect_groups(groupsp, start), vec![1000]);
            libc::free(groupsp as *mut libc::c_void);
        }
    }

    #[test]
    fn append_initgroups_gids_respects_limit() {
        unsafe {
            let mut err = 0;
            let mut start: libc::c_long = 0;
            let mut size: libc::c_long = 0;
            let mut groupsp: *mut libc::gid_t = std::ptr::null_mut();

            let added = append_initgroups_gids(
                vec![2000, 3000],
                1000,
                &mut start,
                &mut size,
                &mut groupsp,
                1,
                &mut err,
            )
            .expect("append should succeed");

            assert_eq!(added, 1);
            assert_eq!(start, 1);
            assert_eq!(size, 1);
            assert_eq!(collect_groups(groupsp, start), vec![2000]);
            libc::free(groupsp as *mut libc::c_void);
        }
    }

    #[test]
    fn initgroups_dyn_rejects_null_groups_pointer() {
        let user = std::ffi::CString::new("alice").expect("valid user name");
        let mut start: libc::c_long = 0;
        let mut size: libc::c_long = 0;
        let mut err = 0;

        let status = unsafe {
            _nss_himmelblau_initgroups_dyn(
                user.as_ptr(),
                1000,
                &mut start,
                &mut size,
                std::ptr::null_mut(),
                0,
                &mut err,
            )
        };

        assert_eq!(status, NSS_STATUS_UNAVAIL);
    }

    #[test]
    fn mapped_shadow_uses_local_name_override() -> Result<(), String> {
        let cfg = test_config()?;
        let nu = test_nss_user("alice@contoso.com");

        let shadow = mapped_shadow_from_nssuser(&nu, &cfg, Some("alice-local".to_string()));

        assert_eq!(shadow.name, "alice-local");
        assert_eq!(shadow.passwd, "x");
        assert_eq!(shadow.last_change, -1);
        Ok(())
    }

    #[test]
    fn mapped_shadow_uses_config_name_mapping_without_override() -> Result<(), String> {
        let cfg = test_config()?;
        let nu = test_nss_user("alice@contoso.com");

        let shadow = mapped_shadow_from_nssuser(&nu, &cfg, None);

        assert_eq!(shadow.name, "alice");
        assert_eq!(shadow.passwd, "x");
        Ok(())
    }

    #[test]
    fn blocks_short_group_name_collision() -> Result<(), String> {
        let cfg = test_config()?;
        let groups = b"root:x:0:\nsudo:x:27:\nwheel:x:10:\n";

        assert!(is_group_name_in_groups(
            &cfg.map_upn_to_name("sudo"),
            groups
        ));
        Ok(())
    }

    #[test]
    fn blocks_primary_domain_upn_group_collision() -> Result<(), String> {
        let cfg = test_config()?;
        let groups = b"root:x:0:\nsudo:x:27:\nwheel:x:10:\n";

        assert!(is_group_name_in_groups(
            &cfg.map_upn_to_name("sudo@contoso.com"),
            groups
        ));
        Ok(())
    }

    #[test]
    fn allows_non_primary_domain_upn_lookup() -> Result<(), String> {
        let cfg = test_config()?;
        let groups = b"root:x:0:\nsudo:x:27:\nwheel:x:10:\n";

        assert!(!is_group_name_in_groups(
            &cfg.map_upn_to_name("sudo@fabrikam.com"),
            groups
        ));
        Ok(())
    }

    #[test]
    fn allows_non_colliding_group_name() -> Result<(), String> {
        let cfg = test_config()?;
        let groups = b"root:x:0:\nsudo:x:27:\nwheel:x:10:\n";

        assert!(!is_group_name_in_groups(
            &cfg.map_upn_to_name("engineering"),
            groups
        ));
        Ok(())
    }
}
