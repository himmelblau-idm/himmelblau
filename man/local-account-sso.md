# Entra SSO with existing local Linux accounts

`login_integration = disabled` opts the Himmelblau PAM and NSS modules out of
Linux login. The daemon, CLI authentication and user broker remain available.
The default is `integrated`; existing deployments keep their current behavior.
This reuses the explicit local-user mapping introduced for
[upstream issue #738](https://github.com/himmelblau-idm/himmelblau/issues/738),
without requiring Entra authentication for that user's OS login.

## Fresh installation on a test machine

Use a separate test VM for these steps, not the package build host. Arrange
console access and a local recovery account before testing authentication.

Before installing, set the following in `/etc/himmelblau/himmelblau.conf`:

```ini
[global]
domain = contoso.com
login_integration = disabled
join_type = join
user_map_file = /etc/himmelblau/user-map
local_groups =
allow_console_password_only = false
```

Create `/etc/himmelblau/user-map`, owned and writable only by root and readable
by the mapped local user (for example, `root:root` with mode `0644`):

```text
localuser:user@contoso.com
```

The local account must already exist. Check its UID, GID, home and shell with
`getent passwd localuser`. Map only the intended local account to the Entra
user who will authenticate. Mapping an identity does not grant a PRT, replace
MFA or transfer another user's tokens.

Install the daemon (`himmelblau`, which includes `aad-tool`), broker and
appropriate SSO client packages, **without** `pam-himmelblau`, `nss-himmelblau`
or the optional SSH configuration package. Disable package-manager weak
dependencies/recommendations and inspect the transaction before accepting it.
For example, when using configured Debian/Ubuntu repositories:

```sh
sudo apt-get --no-install-recommends install himmelblau himmelblau-broker himmelblau-sso himmelblau-sso-policies
```

For an RPM distribution, use its corresponding package selection and disable
weak dependency installation (for example `dnf --setopt=install_weak_deps=False`).
These are fresh-install instructions; they do not remove packages or undo
configuration left by an existing deployment. Review the selected distribution's
package scripts and dependencies before testing.

**The configuration option is not an installer switch.** Installing or upgrading
the PAM/NSS packages can still run their integration scripts. This change does
not alter those scripts or authselect profile generation. Do not install them
for this workflow, and do not use this option as an automatic migration tool.

## Explicit sign-in and SSO

Start the daemon according to the installed package's normal service workflow.
In the mapped local user's session, run without `sudo`:

```sh
aad-tool join
```

The command selects the Entra account from the local mapping. Add
`--name user@contoso.com` to require a specific mapping before signing in.
Complete the configured online Entra authentication and any Hello setup prompts.
With `enable_experimental_mfa = false`, follow the displayed device authorization
instructions in a browser (DAG). To use a security key directly from the CLI,
enable `enable_experimental_mfa` and `enable_passwordless_security_key`. The key
must be accessible to the machine running `aad-tool`, and the tenant must permit
the selected authentication method. The existing flow handles device enrollment
when needed under tenant policy.

The command reports local device enrollment and the presence of a cached
Primary Refresh Token (PRT) separately. Verify the join type and owner in the
Entra admin center. Device compliance is evaluated separately by tenant policy.

Use the existing supported browser extension/native host and per-user broker
for SSO. After a restart or credential expiry, the broker may require an
interactive PIN/sign-in; automatic unlock with the local password is not added.
Headless users can use CLI authentication, but a particular client may still
require a graphical prompt or a user session bus. A PRT is not an application
access token or a password to copy into mutt or another arbitrary client.

`aad-tool configure-pam`, including dry runs and `--try-unseal`, refuses to run
while this mode is disabled. Existing PAM entries return `PAM_IGNORE`; NSS
account, group, shadow and supplementary-group lookups return no Himmelblau
entries, including entries in its caches. This does not repair a PAM stack whose
control expressions do not permit `PAM_IGNORE` to fall through.

This mode adds no new logout, token-revocation or leave command. Follow the
existing broker/account lifecycle. `aad-tool cache-clear --full` is a destructive,
machine-wide cache wipe/unjoin, not a per-user logout; do not use it as one.

## NixOS

Configure `services.himmelblau.settings.login_integration = "disabled"` through
the NixOS module. It omits that module's PAM rules and NSS registrations while
retaining the daemon and broker. This also suppresses its optional `tryUnsealFlag`
hook. Configure the setting declaratively, not solely through an external
drop-in that the Nix evaluator cannot inspect. Other modules/admin-defined
PAM/NSS rules remain their owners' responsibility.

## Verification and rollback

On a test VM, compare `/etc/passwd`, `/etc/group`, `/etc/nsswitch.conf`, PAM
configuration, local UID/GID and login behavior before and after installation.
Confirm local login/sudo work without the network or daemon. Run `aad-tool join`
as the mapped user and verify the device and owner in the Entra admin center.
Use the mapped user's browser profile to verify SSO and exercise a broker-backed
application's access-token flow. Verify that a different local user cannot join
as that Entra identity or use its broker credentials. Also test expiry/restart
and an invalid PIN.

Before enabling `integrated` on a broker-only host, plan and explicitly install
the distribution's login integration packages/configuration. Changing the
setting alone does not write a PAM stack. Likewise, restore a known-good local
login stack before disabling integration on an existing Entra-login host.
