# Entra SSO with a local Linux account

Keep your existing Linux account and use the Himmelblau broker for Entra SSO.

## Debian, Ubuntu, and RPM setup

On a fresh Debian or Ubuntu installation, install the daemon, broker, and any
browser integration you need. Omit the PAM and NSS packages and disable package
recommendations so their installation scripts leave the system login setup alone.

Install `tpm2-tools` and `jq` before the Himmelblau packages. On supported TPM
systems, initialization uses `tpm2-tools` to provision the storage root key
when needed. The policy installer uses `jq` to merge SSO settings into existing
Firefox and Thunderbird policy files.

```sh
sudo apt-get --no-install-recommends install tpm2-tools jq
sudo apt-get --no-install-recommends install himmelblau himmelblau-broker himmelblau-sso himmelblau-sso-policies
```

On RPM distributions, install `jq` and the TPM tools package first
(`tpm2-tools`, or `tpm2.0-tools` on openSUSE and SLE). Then install the
equivalent Himmelblau packages without weak dependencies.

Configure `/etc/himmelblau/himmelblau.conf` for your tenant:

```ini
[global]
domain = example.com
join_type = join
login_integration = disabled
user_map_file = /etc/himmelblau/user-map
```

In `/etc/himmelblau/user-map`, map the existing local username to its canonical
Entra user principal name. Keep the map writable only by root.

```text
localuser:user@example.com
```

Start or restart `himmelblaud` using the distribution's service manager. From
the mapped local user's session, run:

```sh
aad-tool join --name user@example.com
```

`join` is an alias for `auth-test` and uses the same options and configured
interactive authentication. Complete the prompts with the mapped Entra
account. The normal sign-in flow enrolls the device when needed and tenant
policy permits it. Use the browser SSO extension or an application that supports
the Himmelblau broker from the same local session. Check the Entra admin center
for device enrollment and ownership.

`login_integration` defaults to `integrated`. In `disabled` mode, installed
Himmelblau PAM hooks return `PAM_IGNORE` and NSS returns no Himmelblau entries.
Review any existing PAM rules, NSS entries, or package hooks before switching
modes. They are managed by the distribution or administrator.
