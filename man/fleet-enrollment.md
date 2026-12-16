# Pre-enroll a Linux device in Microsoft Entra ID

Use `aad-tool enroll-device` as root before the employee signs in. The
Himmelblau package must already have initialized its database and HSM machine
key. This can happen when the installed daemon first starts. No Entra user
needs to sign in during initialization.

Set the tenant's domain and device join mode in the Himmelblau configuration.

```ini
[global]
domain = contoso.com
join_type = join
```

Keep the daemon and its client, task, and broker activation sockets stopped
throughout provisioning, including when using a supervisor other than
systemd. Use one enrollment command per machine at a time. On a
socket-activated systemd installation, stop the daemon and all three sockets.

```sh
sudo systemctl stop himmelblaud.service himmelblaud.socket himmelblaud-tasks.socket himmelblaud-broker.socket
```

Redirect a protected secret into the command. It reads only the first line
and accepts up to 4096 password bytes. Supply the full UPN of a delegated
work or school account whose tenant policy permits unattended password
enrollment. The command reports an error if Entra requires MFA.

```sh
sudo sh -c 'aad-tool enroll-device --name provisioning@contoso.com --password-stdin < /run/secrets/entra-enrollment-password'
```

The command stores the device material for Himmelblau to use. It does not
create a service-user login session, local account, cached user token, or
Hello credentials. Entra records the device through the delegated enrollment
account. Employee login access follows the host's existing PAM policy.

A repeated command returns the same device ID when the existing enrollment
is complete. If the command reports incomplete local state, check the device
record in the Entra admin center and reconcile local enrollment before
retrying.

Start `himmelblaud` after enrollment so that it loads the new device keys and
configuration. A configuration reload does not refresh the active provider.

```sh
sudo systemctl start himmelblaud.service
```

Verify the device ID in the Entra admin center. The employee can then sign
in normally with the installed PAM and NSS modules. That sign-in handles the
user's broker session and the existing Intune lifecycle when configured.

## Bulk enrollment

Alternatively, supply an existing bulk primary refresh token (BPRT) from WCD,
AADInternals, or a protected provisioning secret store. Use the tenant UUID,
package UUID, and UTC expiration date recorded by that trusted system:

```sh
sudo sh -c 'aad-tool enroll-device --bprt-stdin --tenant-id <tenant-uuid> --package-id <package-uuid> --package-expires YYYY-MM-DD < /run/secrets/entra-bprt'
```

Bulk mode replaces `--name` and `--password-stdin`; it does not require the
service account password on each host. Input is one line, at most 65536 bytes.
The package must be unexpired and belong to the configured tenant. The command
imports it without creating or replacing a package user, and stores only the
new host's device identity and HSM-protected keys. The BPRT remains transient
and is cleared from memory when enrollment finishes. Remove the provisioning
secret from the host afterward. Each fresh host receives its own device identity;
a repeated command on an enrolled host returns its existing device ID.

The same initialization, stopped-daemon, and restart requirements above apply.
Bulk enrollment joins Entra ID; employee sign-in handles the broker session and
Intune lifecycle as described above.
