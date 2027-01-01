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

### Request a package from Linux

On an administrator workstation, request a reusable BPRT with `aad-tool`.
This command needs no root privileges, local Himmelblau configuration, database,
TPM, or running daemon. Only the public Microsoft Entra cloud is supported.
The protocol uses Microsoft's private WCD endpoints; validate it in your test
tenant before deploying it.

Use a cloud work or school account authorized to create bulk tokens. Microsoft's
[bulk enrollment requirements](https://learn.microsoft.com/en-us/intune/device-enrollment/windows/create-bulk-package)
list tenant-wide Cloud Device Administrator, Intune Administrator, or Password
Administrator roles, the Microsoft.Azure.SyncFabric service principal
(`00000014-0000-0000-c000-000000000000`), and tenant enrollment prerequisites.
Device-join permissions, application consent, Conditional Access, and MFA policy
still apply. Issuance creates a `package_<uuid>` user in Entra; Linux enrollment
does not attempt bulk Intune enrollment.

Choose an expiration 1–90 days after today's UTC date. Replace `YYYY-MM-DD` in
the example with that date. Clients stop using the package at midnight UTC
at the **start** of its expiration date.

```sh
aad-tool create-bulk-enrollment \
  --tenant-id <tenant-uuid> \
  --name provisioning@contoso.com \
  --display-name "Linux deployment" \
  --expires YYYY-MM-DD \
  --output ./linux-deployment
```

Open the displayed URL in a browser, enter the device code, and finish Entra
sign-in there. The optional `--name` checks that you used the expected account.
Authentication has a 15-minute deadline and package issuance has a 120-second
deadline.

The output directory must not exist. If authentication fails before issuance,
the directory may be empty; remove that empty directory with `rmdir` before
retrying. It is created with mode `0700` and contains
two files with mode `0600`: `bprt` (the one-line secret) and `metadata.json`
(version, state, tenant UUID, package UUID, display name, and UTC expiration).
Keep these in protected deployment storage. Distribute them only to the hosts
being provisioned, without embedding the secret or machine keys in a golden image.

The package UUID and pending metadata are retained before the issuance request.
Metadata changes to `ready` only after the BPRT is durably written. A timeout,
cancellation, or export failure can leave the package user created in Entra.
Retain the directory and printed package UUID, inspect `package_<uuid>` in the
tenant, and reconcile or revoke it before requesting another package. The command
does not retry creation, replace packages, or overwrite output directories.
Deleting the associated package user revokes the provisioning package.

If Entra returns AADSTS240004 after browser sign-in, its bulk token service
could not obtain an authorization code. Check any additional AADSTS code
reported by `aad-tool`. Search the Entra sign-in logs by correlation ID when
available, or by request time and operator account. Inspect the failure reason,
authentication details, and Conditional Access results. Add `--debug` to show
the full Entra error details available to the command. These may include
account and tenant identifiers.

If the nested error is AADSTS135010, check **Authentication Details** on the
operator's successful interactive sign-in. If it shows **Previously satisfied**
or passwordless authentication, retry with a new code in a private browser
window. Select **Password** if your tenant permits it and complete any MFA
challenge. A fresh password sign-in with Microsoft Authenticator MFA resolved
this error in a live test tenant.

### Enroll each host

Apply the initialization and stopped-daemon requirements above to each host.
Use independently initialized machine keys on each machine. After securely
copying both files to the host, enroll it with:

```sh
sudo sh -c 'aad-tool enroll-device --bprt-stdin --package-metadata ./linux-deployment/metadata.json < ./linux-deployment/bprt'
```

Only version 1 metadata with state `ready` is accepted. `--package-metadata`
replaces `--tenant-id`, `--package-id`, and `--package-expires`; it conflicts
with those arguments. The existing explicit-argument workflow remains supported.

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

### Validate the workflow

In a test tenant, request a package using device-code sign-in. Enroll two fresh
hosts with the same package. Verify that Entra lists distinct device IDs and
reports Linux as the OS for each. A returned device ID alone only confirms that
Entra issued device credentials. Repeat enrollment on one host and confirm the
same ID is returned. Start each daemon,
then verify normal employee sign-in uses the existing device identity. Test a
denied browser sign-in, expired package, and mismatched tenant. Token
rejection tests need an unenrolled host: an already enrolled host returns its
existing device ID before reading the BPRT. Remove the provisioning secrets from
each host after use and retire the package when testing finishes. Automated
fixtures do not constitute live tenant validation of Microsoft's endpoints.
