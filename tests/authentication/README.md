# Authentication smoke tests

`package-smoke.yml` builds the PR's normal packages once per distribution for
PRs targeting `main`, `stable-2.x`, `stable-3.x`, or `stable-4.x`. It installs the daemon,
NSS and PAM modules, session broker and `linux-entra-sso` in a disposable systemd
container on Ubuntu 26.04 and Fedora 44. No Microsoft account, tenant, TAP, CI
secret, developer Cargo feature or authentication bypass is needed.

The same five candidate packages first run through the basic service/NSS probe,
then normal and fallback authentication in separate fresh guests. The basic
probe retains external networking for its live, unauthenticated NSS lookup;
authentication guests disconnect external networking before fixture setup.

Run the orchestration checks with Python 3:

```sh
python3 .github/scripts/test_package_smoke.py
```

Run the installed-stack tests on a Linux host with Docker, rootful Podman and
cgroup v2, from a clean checkout:

```sh
python3 .github/scripts/package_smoke.py build ubuntu26.04 --authentication
sudo python3 .github/scripts/package_smoke.py smoke ubuntu26.04 --authentication
```

Use `fedora44` for the RPM target. As with package smoke tests, building packages
can take several hours; use a fresh checkout per target. Artifacts go in
`smoke-artifacts/`, diagnostics in `smoke-diagnostics/`. Do not run guest scripts
directly on your workstation: they change system configuration inside the guest.

## What runs

The guest calls Linux-PAM through `libpam`, with a dedicated service that requires
the installed `pam_himmelblau.so` for both authentication and account management.
Its conversation callback supplies only the expected TAP/PIN prompts. A changed
or unexpected flow fails the test. This exercises the real PAM module, not just
`aad-tool auth-test`'s daemon protocol.

For negative authentication cases, the PAM module offers another attempt. The
test observes the denial and then cancels that next prompt; the resulting PAM
conversation-error diagnostic is expected for those cases.

The following behaviors are checked:

- A wrong TAP fails before device enrollment.
- A correct TAP obtains enrollment tokens, registers a device using its real CSR
  and transport public key, and provisions a registered Hello key.
- PIN setup rejects a short PIN and a mismatched confirmation before accepting
  the valid PIN; registration happens only once.
- A deliberate rejection of cached PRT reuse immediately after PIN enrollment
  exercises the Hello fallback: the fixture verifies the Hello assertion with
  the public key that Himmelblau actually registered.
- The user's passwd entry and authenticated group become available through NSS.
- A process running under the resolved user's UID starts a real session D-Bus
  and broker, then exchanges length-prefixed native messages with the installed
  `linux-entra-sso` host. It requests an access token and both proactive and
  nonce-bound PRT cookies. The fixture checks cookie HMACs and nonce contents.
- A different account cannot request a token through the native host or directly
  through the daemon's broker socket under that user's UID. A same-account
  control succeeds; mismatched top-level and nested account usernames are denied.
- Wrong PINs fail locally without contacting the fixture; correct PINs succeed
  without registering another Hello key.
- Following both daemon restart and a full service stop/start (which drops the
  systemd FD store), PIN authentication restores access to SSO without another
  TAP, device join or Hello key registration.
- Token service rejection is surfaced as an error, with no token returned.
- With `blaud.service` stopped and the daemon restarted, wrong PINs still fail
  and the enrolled PIN still permits offline authentication.

## Fixture boundary

Mittelblau's Entra-compatible server implementation, consumed by the CI-only `tests/blaud` executable,
implements the paths and data shapes used by the locked
libhimmelblau dependency: federation discovery, the HTML `$Config` bootstrap,
`GetCredentialType` advertising TAP, TAP form submission and authorization-code
exchange, registration discovery, device and Hello key registration, nonce
challenges, device-signed PRT issuance, legacy authorization-code exchanges,
PRT v3 access-token exchange, and minimal Graph user/group responses.

The `blaud` crate is an independent workspace: it is never included in normal
Himmelblau builds or packages. Authentication smoke builds it explicitly from a
locked crates.io release of Mittelblau 0.1.0 and starts `blaud.service` inside the guest.

The device certificate is issued for the submitted CSR. PRT session keys are
encrypted for the submitted transport key using RSA-OAEP/A256GCM; device and
Hello signatures are verified. PRT request/cookie HMACs use the MS-OAPXBC
SP800-108 derivation. PRT v3 responses use authenticated `dir/A256GCM` encryption.
Kanidm's `compact_jwt` implements JWT signatures and JWE encryption;
`crypto-glue` supplies key generation and MS-OAPXBC key derivation. The server currently
implements a small Entra protocol subset; remaining behavior is TODO. The
`test-support` feature supplies the fixture data and observation/fault endpoints
used by `blaud`, while the normal server API is enabled by default.
Only TAP bootstraps a user; password, device-code, Authenticator, FIDO, federation,
Intune policy and hardware TPM behavior are outside this test's scope. The native
host protocol is covered; launching a browser extension is not.

After dependency/package installation, the orchestrator disconnects the guest
from its network. The setup script refuses to run outside Podman or with an IPv4/IPv6
default route. The normal Entra hostnames resolve to loopback inside this guest
only, using a freshly generated CA installed in its normal trust store. Production
endpoint selection and TLS validation stay enabled. No CA or hostname overrides
are installed on the host.

The fixture's `/__control`, `/__events` and `/__cookie` endpoints are test-only,
inside that disconnected guest. Unsupported wire requests fail, and the guest
asserts that none occurred. `auth-events.json` records non-secret event names; it excludes TAP values, tokens, cookies and private keys.
The normal container/journal diagnostics are collected on failures, too.

When the locked library changes, update the fixture only for wire behavior
actually needed by Himmelblau. Keep meaningful cryptography and client behavior
assertions; do not make unknown requests succeed to keep the test green.


## Provisioning scenarios

CI builds the packages once per distribution, then runs `basic`, `normal` and
`fallback` in separate fresh guests. Normal provisioning has no injected token failure;
fallback deliberately rejects post-provision PRT reuse to require a registered
Hello assertion. To run either explicitly, append
`--authentication-scenario normal` or `--authentication-scenario fallback` to
`package_smoke.py smoke ... --authentication`. Diagnostics are kept separately
under `smoke-diagnostics/<scenario>/`.

The server now paginates membership with an unrelated group on the first page
and the allowed group on the second. The installed client must follow the next
link for account authorization to succeed. SSO assertions require new server
events from each individual operation. Negative PAM checks reject unavailable
services and unrelated PAM errors; intentional conversation cancellation is
accepted only after observing an authentication denial.

The pinned server uses explicit client registrations with exact redirect URIs and
consented Graph/DRS permissions. Code redemption validates PKCE when advertised;
legacy broker flows without a PKCE challenge remain supported. The server's
regression suite also exercises unauthorized redirects/scopes, client-bound
PRT bootstrap, and stalled/disconnected request bodies. These checks run in
Mittelblau CI; the package tests continue to use the normal installed clients.
