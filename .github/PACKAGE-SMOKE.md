# Package smoke tests

`package-smoke.yml` runs on PRs targeting `main`, `stable-2.x`, `stable-3.x`, or
`stable-4.x`, and supports manual dispatch. It does not run on pushes.
The two x86_64 targets are **Ubuntu 26.04** and **Fedora 44**; there is no SLE
registration or repository secret requirement.

Each job builds packages from the PR merge checkout using that checkout's
packaging generator. Older stable branches without these distro entries reuse
their Ubuntu 24.04/Fedora 43 recipe with the requested image substituted in
memory. No source packaging files are changed. Each job builds the daemon, NSS,
PAM, broker and SSO candidate packages, plus the CI-only Mittelblau fixture, once.
The Debian recipe builds the selected package crates and CLI together in one
release build, then emits each native package with `cargo deb --no-build`,
matching the RPM recipe's build-once strategy and avoiding feature-set rebuilds.
Each job installs the five packages once, with the native package manager in
a normally booted systemd guest. It temporarily masks the packaged daemon,
task, socket and HSM initialization units before stopping the guest and committing a local,
pre-probe filesystem image, excluding bind mounts. No authentication fixture,
user lookup or login is executed before the snapshot. The basic service/NSS
probe boots a fresh guest from that image with networking. Installed-stack
authentication scenarios boot independent writable containers with networking
disabled from startup. SDK-only scenarios share a separate disconnected guest:
each case stops the previous backend, discards its fixture files, restores the
original hosts file, generates a fresh PKI and backend, and runs a new client
process with a disposable home/cache directory. A failed SDK case destroys the
guest before the next case. Each newly started prepared guest checks for prior
fixture files and creates an exclusive writable-layer marker to reject reused roots.
The immutable starting layer retains only the native installation's initial
state (including machine-local installation credentials), never scenario data.
The per-job image is not exported, cached or shared across runs. The installed
packages, fixture binaries, and smoke scripts are the same for every scenario.

The sections below describe the basic probe. See
[`tests/authentication/README.md`](../tests/authentication/README.md) for the
authentication scenarios and fixture boundary.

Rootful Podman boots real systemd as PID 1 using a privileged, disposable runner
container with private cgroups and runtime tmpfs mounts. The prepared image's temporary masks prevent premature starts with an empty configuration;
installed-stack probes remove them after configuration, preserving package enablement.
SDK-only guests retain the masks. No service definition overrides are supplied. The probe uses software-backed keys without enrollment or login,
starts the daemon/tasks service, checks `aad-tool status` for `working!`, rejects
automatic restarts, and exercises restart and stop/start. Before and after the
lifecycle checks it runs this exact lookup through the installed NSS configuration:

```sh
getent passwd tux@himmelblau-idm.org
```

The lookup must succeed within 60 seconds and return exactly one seven-field
passwd record with the requested name and numeric UID/GID. The test configures
`domain = himmelblau-idm.org`, `hsm_type = soft`, and `cn_name_mapping = false`
so the returned name retains its domain. No local users, groups, mock daemon
responses or cache records are seeded. This depends on network access and the
live test account remaining resolvable in that tenant; a lookup failure fails
the smoke test. It does not require a password or login.

Unauthenticated Entra lookups return a lookup-only identity and deliberately
do not cache its synthetic primary group. A separate `getent group` lookup is
therefore outside this smoke test; group resolution needs an authenticated
fixture. UID and primary GID are validated independently and need not match.
Diagnostics are
uploaded on failure; container cleanup runs even if a step fails.

The basic probe is a deliberately small regression check, not full distro certification.
It does **not** test upgrades, authentication, hardware TPMs,
host SELinux enforcement, immutable systems, other distros, or ARM. A passing
container test does not establish that all host integration works.

## Rollout and validation

The combined workflow replaces the separate authentication workflow. Backport
the workflow, smoke scripts, `tests/blaud` fixture workspace and documentation
together to enable the same checks on stable branches. No branch-protection
settings are changed by this PR.

Cheap local validation:

```sh
python3 .github/scripts/test_package_smoke.py
python3 -m py_compile .github/scripts/package_smoke.py .github/scripts/package_smoke_guest.py
```

Full smoke runs require a disposable Linux x86_64 host with Docker and rootful
Podman. They execute candidate package scripts and should not run on a personal
workstation. To build once, install once, and run all probes manually:

```sh
python3 .github/scripts/package_smoke.py build ubuntu26.04 --authentication
sudo python3 .github/scripts/package_smoke.py smoke-all ubuntu26.04
```

Use `fedora44` for the RPM target. Diagnostics are kept separately under
`smoke-diagnostics/preparation/`, `smoke-diagnostics/basic/`, and
`smoke-diagnostics/<scenario>/`. The suite continues after individual probe
failures, then fails if any probe failed; the workflow still checks request
coverage. Logs report preparation, per-probe, and total suite elapsed time.
The standalone `smoke <target> [--authentication --authentication-scenario
<name>]` command remains available for an independent native installation and
single-probe reproduction. A standalone build without `--authentication`
still produces the two packages needed by the basic probe alone.

The full authentication inventory now comes from `.github/scripts/auth_smoke_scenarios.json`.
See [authentication coverage](../tests/authentication/README.md) for drivers,
negative cases, protocol-only cases and fixture boundaries.
