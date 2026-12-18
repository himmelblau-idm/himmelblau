# Package and system integration checks

`package-smoke.yml` runs on PRs to main and the supported stable branches, on
manual dispatch, and weekly on the default branch. Stable branches receive PR-time coverage;
scheduled runs do not exercise stable branches. Documentation-only changes skip
the package workflow. It builds the candidate once
per target (Ubuntu 26.04 and Fedora 44) and shares those packages with:

* Fresh installation and systemd lifecycle/NSS checks in disposable containers.
* Previous-stable-to-candidate package transactions in separate containers for
  enabled/running services and deliberately disabled/stopped services.
* Disposable QEMU/KVM cloud-image VMs with a persistent swtpm TPM 2.0, a real
  guest kernel, policy checks, systemd user-manager tests, and a full guest reboot.

`system-integration.yml` runs package/service generator regressions and builds
and installs the SELinux module against Rocky 9 and Fedora 44 policy toolchains.
The existing live systemd FD-store tests run inside the VMs with
`HIMMELBLAU_SYSTEMD_TESTS=1`; their skipped host-side counterparts are not counted
as live integration coverage. SELinux compatibility tests use `--no-ai-fix`:
tests must report failures rather than modify the policy while validating it.

## One new repository secret

Create **CLOUDSMITH_ENTITLEMENT_TOKEN** in GitHub Actions repository secrets.
Its value must be a dedicated read-only entitlement token for
**himmelblau/v_4**, permitted to fetch DEB and RPM packages. This is a download
entitlement, not the package-publisher API key. See Cloudsmith's
[entitlement documentation](https://docs.cloudsmith.com/software-distribution/entitlement-tokens).

The downloader uses native APT/DNF repositories and signing-key verification.
It selects the latest published stable 4.x daemon package for the target distro
from `v_4`, then requires a matching NSS package and a strictly newer candidate
workspace version. It never chooses an older release to make an outdated candidate
pass. Debian distro revisions (such as `4.0.9-ubuntu26.04`) and package epochs are
accepted; native dpkg/RPM comparisons order packaging revisions. Published
versions are logged without credentials when baseline discovery fails.
Missing baselines, absent credentials and failed signature verification fail
explicitly. There is no fallback to a fresh install or same-version reinstall.

The secret is supplied only to the baseline-download step, never to candidate
compilation or the VM. The disposable downloader uses Basic authentication with
credential-free URLs; repository credentials are deleted and the container is
removed. Credentials, VM disks, TPM state and PINs are never uploaded as artifacts.

Upgrade jobs run only for same-repository PRs and trusted manual/scheduled runs.
Fork and Dependabot PRs skip upgrade jobs and still receive fresh-install and VM
checks. Do not change this workflow to `pull_request_target` or check out fork
code in a privileged workflow. A skipped upgrade job is not upgrade coverage.

## What upgrades verify

Both scenarios initialize the old daemon and check configuration bytes,
persistent HSM keys/PIN and SQLite integrity. Enabled-service upgrades also
check service health and stable UID/GID mapping. Disabled-service upgrades must
keep services stopped and disabled. The checks repeat after restarting the
container's PID 1 with the same writable filesystem. This container restart is
not a kernel reboot; the VM lane separately tests actual guest reboots.

These tests do not enroll a device, seed an authenticated user cache, authenticate
through PAM, or test cached offline login. Those require a separate login test
suite. Snapshot hashes never leave the disposable guest.

## Policy and TPM scope

Fedora checks the actual daemon SELinux domains and runs
`test_selinux_home_labels.py`, including custom home prefixes and skeleton labels.
The shipped policy currently declares Himmelblau domains permissive. The test
compiles and installs a **test-only** copy with those declarations removed, then
asserts the domains enforce. It does not change the shipped policy. Denials in
the tested paths are failures, even when they expose existing policy gaps. TPM
restart and reboot persistence run first; lifecycle and strict-policy phases
then report independently, so policy failures do not hide the TPM result.
The synthetic home-test server socket is labeled like the real daemon peer;
the Python fixture remains in `unconfined_t`. A temporary CIL module allows
only that unconfined server to create/use sockets labeled `himmelblaud_t` and
is removed when the fixture exits. It grants no new permissions to any
Himmelblau domain; packaged task-to-daemon and home access remain under test.

Ubuntu parses and loads the candidate AppArmor profile, checks its enforce mode,
and verifies a process attached with `aa-exec` reports the expected enforcement
context through `/proc/self/attr/current`. This validates profile installation
and attachment, not the full orchestrator/browser workflow or PAM login.

Both guests require `/dev/tpmrm0`, initialize the daemon with `hsm_type = tpm`,
and verify persistent HSM state survives service restarts and a guest reboot.
There is no software-HSM fallback in this lane. An emulated TPM provides
repeatable regression coverage; it does not replace physical-TPM validation or
measured-boot/attestation testing.

KVM must be available on the Ubuntu x86_64 runner; absence fails visibly.
Cloud images and their SHA256 metadata come from the official Fedora and Ubuntu
HTTPS endpoints. The exact URL/checksum are recorded in diagnostics. Images
track the chosen distro release rather than claiming bit-for-bit reproducibility.

## Local checks

```sh
python3 .github/scripts/test_package_smoke.py
python3 .github/scripts/test_package_integration.py
python3 scripts/test_gen_dockerfiles.py
python3 scripts/test_systemd_fdstore.py
# Also run scripts/test_daemon_packaging.py on branches that provide it.
```

Full runs need Docker, Podman/systemd containers and root; the VM lane additionally
needs qemu-system-x86, qemu-utils, cloud-image-utils, swtpm, OpenSSH and KVM.
Use a disposable Linux runner and follow the commands in the workflows. Missing
infrastructure is not reported as a successful runtime test.


## Release-version guard

`version-check.yml` permits an unchanged workspace version relative to the PR
base. A changed version must still have no existing release tag. This allows
ordinary changes on an already-tagged stable tip; it does not publish a release.
The package-upgrade lane separately requires the candidate upstream version to
be newer than the latest published Cloudsmith baseline. The stable integration
PR uses 4.0.10 for this purpose and is independent of the maintenance PR; merge
conflicts in the overlapping smoke files must retain these integration checks.

## Check downloads locally with your entitlement

On either PR branch, the following Bash commands download and verify the latest
baseline for both distros in disposable containers. Build candidate packages for each target first (as below); no package
installation on the host is needed. Native package metadata is required to
reject epoch/revision downgrades. The token is prompted without
echoing and is passed only through the environment. Run without shell tracing.

```bash
read -rsp 'Cloudsmith entitlement: ' CLOUDSMITH_ENTITLEMENT_TOKEN; echo
export CLOUDSMITH_ENTITLEMENT_TOKEN
candidate=$(python3 -c 'import tomllib; print(tomllib.load(open("Cargo.toml", "rb"))["workspace"]["package"]["version"])')
for target in ubuntu26.04 fedora44; do
  case "$target" in
    ubuntu26.04) image=ubuntu:26.04 ;;
    fedora44) image=fedora:44 ;;
  esac
  python3 .github/scripts/package_smoke.py build "$target" --with-policy
  docker run --rm --platform linux/amd64 --env CLOUDSMITH_ENTITLEMENT_TOKEN \
    -v "$PWD/smoke-artifacts:/candidate:ro" \
    -v "$PWD/.github/scripts:/smoke:ro" "$image" sh -ec '
      if command -v apt-get >/dev/null; then
        apt-get update && apt-get install -y python3
      else
        dnf install -y python3
      fi
      exec python3 /smoke/fetch_previous_packages.py "$1" "$2" /tmp/packages --candidate-packages /candidate
    ' sh "$target" "$candidate" || break
  rm -rf smoke-artifacts
done
unset CLOUDSMITH_ENTITLEMENT_TOKEN
```

The active upgrade scenario records both daemon InvocationIDs and requires new
invocations immediately after the package transaction, before restarting the
container. A healthy baseline process cannot satisfy the upgrade check.
