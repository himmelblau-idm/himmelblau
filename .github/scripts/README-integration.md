# Package and system integration checks

`package-smoke.yml` runs on PRs to main and the supported stable branches, on
manual dispatch, and weekly on the default branch. It builds the candidate once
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
It selects the latest published 4.x upstream version strictly older than the
candidate workspace version, and downloads matching daemon and NSS packages.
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
the tested paths are failures, even when they expose existing policy gaps.

Ubuntu parses and loads the candidate AppArmor profile, checks its enforce mode,
and attaches a real process with `aa-exec`. This validates profile installation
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
# main also has scripts/test_daemon_packaging.py
```

Full runs need Docker, Podman/systemd containers and root; the VM lane additionally
needs qemu-system-x86, qemu-utils, cloud-image-utils, swtpm, OpenSSH and KVM.
Use a disposable Linux runner and follow the commands in the workflows. Missing
infrastructure is not reported as a successful runtime test.
