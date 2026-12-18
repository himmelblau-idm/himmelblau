# Native browser dependencies and upgrades

Browser providers must be visible in the package manager's initial repository
metadata. A new package carrying a repository file cannot make a missing hard
browser dependency resolvable later in that same transaction. The 342 APT case
records and 65 RPM cases from the investigation tested dependency ordering,
pre/post scripts, triggers, hooks, nested installers, and available/hidden
repository controls. They did not establish a portable maintainer-script
bootstrap for a missing hard dependency.

The solution is repository publication. The public installer, `make install`,
and DEB/RPM maintainer scripts do not prepare browsers on client machines.
The existing hard browser dependencies stay mandatory. The obsolete opt-in
Ubuntu setup script is removed.

## Provider selection

| Targets | Native provider path |
| --- | --- |
| Debian 12/13, Mint with Chromium available | Existing native Chromium; the DEB alternative prefers Chromium to Chrome |
| Ubuntu 22.04/24.04/25.10/26.04 | Google's stable APT index exposed through the already configured Himmelblau repository |
| Fedora 43/44/45/Rawhide, Tumbleweed | Existing native Chromium; no browser imports needed |
| EL 8/9/10, including compatible RHEL/Alma/Oracle clients | Import Chromium and additional runtime dependencies from matching EPEL/CRB sources; Chrome is the build-time fallback |
| Amazon Linux 2023 | Native SPAL Chromium and additional runtime dependencies; never use RHEL EPEL |
| SLE 15 SP7/16 | Matching Package Hub/Backports/OSS Chromium and additional runtime dependencies; Chrome is the fallback |

The import workflow tracks the current build matrix. Historical releases still
listed in the public installation guide are not silently claimed as newly
validated targets. EL8 ARM is excluded, matching the current publisher.

## Publishing

`greeter-browser-packages.yml` runs on changes to its publishing tools and every
six hours, independently of Himmelblau release versions. This independence is
necessary for browser security updates. It uses the existing package-publishing
credential; managing an APT upstream additionally requires repository
administration rights. This is publisher infrastructure, not a client setup
instruction or an installer option.

For Ubuntu, the Cloudsmith Debian upstream maps Google's `stable/main` to the
four supported Ubuntu destinations. It uses HTTPS, Google's signing key, and
rejects invalid signatures. Proxy-only delivery avoids storing Chrome binaries
in the repository. Ahead-of-time indexing must complete before this job reports
the upstream available. Cloudsmith periodically refreshes upstream indexes.
See the [Cloudsmith upstream documentation](https://docs.cloudsmith.com/repositories/upstreams)
and [Debian upstream API](https://cloudsmith.readme.io/reference/repos_upstream_deb_create).

For RPM targets needing extra repositories, acquisition runs only in disposable
publishing containers. It first installs a real native browser, trying matching
native sources before Chrome. A second native dependency solve ignores the
collector's installed package set, so build prerequisites cannot hide client
requirements. Imports contain the browser and requirements from extra
repositories; ordinary default OS packages remain supplied by the OS.

Each downloaded RPM must pass `rpmkeys --checksig` against the source keys
trusted in that build container. Only then is its original signature removed.
Source and import SHA256 checksums are retained in a manifest. Uploading the
unsigned import makes Cloudsmith sign it with the existing Himmelblau repository
key. Dependencies are published and synchronized before the browser becomes a
candidate. Merely proxying vendor-signed RPMs would leave existing clients
without the vendor key and would not solve upgrades. Cloudsmith's normal RPM
upload [signing behavior](https://docs.cloudsmith.com/supply-chain-security/signing-keys)
is required here.

Existing package cleanup only considers Himmelblau's expected package names;
it does not delete independently versioned imported browser packages. Failed
collection leaves the previous repository contents intact and reports a failed
publishing job. If no usable browser can be made available, the original native
dependency failure remains; no optional or dummy browser provider is installed.

## Upgrade validation

`tests/packaging/greeter-browser/` contains controlled signed repository fixtures.
They are explicitly not browser binaries. Tests start with a version-1 greeter
that does not require a browser, then offer version 2 with the real browser
dependency expression. The tests check package versions and final dependency
health, not just command exit status.

Signed APT tests passed in Debian 12/13 and Ubuntu
22.04/24.04/25.10/26.04 containers:

1. A hidden browser prevents upgrading the existing greeter.
2. Exposing the provider and a runtime dependency in the same trusted repository
   lets ordinary `apt upgrade` add both and upgrade the greeter.
3. An independent browser update is installed by ordinary `apt-get upgrade`,
   while the greeter version is unchanged.
4. A cold native package install resolves the provider.
5. An available native Chromium wins the Chromium/Chrome DEB alternative.
6. `apt-get check` passes and `dpkg --audit` is empty.

Signed RPM upgrade tests passed on Rocky 8/9/10, Amazon Linux 2023,
Fedora 43/44/45, and Tumbleweed, covering DNF 4, DNF 5, and Zypper.
Ordinary native upgrades installed the new browser and
runtime requirement, then independently upgraded the browser. Clients trusted
only the existing repository key, not the separate fixture vendor's key. Native
dependency checks passed. DNF can hold the old greeter back with exit status zero
when the browser is hidden; that is recorded as a blocked upgrade, not success.

The actual DNF collector also passed against signed native fixtures, including
its separate dependency solve, source signature checks, signature removal, and
prerequisites-before-browser manifest ordering. The Zypper collector also passed
with signed vendor fixtures and a separate base-OS provider, including filtering
base packages out of the imports. A real signed Chrome
159.0.8154.112-1.x86_64 RPM was resolved from an empty DNF system, downloaded,
signature-verified, and prepared for import on Rocky 9. The unit tests cover repository
idempotence, indexing readiness, artifact identity/checksum validation, and
signature verification before import.

These checks establish native package-manager behavior and the local collector
path. They do not substitute for a live Cloudsmith staging test. That test must
confirm index mapping, proxy delivery, RPM re-signing, and upgrades of an existing
client using only its current repository configuration/key. Repository-admin
access was unavailable during local validation. ARM browser execution and a
graphical GDM login were not tested. Live collection on every supported RPM
release still needs validation; a fixture is not evidence that a mirror or its
full real dependency set was reachable.

To reproduce, build DEB fixtures with `build-deb.py` in an empty evidence
directory using `dpkg-deb`, `apt-ftparchive`, and GnuPG, then mount that directory
at `/fixtures` in the target disposable container and execute `test-deb.sh`.
The script resets that container's package sources. RPM fixtures use the same
repository key plus a separate vendor key and require `rpmbuild`, `rpmsign`, and
`createrepo_c`; run `test-rpm.sh` in fresh target containers. Never run the
repository-resetting test drivers on a workstation.
