# Browser acquisition during package installation

The RPM greeter can acquire Chrome synchronously from its `%pre` script, on
first installation and upgrades. The DEB greeter retains its real browser
alternatives and native dependency-resolution error when no candidate exists.
The standalone Ubuntu setup script has been removed. No installer entry point,
user command line, or repository publishing service is changed.

## RPM path

1. The normal resolver prefers Chromium or an already available Chrome package.
2. Where neither can resolve, it selects `himmelblau-qr-greeter-prereq`, an actual
   prerequisite package owning the acquisition helper, Google public key, and
   requirements for Chrome's runtime. It does not pretend to provide a browser.
3. RPM orders these requirements before the greeter. Its `%pre` checks for an
   installed browser and invokes the prerequisite's helper only if necessary.
4. The helper downloads the architecture's Chrome RPM over HTTPS and verifies a
   signature against only the bundled Google key, using an isolated verification
   database. It validates the package name and architecture too.
5. A synchronous child RPM installs only Chrome, using private transaction and
   keyring lock paths. The parent stays paused in `%pre` and retains its original
   locks against other normal package managers. Native backend database locking,
   dependency checks, and signature checks remain enabled.
6. Google's update repository/key remain available for ordinary later browser
   upgrades. If acquisition or the native dependency check fails, `%pre` fails;
   an upgrade leaves the previous greeter version installed.

A general nested DNF/Zypper installation is deliberately avoided. Experiments
found duplicate RPM records when a child installed a dependency the parent had
already scheduled. The prerequisite puts the runtime closure in the *outer*
transaction; the child contains only the previously unavailable browser.

The fallback requirement is a real alternative to the browser requirement. A
system retaining that prerequisite can remove Chrome without a dependency error;
the next greeter install/upgrade acquires it again. Native Chromium/Chrome
requirements otherwise continue to resolve normally. The static runtime list is
conservative; if a future Chrome needs another capability, RPM reports that
missing requirement rather than installing an unplanned runtime closure.

The key is Google's active primary identity
`EB4C1BFD4F042F6DDDCCEC917721F63BD38B4796`, exported from the
[official Linux signing-key bundle](https://www.google.com/linuxrepositories/).
Keep its signing subkeys current when updating this package. Some Chrome builds
try another key import from their own `%post`, which can report a busy nested
transaction lock. The helper imports the verified key before installing Chrome;
tests independently verify the resulting system keyring and later signed browser
updates. That upstream post-install warning is not counted as key installation.

## Why DEB remains a native dependency error

The existing versioned `chromium (>= 1)` alternative selects real Debian Chromium
and excludes Ubuntu's unversioned Snap-wrapper virtual provide. Chrome remains an
alternative when already published in an enabled APT repository.

The earlier fake-package VM matrix covered Debian 12/13 and Ubuntu
22.04/24.04/25.10/26.04. APT resolves an unavailable hard dependency before running
any new package script. Adding a repository from a prerequisite or maintainer
script does not re-solve that transaction.

Further tests exercised nested installation from literal `preinst` and debconf
`config`, with ordinary dpkg, frontend-lock notification, unpack-only dpkg, and
APT's internal no-lock option, on Ubuntu 22.04/24.04/26.04, for both installation
and upgrade and installed/pending runtimes (192 cases). Literal `preinst` retained
the database lock in every variant.

`DEBIAN/config` can install packages before `preinst` when APT's preconfiguration
support is already installed. It is a different lifecycle stage. Cold-image
A/B tests confirmed that even `Pre-Depends: apt-utils` does not make APT rerun the
skipped preconfiguration stage after installing apt-utils. It cannot provide the
required literal-preinst acquisition guarantee.

A QEMU Ubuntu 22.04 test hid only the database lock in the child's private mount
namespace, leaving the parent's lock intact for other processes. The child
installed and registered the fake browser, then the outer dpkg lost its browser
record, failed on its temporary control/journal files, and left the greeter in
`reinstreq half-installed` state. A separate upgrade VM also failed. Bypassing
that lock is not a working package-install solution.

## Scope and evidence

Production-script container tests pass all 90 cases across Rocky 8/9/10, Amazon
Linux 2023, Fedora 43/44/45/Rawhide and Tumbleweed. They cover native preference, signed
acquisition, unavailable transport, wrong signer, missing browser runtime,
independent browser updates, fresh installs, and upgrades. Fixture cases use
controlled capability providers; they are not real desktop installation tests.

Real Google-signed Chrome 159.0.8154.112 was downloaded, verified and installed
from a greeter fixture carrying the production `%pre` on Rocky 9, both freshly
and while upgrading a version-1 fixture. Chrome and the prerequisite were registered; payload ownership,
`rpm --verifydb`, `dnf check`, Chrome's version, its persistent update repository,
and vendor signature verification using the resulting system keyring passed.
Chrome's real runtime libraries were preinstalled in that image; this does not
claim a full clean-desktop dependency solve or a graphical GDM login test.

All 30 additional production-script cases pass in QEMU VMs using Rocky 8,
Fedora 45, and Tumbleweed userspaces with native package managers.
The OBS/SUSE spec generator includes the same prerequisite as a subpackage; its
SLE 15 SP7/16 and Tumbleweed output is checked, including the fixed helper path.

Actual ARM execution, registered SLE desktop repositories and a graphical greeter
login are outside this validation. Both current Google ARM64 and x86-64 RPM URLs
were checked for availability. Native Chromium remains preferred on Fedora and
Tumbleweed, and on EPEL/Package Hub/SPAL systems where those repositories are
already enabled. An inaccessible repository is not evidence that Chromium is
absent from that distribution.
