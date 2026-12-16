# Himmelblau Workspace Flatpak (draft)

This optional package runs an unmodified stable Firefox, Himmelblau's
authentication daemon, and its identity broker inside one Flatpak. A small
Python/GTK4 frontend configures the account, presents authentication, and owns
the lifetime of the private services. It uses the current Himmelblau working
tree; the scheduled build follows `main` as the nightly channel.

The draft needs manual testing with a test Entra account on a Wayland desktop.
It does not install host PAM/NSS modules, host services, or a host native-messaging
helper. The tasks daemon and Intune enrollment/policy execution are excluded.

## Build and try it

Install your distribution's `git`, `make`, Python 3.11 or newer, `flatpak`, and
`flatpak-builder` packages on the build machine. AppStream also needs the host's
SVG image loader to compose the application icon (`librsvg2-common` on Debian
and Ubuntu, especially when installing with `--no-install-recommends`). Rust and GTK development
packages on the host are unnecessary: compilation runs in the Flatpak SDK.
The SDK's `rust-stable` extension supplies Cargo for downloading and vendoring
dependencies. Application compilation uses the official Rust **1.99.0**
standalone toolchain, pinned by SHA-256 for each supported architecture. This
avoids depending on the SDK extension having caught up with the locked
dependencies' compiler requirement. Only `rustc`, Cargo, and the native Rust
standard library are installed for the build; Flatpak cleanup removes this
toolchain before producing the application bundle.

ELF stripping and debug-info extraction are disabled for every module. This
preserves Mozilla's prebuilt Firefox binaries and prevents later build stages
from reprocessing the temporary compiler. The draft does not produce a separate
debug extension; locally built binaries may retain debug sections.

Install the build runtimes once:

```sh
flatpak remote-add --user --if-not-exists flathub https://dl.flathub.org/repo/flathub.flatpakrepo
flatpak install --user flathub org.gnome.Platform//51 org.gnome.Sdk//51 org.freedesktop.Sdk.Extension.rust-stable//26.08
```

From the repository checkout:

```sh
make flatpak
```

This snapshots the current working tree, including tracked edits and new
non-ignored files, vendors the locked Cargo dependencies inside the SDK, and
builds the application offline. It resolves the latest stable Firefox on the
first build and verifies the archive against Mozilla's published SHA-256
checksum. It downloads the AMO-signed Siemens SSO extension, verifies its pinned hash,
and leaves Firefox's extension-signature verification enabled.

The build performs a runtime dependency check and produces:

```text
packaging/flatpak/x86_64/org.himmelblau_idm.Workspace.flatpak
packaging/flatpak/x86_64/build-info.json
packaging/flatpak/x86_64/resolved-manifest.json
packaging/flatpak/x86_64/repo/
```

The architecture component is `aarch64` on an aarch64 builder. Build on the
target architecture; `--arch` selects installed runtimes and downloads but does
not install an emulator or configure cross compilation.

Copy the bundle to the test machine and install it there:

```sh
flatpak install --user ./org.himmelblau_idm.Workspace.flatpak
flatpak run --branch=test org.himmelblau_idm.Workspace
```

If the checkout is also on the test machine, these shortcuts use the local build:

```sh
make flatpak-install
make flatpak-run
```

`make flatpak` never installs or launches the application. `make flatpak-check`
reruns the packaged dependency check without opening a browser or authenticating.
`make flatpak-clean` removes the local build output and caches, preserving the
installed application and its account/profile data.

If an older checkout repeatedly reports `Could not resolve host: index.crates.io`
while vendoring, stop it and update the PR branch before retrying `make flatpak`.
The current driver copies the host's DNS configuration into the disposable
writable SDK, then checks connectivity before starting Cargo. Existing download
caches can be reused; a clean build is unnecessary. A warning about a missing
`~/.himmelblau-signing.conf` comes from the RPM signing targets and does not prevent
a local Flatpak build.

Useful build options:

```sh
# Re-resolve the newest stable Firefox instead of reusing the local source lock.
make flatpak FLATPAK_ARGS='--refresh'

# Produce the nightly branch rather than the local test branch.
make flatpak FLATPAK_ARGS='--branch nightly --refresh'

# Reproduce a specific stable Firefox input.
make flatpak FLATPAK_ARGS='--firefox-version 162.0.1'
```

The explicit version is an example, not a promise that this release is available
for every architecture. The resolver rejects missing archives and checksum
mismatches. `build-info.json` records the Himmelblau commit, working-tree digest,
Cargo lock digest, Firefox/extension hashes, the Rust build-toolchain version,
target, archive URL and hash, and installed runtime commits. The same compiler
inputs are retained in `target/flatpak/<arch>/sources.lock.json`.

## First sign-in and later launches

Enter the work UPN, such as `person@example.com`. The frontend derives the
domain from the UPN and lets Himmelblau discover the tenant. It normalizes the
UPN and sets it as the sole `pam_allow_groups` entry. The helper explicitly
checks account authorization after authentication; the option's historical
name does not require loading PAM or NSS modules.

The Advanced section offers device registration versus join, request timeout,
minimum Hello PIN length, and additional INI options. Additional text may have
only a `[global]` section and accepts a small reviewed set of ordinary settings.
An unsupported or reserved option produces a visible error. Account selection,
allowlist, private paths, software HSM selection, and disabled host-management
features remain controlled by the package. Intune is not offered in this draft.

The default draft uses the existing **device-code authentication flow**, opening
the verification page in the bundled Firefox. Complete the account's required
MFA there and follow the Hello PIN enrollment prompts in the frontend. Tenant
policies can block device-code authentication; this fallback is not a guarantee
of compatibility with every tenant.

The persistent work browser opens only when the Rust helper reports all three:
successful authentication, successful account authorization, and successful PIN
verification or PIN enrollment. Each new workspace session requires that gate
again. Launching the desktop entry while the workspace is already running
activates the existing frontend; it does not create another daemon or session.

The normal work profile persists across launches and starts with Firefox's
built-in Alpenglow theme. The theme is seeded once; subsequent user choices are
preserved. Authentication uses a separate temporary profile, removed when the
conversation finishes.

### Optional PKCE browser authentication

Nightly's browser authentication path is implemented through the callback bridge
in [`browser-auth/`](browser-auth/). Stable Firefox requires a Mozilla-signed XPI
for that custom extension. This repository contains its sources, **not a signed
release**, and the build does not disable extension-signature verification.

After signing the extension with its declared ID
`workspace-auth@himmelblau-idm.org`, supply the resulting XPI:

```sh
make flatpak FLATPAK_ARGS='--signed-callback-xpi /absolute/path/callback-extension.xpi'
```

The equivalent environment variable is `FLATPAK_SIGNED_CALLBACK_XPI`. The driver
rejects an unsigned source ZIP or an unexpected extension ID; Firefox performs
the cryptographic signature verification when installing the extension.

The bridge is loaded only into the temporary authentication profile. It receives
the current public authorization URL/redirect, observes the registered callback,
checks its endpoint and state, and sends the authorization code to the existing
Rust authentication conversation over private native messaging. Rust retains
PKCE and token processing. Python does not scrape cookies or extract tokens
from Firefox. The packaged bridge is intentionally limited to the current
Microsoft browser callback endpoint.

Without the signed XPI, the GUI announces the device-code fallback. With an XPI
present but not accepted by Firefox, cancellation/retry is necessary; presence
of a file is not proof that the extension loaded. The signed path is a separate
manual acceptance test before advertising PKCE browser login as supported.

### Expiry and reauthentication

The private broker uses its existing interaction-required path, invoking the
already-running workspace frontend through private IPC. It does not invoke the
host GDM conversation. The frontend can present a PIN challenge and, when the
daemon requires it, full browser authentication/MFA. The **Sign in again** button
also initiates explicit reauthentication.

A Hello PIN can unlock/use local key material; it cannot override Entra
revocation, an expired server-side session, or a Conditional Access requirement.
PRT expiry, revoked sessions, and tenant-required MFA therefore need actual
tenant testing. Successful local PIN verification also does not immediately
invalidate browser cookies when a remote session is revoked.

## Process and isolation model

The supervisor starts `himmelblaud` and performs the authentication/account gate.
It then starts a private D-Bus daemon, `himmelblau_broker`, and the persistent
Firefox profile. Private service files are packaged under `/app`; no host
systemd service is installed or started. The internal SSO extension calls the
packaged `linux-entra-sso` helper, which talks only to that private broker bus.

Closing the workspace Firefox process or the frontend stops its owned children.
Normal shutdown sends a bounded termination request to owned process groups;
each direct child also arms Linux's parent-death signal before executing.
Authentication failure or cancellation does not open the work profile. A daemon
or broker failure ends the workspace instead of leaving a silently broken SSO
session. Forced termination and Firefox subprocess behavior remain part of the
manual test matrix.

The manifest grants network, Wayland, and GPU rendering access. It grants no host
filesystem access, X11 socket, host session/system bus, host command execution,
or host native-messaging portal. Downloads and persistent browser/account state
stay in the app's private Flatpak directories. File portals, host downloads,
audio, camera/microphone, and hardware-token access are not added in this first
package. The private software HSM makes this a distinct app enrollment; it does
not attest the security or compliance of the host operating system.

The intended boundary limits the app's access to the host. It does **not** make
the host owner or administrator unable to inspect app data, override Flatpak
permissions, or capture its display. In particular, unmodified Firefox in a
Flatpak cannot promise screenshot prevention. The launch PIN is an application
authentication gate, not encryption of Firefox cookies or a defense against a
host owner launching a different executable in the sandbox. Do not describe
this package as a managed enterprise browser with enforceable data-loss
prevention or Intune device compliance.

Himmelblau's existing bad-PIN counter is held in the daemon's memory. Retries
during one running workspace share that counter, but closing and restarting the
workspace resets attempts below the configured threshold. The existing
threshold-triggered deletion of Hello/PRT material persists. This draft does not
claim a durable PIN retry limit across application restarts; that would need a
separately scoped change to the authentication core.

## Manual acceptance tests

Use a test account/tenant and record the build provenance with results.

1. **Fresh setup:** enter one UPN, use default registration, complete device-code
   MFA, enroll the PIN, and confirm the Alpenglow work browser opens. Verify only
   that UPN is permitted. Try an invalid Advanced option and verify a clear error.
2. **Persistence and PIN:** close the work browser, confirm all private services
   exit, then relaunch. Confirm the account/device identity and profile persist,
   that a wrong/cancelled PIN leaves the workspace closed, and that the correct
   PIN opens the existing profile.
3. **SSO:** check `about:policies` for active policies and `about:addons` for the
   signed Siemens extension. Visit an Entra-backed application and verify the
   native helper and broker cooperate inside the app. Confirm the host's
   ordinary Firefox and broker are unaffected.
4. **Reauthentication:** use **Sign in again**, then test an actual expired or
   revoked session. Confirm interactive broker requests reach this GUI, full
   MFA remains available when required, and cancellation fails the request.
5. **Lifetime:** close the authentication browser, quit the frontend, close the
   last work-browser window, terminate a private daemon, and use
   `flatpak kill org.himmelblau_idm.Workspace`. Relaunch after each case and check
   for stale children, sockets, locks, or temporary authentication profiles.
6. **Concurrency:** invoke the desktop entry twice while running and during PIN
   entry. Confirm there is one account database owner and one broker session.
7. **Signed callback:** repeat fresh sign-in with a build containing the signed
   bridge. Verify the callback returns to the frontend, the temporary browser
   closes, and the persistent profile opens only after PIN enrollment/verification.
8. **Updates:** rebuild with changed local source and verify that change is in
   the bundle. Install a newer bundle and confirm the existing configuration,
   enrollment, and browser profile remain usable.

`flatpak ps` and `flatpak info --show-permissions org.himmelblau_idm.Workspace`
help inspect the instance and granted permissions. Avoid posting account tokens,
device codes, complete OAuth callback URLs, or private profile/database files
with test results.

## Automated checks and releases

`make test-flatpak` runs display-independent Python and JavaScript regression
tests. Rust tests cover workspace request authorization, the PIN conversation,
and the JSONL helper. The build's runtime smoke check imports GTK4, verifies
native shared-library dependencies for the four Rust binaries and Firefox, and
checks that the tasks daemon is absent. These checks do not establish successful
Entra enrollment or interactive browser behavior.

The dedicated GitHub workflow builds a draft artifact on relevant pull requests.
Its weekly and manual nightly builds resolve stable Firefox again and use an
exact `main` revision. The initial CI builder targets `x86_64`; native `aarch64`
builds can use the same local driver. Artifacts include the bundle, resolved manifest, source
provenance, and OSTree repository. Firefox's independent in-app updater is
disabled so browser updates arrive through the Flatpak package.

Publication is opt-in through repository configuration and a protected release
environment. The workflow does not publish a PR build. Configure the repository
variables and environment secrets documented in `.github/workflows/flatpak.yml`
before enabling the publisher. It imports a dedicated signing key, signs the
OSTree commit/summary, preserves existing repository objects, and uploads over
SSH with pinned known hosts. The repository URL serves a `.flatpakrepo` and
`.flatpakref` for clients to install and update the nightly branch.

A weekly build is the ordinary update cadence, not an upper bound on browser
security exposure. Use manual dispatch for urgent Firefox fixes. Failed builds
must leave the previous published repository available. No signing key, remote
destination, or live publication is supplied by this draft PR.
