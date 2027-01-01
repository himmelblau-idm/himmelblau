Warning: truncated output (original token count: 6028)
Total output lines: 566

[![Primary Sponsor: SUSE](https://img.shields.io/badge/Primary%20Sponsor-SUSE-brightgreen)](https://www.suse.com)

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/himmelblau-idm/himmelblau/badge)](https://scorecard.dev/viewer/?uri=github.com/himmelblau-idm/himmelblau) [![OpenSSF Best Practices](https://www.bestpractices.dev/projects/11235/badge)](https://www.bestpractices.dev/projects/11235)

[![Support Himmelblau](https://opencollective.com/himmelblau/donate/button.png?color=blue)](https://himmelblau-idm.org/donations/)

# Himmelblau

Himmelblau is an interoperability suite for Microsoft Azure Entra ID and Intune.

The name of the project comes from a German word for Azure (sky blue).

Himmelblau supports Linux authentication to Microsoft Azure Entra ID via PAM and NSS modules.
The PAM and NSS modules communicate with Entra ID via the himmelblaud daemon. Himmelblau also
supports Intune device enrollment, policy enforcement, and marking devices as compliant with
Intune MDM policies.

[![Azure Entra Id Authentication for Linux](img/sambaxp.png)](https://youtu.be/wCibnqVQ_bs "Azure Entra Id Authentication for Linux")

## Sponsorship

<a href="https://www.suse.com">
  <img src="img/SUSE_founded_logo-green-stacked.png" alt="SUSE" width="220">
</a>

We gratefully acknowledge [SUSE](https://www.suse.com) as the primary sponsor of the Himmelblau project. Their support enables us to develop and maintain this open-source identity management solution.

## Contact

You can reach out on the [Himmelblau community matrix channel](https://matrix.to/#/#himmelblau:matrix.org)
or on the [Samba Technical community matrix channel](https://matrix.to/#/#samba-technical:matrix.org).

## 💙 Support Himmelblau

Himmelblau is developed and maintained with significant support from [SUSE Linux](https://www.suse.com). Community financial support helps sustain project infrastructure, maintenance, and ongoing development.

Your support helps keep cloud identity for Linux open and available to everyone.

👉 [Sponsor Himmelblau or support a development priority](https://himmelblau-idm.org/donations/)

## Installing

Himmelblau is available for multiple Linux distributions, including openSUSE, SUSE Linux Enterprise (SLE), Fedora, Ubuntu, Debian, Red Hat Enterprise Linux (Rocky), and NixOS. Visit the [Himmelblau Downloads Page](https://himmelblau-idm.org/downloads.html) to fetch the appropriate packages for your distribution.

### openSUSE Tumbleweed

For openSUSE Tumbleweed, refresh the repositories and install Himmelblau:

```shell
sudo zypper ref && sudo zypper in himmelblau nss-himmelblau pam-himmelblau himmelblau-sso
```

### openSUSE Leap and SUSE Linux Enterprise

Leap 15.6 and SUSE Linux Enterprise 15 SP6 are no longer supported build
targets. Visit the [Himmelblau Downloads Page](https://himmelblau-idm.org/downloads.html)
for current SUSE availability and entitlement-based installation instructions.

### Fedora and RHEL (including Rocky Linux)

Download the RPMs from the [Downloads Page](https://himmelblau-idm.org/downloads.html) and install:

```shell
sudo dnf install ./himmelblau-<version>.rpm ./himmelblau-sshd-config-<version>.rpm ./himmelblau-sso-<version>.rpm ./nss-himmelblau-<version>.rpm ./pam-himmelblau-<version>.rpm
```

### Debian and Ubuntu

Download the DEB packages and install:

```shell
sudo apt install ./himmelblau_<version>.deb ./himmelblau-sshd-config_<version>.deb ./himmelblau-sso_<version>.deb ./nss-himmelblau_<version>.deb ./pam-himmelblau_<version>.deb
```

### NixOS

Himmelblau provides multiple packages and a module:

These are automatically installed if you use the module:

- `himmelblau.packages.<arch>.daemon`: The core authentication daemon intended for server deployments.
- `himmelblau.packages.<arch>.pam`: Required for the pam integration to work - your daemon is a bit useless without it.
- `himmelblau.packages.<arch>.nss`: Required for the nss integration to work - your daemon is a bit useless without it.
- `himmelblau.packages.<arch>.broker`: This one is a userspace daemon that responds to calls from the `sso` package.

You may want to install this one extra if you use a browser other than firefox / chrome:

- `himmelblau.packages.<arch>.sso`: Used to facilitate the communication to the broker

For Firefox, the module adds the linux-entra-sso extension policy and its native messaging host to
`programs.firefox`. nixpkgs only applies them when `programs.firefox.enable = true;` is set, which also
installs Firefox through its NixOS module. Set it if you want Entra ID SSO in Firefox.

These packages are optional and need to be installed by you:

- `himmelblau.packages.<arch>.aad-tool`: The cli to interact with your daemon - you probably want to install it.
- `himmelblau.packages.<arch>.o365`: Installs `teams-for-linux` with shortcuts to the o365 suite
- `himmelblau.packages.<arch>.collabora`: Experimental Collabora Office Microsoft 365 bridge. See its [setup and removal instructions](src/collabora/README.md#arch-gentoo-and-nixos-packaging).

The Nix packages include TPM support. The Himmelblau module enables `security.tpm2.enable` by default and adds
the daemon to the configured TPM access group. An explicit `security.tpm2.enable = false;` disables this, but
the module will reject this override when `hsm_type = "tpm"` and the system is configured to use the default or
another device TCTI. Remote TCTIs do not require local TPM access. You can check the runtime Himmelblau TPM
status with `sudo aad-tool tpm`.

The service files in the NixOS configuration are designed to follow those generated by
`scripts/gen_servicefiles.py`. It is possible that these have grown stale. You can check for
this by running `python3 -m unittest scripts.test_nixos_services -v` within this repository
(requires Nix and a `nixpkgs` entry in `NIX_PATH`).

#### Enabling the himmelblau cachix cache

Himmelblau builds our packages in CI and uploads them to [Cachix](https://www.cachix.org/) so you don't have to compile the software on every update.
We sign these binaries before upload, and the cachix client will configure nix to trust our public signing key.

```sh
$ nix profile install 'nixpkgs#cachix'
$ cachix use himmelblau
```

#### Nixos configurations with NPINS

If you use a sources manager like `npins` (or `lon`) you can add the himmelblau by executing:
`npins add github himmelblau-idm himmelblau -b main`

```nix
{
  lib,
  sources ? (import ./npins),
  config,
  ...
}:
let
  himmelblau = import sources.himmelblau { inherit pkgs; };
in {
    imports = [ himmelblau.nixosModules.himmelblau ];

    # To execute `aad-tool` you may want to add it to your system path
    environment.systemPackages = [
      himmelblau.packages.aad-tool
      # himmelblau.packages.o365 # <-- if you want the o365 suite with `teams-for-linux`
      # himmelblau.packages.sso # <-- if you use an other browser than firefox / chrome
    ];

    services.himmelblau.enable = true;
    # Not required. But you most certainly want to set `domain` and `pam_allow_groups`
    services.himmelblau.settings = {
        domain = "my.domain.net";
        pam_allow_groups = [ "ENTRA-GROUP-GUID-HERE" ];
        local_groups = [ "wheel" "docker" ];
    };
}
```

#### Nixos configurations

Classic NixOS configurations can use the `builtins.getFlake` function if they have enabled `flakes` compatability.

```nix
{lib, config, ...}:
let himmelblau = builtins.getFlake "github:himmelblau-idm/himmelblau";
in {
    imports = [ himmelblau.nixosModules.himmelblau ];

    # To execute `aad-tool` you may want to add `himmelblau` to your system path
    environment.systemPackages = [
      himmelblau.packages.aad-tool
      # himmelblau.packages.o365 # <-- if you want the o365 suite with `teams-for-linux`
      # himmelblau.packages.sso # <-- if you use an other browser than firefox / chrome
    ];

    services.himmelblau.enable = true;
    # Not required. But you most certainly want to set `domain` and `pam_allow_groups`
    services.himmelblau.settings = {
        domain = "my.domain.net";
        pam_allow_groups = [ "ENTRA-GROUP-GUID-HERE" ];
        local_groups = [ "wheel" "docker" ];
    };
}
```

#### Flake based configurations

Flake based configurations add this repository to their inputs and enable the service.

```nix
{
    inputs = {
        nixpkgs.url = "github:nixos/nixpkgs/nixos-unstable";
        himmelblau.url = "github:himmelblau-idm/himmelblau/main";
        himmelblau.inputs.nixpkgs.follows = "nixpkgs";
    };
    outputs = { self, nixpkgs, himmelblau }: {
        nixosModules.azureEntraId = { config, pkgs, lib, ... }: {
            imports = [ himmelblau.nixosModules.himmelblau ];
            environment.systemPackages = [
              himmelblau.packages."x86_64-linux".aad-tool
              # himmelblau.packages."x86_64-linux".o365 # <-- if you want the o365 suite with `teams-for-linux`
              # himmelblau.packages.sso # <-- if you use an other browser than firefox / chrome
            ];
            services.himmelblau = {
                enable = true;
                # Not required. But you most certainly want to set `domain` and `pam_allow_groups`
                settings = {
                    domain = "my.domain.net";
                    pam_allow_groups = [ "ENTRA-GROUP-GUID-HERE" ];
                    local_groups = [ "wheel" "docker" ];
                };
            };
        };
        nixosConfigurations."your-machine" = nixpkgs.lib.nixosSystem {
            system = "x86_64-linux";
            modules = [
                self.nixosModules.azureEntraId
                ./machines/your-machine/configuration.nix
            ];
        };
    };
}
```

### Portable Service and sysext DDIs

Signed [Discoverable Disk Images (DDIs)](https://uapi-group.org/specifications/specs/discoverable_disk_image/)
are published alongside the distribution packages. These can be used, for example,
on immutable systems where packages are not supported.

For each architecture, there is one
[**Portable Service DDI**](https://systemd.io/PORTABLE_SERVICES/), based on the
latest Fedora release (Rawhide excluded). It contains the service binaries, their
dependencies and runtime helpers, and their unit files.
The broker binary and user unit are included only
in the portable; its D-Bus activation file is included in both images so the host
session bus can activate the attached broker user service. The image permits both system
and user scopes: attach the `himmelblaud` and `himmelblau-hsm-pin-init` prefixes
for the system services, and the `himmelblau-broker` prefix separately for the
per-user session service.

Each distro/release/architecture also gets a **sysext DDI** containing
`aad-tool`, PAM and NSS modules, D-Bus integration config file, and more, using
each distribution's library paths and host libraries. Each sysext can be installed
on the respective distribution/release, as a companion to the distribution-agnostic
Portable Service DDI.

The available portable images, for x86-64 and arm64 respectively, are listed in these
SHA256SUMS files (with a corresponding SHA256SUMS.gpg signature to verify them) and
published (versioned) in the same directory, available for downloads:

```bash
$ wget -O- -q https://repo.himmelblau-idm.org/public/himmelblau/nightly/raw/versions/himmelblau-nightly-portable-x86-64/SHA256SUMS
beb53fcf425adddd48b008d47dfa61783e1c2efc3f84cb041127ccfcc8a7eef2 *himmelblaud_2026-11-19.060403367496-0b6793501f96-x86-64.raw
$ wget -O- -q https://repo.himmelblau-idm.org/public/himmelblau/nightly/raw/versions/himmelblau-nightly-portable-arm64/SHA256SUMS
d38a5b205f4e82a1514b5cbfbd28a6571b01ae05cc45de0447e5558fe4850c8e *himmelblaud_2026-11-19.060403367496-0b6793501f96-arm64.raw
```

sysext for each distribution and release, and again for x86-64 and arm64, are also
listed in distro-specific SHA256SUMS files with their nightly version strings:

```bash
$ wget -O- -q https://repo.himmelblau-idm.org/publ…28 tokens truncated…7377c39d99d2f73583fc4ef9f94cc8217519c3534cb *himmelblau_2026-11-19.060403367496-0b6793501f96-fedora44-x86-64.sysext.raw
$ wget -O- -q https://repo.himmelblau-idm.org/public/himmelblau/nightly/raw/versions/himmelblau-nightly-debian13-arm64-sysext/SHA256SUMS
24be393a0d2424a2ef4fa43cbdc5b51fa1066ec60154592553bab8334f685573 *himmelblau_2026-11-19.060403367496-0b6793501f96-debian13-arm64.sysext.raw
[...]
```

First, download the correct **sysext** for your host distribution, release and architecture into
`/var/lib/extensions/himmelblau.sysext.raw.v/`, and merge it to the host with
`systemd-sysext merge`.
Then, download the **Portable Service DDI** into `/var/lib/himmelblau-ddi/himmelblaud.v/`.

Then, attach the system units (requires privileges):


```bash
# portablectl attach --now  --enable --profile trusted /var/lib/himmelblau-ddi/himmelblaud.v/ himmelblaud himmelblau-hsm-pin-init
```

Attach the user units and enable periodic compliance checks (as your user):

```bash
$ portablectl --user attach --now --enable --profile trusted /var/lib/himmelblau-ddi/himmelblaud.v/ himmelblau-broker himmelblau-compliance-check
```

The user attach command requires systemd 260 or newer on the host and a
sufficiently recent kernel.
Automated updates of the images are WIP.

#### Configure PAM and NSS on the host

Choose the PAM setup appropriate for the host:

* **Debian/Ubuntu:** run `sudo pam-auth-update` and enable
  **Azure Entra Id authentication**, retaining local UNIX authentication.
* **Fedora/RHEL/Rocky/Amazon Linux using authselect:** inspect
  `sudo authselect current`, then select the shipped `himmelblau` profile.
  Append any required existing feature flags to the selection command; reconcile
  custom profiles or local modifications rather than forcing their replacement.

  ```bash
  sudo authselect select himmelblau
  sudo authselect apply-changes
  ```

  This profile configures **both PAM and NSS**.
* **openSUSE/SLE using pam-config:** run `sudo pam-config --add --himmelblau`.
* **Arch Linux or hosts with manually managed PAM:** preview the changes with
  `sudo aad-tool configure-pam`, then apply the reviewed changes with
  `sudo aad-tool configure-pam --really`.

#### Updating the images automatically with systemd-sysupdate

Each sysext includes a `himmelblau` systemd-sysupdate component under
`/usr/lib/sysupdate.himmelblau.d/`. Its two `.transfer` files update the
distribution-specific sysext and the portable image together, using the same
version, channel and architecture. This configuration requires systemd 257 or newer.
This lets the systemd-sysupdate daily run update himmelblau automatically.

As root on the target machine, initialize the local keyring from the system
keyring only if the local one does not already exist:

```bash
if [ ! -e /etc/systemd/import-pubring.pgp ]; then
    cp /usr/lib/systemd/import-pubring.pgp /etc/systemd/import-pubring.pgp
fi
```

Download the Himmelblau public signing key:

```bash
curl --fail --location --output himmelblau.asc \
    https://packages.himmelblau-idm.org/himmelblau.asc
gpg --show-keys --with-fingerprint himmelblau.asc
```

After confirming the fingerprint
`E87F D8D4 63A5 E481 4B9C DBA9 0CC0 D400 2C42 5E03`, import it into the
local systemd keyring without replacing existing keys:

```bash
gpg --no-default-keyring --keyring /etc/systemd/import-pubring.pgp \
    --import himmelblau.asc
```

The transfers keep three versions and protect the version of the installed
sysext. Images are staged in versioned directories:

* `/var/lib/himmelblau-ddi/himmelblaud.v/`
* `/var/lib/extensions/himmelblau.sysext.raw.v/`

For a manual update, run:

```bash
systemd-sysupdate --component=himmelblau list
systemd-sysupdate --component=himmelblau update
```

On hosts with systemd 262 or newer, the attached
`himmelblaud-sysupdate-notify.socket` handles completed updates of the `himmelblau`
component automatically whenever systemd-sysupdate is scheduled to run by its timer.
It refreshes the host sysexts, attaches or reattaches the broker and
compliance units for every running user manager and for the system instance.
Older OSes may have to run the merge/reattach operations manually.

## Demos

### Windows Hello on Linux via GDM

[![Azure Entra ID Authentication for openSUSE: Windows Hello on Linux!](img/hello.png)](https://www.youtube.com/watch?v=rSeHxs0JX58 "Azure Entra ID Authentication for openSUSE: Windows Hello on Linux!")

### MFA Authentication over SSH

[![Azure Entra ID MFA Authentication over SSH: Himmelblau](img/ssh.png)](https://www.youtube.com/watch?v=IAqC8FoYLGc "Azure Entra ID MFA Authentication over SSH: Himmelblau")

## Browser sign-in at the GDM login screen

Install `himmelblau-qr-greeter`, then set `enable_experimental_mfa = false` in
`himmelblau.conf`. Native Chromium or Google Chrome is **strongly recommended**
for browser sign-in. The DEB and RPM packages recommend a supported browser,
but installation and upgrades can proceed without one; the greeter falls back
to device authorization (DAG) authentication. Arch lists browsers as optional
dependencies, and Gentoo prints an installation recommendation. The NixOS
module does not install or require a browser.

Ubuntu's `chromium-browser` installs a Snap launcher which cannot run inside
the isolated greeter service. To enable browser sign-in on Ubuntu amd64,
optionally run this setup to install a native browser together with the packages:

```sh
sudo ./scripts/setup-greeter-ubuntu.sh ./himmelblau-qr-greeter_*.deb
```

Pass any other local Himmelblau DEBs on the same command line if they are
not available from your configured repository. The script explains the
browser setup and asks permission to add Google's signed Chrome APT repository.
An installed native browser or a native Chromium/Chrome candidate in the
configured APT repositories skips repository setup. Unattended setup without
either adds Google's repository; declining exits with an error without changing
repositories. Accepting installs Chrome and the requested packages, including
the services and tools needed by the greeter. Without arguments, it installs
`himmelblau-qr-greeter` from APT.
The Ubuntu setup requires amd64; other architectures need a native Chromium
package from a suitable repository.

This helper is optional: install or upgrade the packages directly with APT
to use DAG authentication without adding a browser repository.

On Arch, install `chromium`, `xorg-server-xvfb`, `xorg-xauth`, `libxtst` and
`acl`, then enable the socket with
`systemctl enable --now himmelblau-greeter-browser.socket`.

At the login screen, select or enter a cloud account. The greeter opens the
organization's sign-in page and shows its current origin. The identity
provider controls which authentication methods appear, including USB security
keys and phone passkeys. If the browser is unavailable or the user chooses
**Sign in using another device**, the usual device authorization flow is available.
Established Hello PINs still take priority when eligible.

For generic OIDC, register `oidc_redirect_uri` on the public client identified
by `app_id`. Enable the authorization code grant and S256 PKCE, and use a
query-mode response. The default redirect is `http://localhost:8765/callback`.
A generic provider also needs a device authorization flow. Set
`oidc_device_authorization_endpoint` if the provider supports that flow but
omits its endpoint from discovery. Entra ID uses the Microsoft broker redirect.

The service gives each sign-in its own browser profile and Xvfb display. The
profile is removed when the session ends. A udev rule grants the browser
access to FIDO security-key interfaces. Phone passkeys require a working
Bluetooth adapter, BlueZ, and identity-provider support.

## Device Authorization QR Behavior

When a device authorization response includes `verification_uri_complete`, Himmelblau shows that complete URL in the QR code so users can scan and continue sign-in without typing the user code. If the complete URL is not provided, the QR code falls back to `verification_uri` and the user code prompt remains required.

---

## Contributing

> **Note:** The packages you build here are from the current development branch and are intended for testing and evaluation. **Do not deploy to production.** Use a VM or a non-critical host.

### Build packages for your host distro

This detects your distro and builds the matching packages (inside a container).
Artifacts land in `./packaging/`.

[Docker BuildKit](https://docs.docker.com/build/buildkit/#getting-started) is required to enable cache volumes.

```bash
make
```

### Install the packages you just built

This installs whatever is already in `./packaging/`.

```bash
sudo make install
```

Under the hood, `make install` uses your system package manager (`apt`, `dnf`/`yum`,
`zypper`, or `pacman`) to install the locally built packages.

### Building for Other Distros (Optional)

You can also target specific distros explicitly.
Available targets (as of now):

- **DEB:** `ubuntu22.04` `ubuntu24.04` `ubuntu26.04` `debian12` `debian13`
- **RHEL family:** `rocky8` `rocky9` `rocky10` `fedora43` `fedora44` `fedora45` `rawhide`
- **SUSE:** `sle15sp7` `sle16` `tumbleweed`

Examples:

```bash
# Build Ubuntu 22.04 packages
make ubuntu22.04

# Build Rocky 9 packages
make rocky9

# Build openSUSE Tumbleweed packages
make tumbleweed
```

Packages will be written to `./packaging/`. You can then copy them to a target machine and install with the native package manager.

> **Note (SLE targets):** SLE 15 SP7 uses an official SP7 BCI development image
> with the public SP7 Backports and Backports Update repositories. SLE 16 uses
> its free BCI base with the Leap 16 OSS repository. No SCC credentials are
> required.

### Uninstall

```bash
sudo make uninstall   # removes installed Himmelblau packages
```

### Configure your instance

    vim /etc/himmelblau/himmelblau.conf

It's essential that you configure the `domains` option, otherwise
no users will be able to authenticate.

Run the daemon with:

    sudo systemctl start himmelblaud himmelblaud-tasks

Check systemd journal for errors.

Disable nscd

    systemctl stop nscd
    systemctl disable nscd
    systemctl mask nscd

Setup NSS

If `/etc/nsswitch.conf` is a symlink, configure NSS through its owner instead
of copying or editing the file below. The package helper leaves symlinks
alone. On authselect systems, the `himmelblau` profile supplies the NSS
entries. Check `authselect current` and `authselect check` after upgrading.
If an earlier install replaced the link with a regular file, back up local
changes and reconcile them with the selected profile before restoring it.
Reinstalling the NSS package does not reconstruct a lost link.

For a manually managed configuration, copy a vendor default only if the
local file is absent:

    test -e /etc/nsswitch.conf || test -L /etc/nsswitch.conf || cp /usr/etc/nsswitch.conf /etc/nsswitch.conf

    # vim /etc/nsswitch.conf
    passwd:     compat systemd himmelblau
    group:      compat systemd himmelblau
    shadow:     compat systemd himmelblau

Check that you can resolve a user with

    getent passwd <name>

Setup PAM

> **WARNING** only modify your PAM configuration if you are confident you understand
> the syntax. The following setup is meant as an example. Removing PAM modules from
> your stack may prevent you from authenticating to the host. Proceed with caution!

    old /etc/pam.d/{common-account,common-auth,common-password,common-session}
    cp /etc/pam.d/common-password-pc /etc/pam.d/common-password
    cp /etc/pam.d/common-auth-pc /etc/pam.d/common-auth
    cp /etc/pam.d/common-account-pc /etc/pam.d/common-account
    cp /etc/pam.d/common-session-pc /etc/pam.d/common-session

    # vim /etc/pam.d/common-auth
    auth        required      pam_env.so
    auth        [default=1 ignore=ignore success=ok] pam_localuser.so
    auth        sufficient    pam_himmelblau.so
    auth        sufficient    pam_unix.so nullok try_first_pass
    auth        required      pam_deny.so

    # vim /etc/pam.d/common-account
    account    [success=ok auth_err=die default=ignore] pam_himmelblau.so ignore_unknown_user
    account    sufficient    pam_unix.so
    account    required      pam_deny.so

    # vim /etc/pam.d/common-session
    session optional    pam_systemd.so
    session required    pam_limits.so
    session optional    pam_himmelblau.so
    session optional    pam_unix.so try_first_pass
    session optional    pam_umask.so
    session optional    pam_env.so

    # vim /etc/pam.d/common-password
    password	sufficient	pam_himmelblau.so ignore_unknown_user
    password        optional        pam_gnome_keyring.so    use_authtok
    password	sufficient	pam_unix.so	use_authtok nullok shadow try_first_pass
    password	required	pam_deny.so

---

## Developer Builds

If you need to generate a Himmelblau developer build (for advanced debugging with proxy traffic capture),
please see [`DEVELOPER-BUILDS.md`](./DEVELOPER-BUILDS.md) in this repository.

> 🚨 **Note:** Developer builds enable sensitive authentication traffic to be proxied for debugging.
> They are **never** intended for production environments.
