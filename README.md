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

Add the appropriate repository for your version:

```shell
# For Leap 15.6 or SUSE Linux Enterprise 15 SP6:
sudo zypper ar https://download.opensuse.org/repositories/network:/idm/15.6/network:idm.repo

# For Leap 15.5 or SUSE Linux Enterprise 15 SP5:
sudo zypper ar https://download.opensuse.org/repositories/network:/idm/15.5/network:idm.repo
```

Then refresh and install:

```shell
sudo zypper ref && sudo zypper in himmelblau nss-himmelblau pam-himmelblau himmelblau-sso
```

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

These two are optional and need to be installed by you:

- `himmelblau.packages.<arch>.aad-tool`: The cli to interact with your daemon - you probably want to install it.
- `himmelblau.packages.<arch>.o365`: Installs `teams-for-linux` with shortcuts to the o365 suite

The Nix packages include TPM support. For TPM-backed HSM modes, the Himmelblau
module enables `security.tpm2.enable` by default and adds the daemon to the
configured TPM access group. An explicit `security.tpm2.enable = false;` overrides
this default. You can check TPM status with `sudo aad-tool tpm`.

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
A generic provider also needs a device authorization flow. Entra ID uses the Microsoft broker redirect.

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
- **SUSE:** `sle15sp6` `sle15sp7` `sle16` `tumbleweed`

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

> **Note (SLE targets):** SLE 15 SP6 uses the binary-compatible Leap 15.6 build
> root. SLE 15 SP7 uses an official SP7 BCI development image with the public
> SP7 Backports and Backports Update repositories. SLE 16 uses its free BCI base
> with the Leap 16 OSS repository. No SCC credentials are required.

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

    cp /usr/etc/nsswitch.conf /etc/nsswitch.conf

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
