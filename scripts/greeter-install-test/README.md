# Greeter group installation regression

Run from the repository root (Docker required):

```sh
for image in ubuntu:22.04 ubuntu:24.04 ubuntu:25.10 ubuntu:26.04 debian:12 debian:13; do
    docker run --rm -v "$PWD:/source:ro" "$image" \
        sh /source/scripts/greeter-install-test/debian.sh
done
```

The disposable container installs its distribution's systemd and compiler. A
small NSS fixture returns UNAVAIL/ECONNREFUSED for group lookups, modelling an
identity provider unavailable during package installation. It changes only the
container's group NSS configuration; local files remain first.

The test first runs the invocation shipped by #2164 and records whether the group
is absent. Newer systemd releases tolerate these NSS errors and create it;
the test removes any baseline group before installing the fixture. On Ubuntu 24.04 it prints `Failed to check if group
himmelblau-greeter already exists: Connection refused` but exits **zero**.
Consequently, `|| exit 1` cannot detect this failure.

It then builds and installs a minimal DEB with the actual updated maintainer
script, actual sysusers definition, and the production sysusers dependencies.
Installation must create the local group despite the failing NSS provider.
An upgrade and reconfiguration must preserve an existing GID of 984.
The fixture omits the browser, GNOME, and daemon payloads: this tests package
configuration and group provisioning, not a graphical login session or full
application dependency installation.

## Fix and validation plan

1. Use `systemd-sysusers --root=/` so service-group allocation consults the
   local account database independently of NSS. Honour DPKG_ROOT for staged
   configuration. Existing local GIDs remain authoritative.
2. Verify the local group entry before enabling the socket. Fail explicitly
   if sysusers returns success without creating it; retain propagation of
   nonzero errors, including in SUSE's generated script without `set -e`.
3. Run the container installation matrix and `make test-build-options`.
4. Validate a complete package in an Ubuntu 24.04 GDM VM before release:
   install on a fresh host, confirm the local group exists, and complete first
   browser sign-in without falling back to device authorization. Containers
   do not validate that graphical flow.

The unavailable provider in the user's installation cannot be identified
without the original logs. This reproduces the reported failure mechanism;
it does not establish which NSS provider produced their error.
