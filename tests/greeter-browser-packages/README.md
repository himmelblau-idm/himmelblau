# Greeter pre-install package tests

The fixtures run the production greeter `%pre` and acquisition helper. Fake
Chromium/Chrome packages, public signing keys, and runtime capability providers
isolate package ordering and database behavior. Only the download transport is
replaced, inside disposable containers/VMs. These tests do not establish that a
real browser's library closure exists in every distro repository.

Build the fixtures once, then run each target with no container network:

```sh
docker build -t greeter-fixtures -f tests/greeter-browser-packages/Dockerfile.fixtures .
mkdir -p test-fixtures test-results
docker run --rm -v "$PWD:/src:ro" -v "$PWD/test-fixtures:/fixtures" greeter-fixtures python3 /src/tests/greeter-browser-packages/build-fixtures.py
docker build --build-arg TEST_IMAGE=rockylinux/rockylinux:9 -t greeter-runner -f tests/greeter-browser-packages/Dockerfile.runner .
docker run --rm --network none -v "$PWD:/src:ro" -v "$PWD/test-fixtures:/fixtures:ro" -v "$PWD/test-results:/results" greeter-runner
```

Repeat with Rocky 8/10, Fedora 43/44/45/Rawhide, Amazon Linux 2023, and Tumbleweed.
`results.json` checks first installation and upgrades for five cases:

- Native Chromium wins; the acquisition transport is never called.
- Hidden Chrome is acquired from `%pre`, signature verified against only the
  browser key, registered, and then upgraded independently using its signing key.
- Offline acquisition fails and leaves the previous greeter installed on upgrade.
- A package signed by the trusted *repository* key is rejected as a browser.
- A signed browser with an unavailable additional runtime fails its native RPM
  dependency check. No runtime dependency is installed through a child resolver.

Every case checks RPM database health and DNF/Zypper dependency health. The
production helper installs only the browser; its runtime prerequisites belong to
the outer transaction. `environment.json` records native tool versions. The test
runner uses a private Python interpreter on minimal images, while native package
managers retain their own distro libraries.

The pull request additionally records actual QEMU VM runs and real signed Chrome
installation on Rocky 9. See [the investigation](../../docs/greeter-browser-packaging.md)
for the Debian/Ubuntu limits and validation scope.
