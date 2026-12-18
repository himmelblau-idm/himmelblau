#!/bin/sh
set -eu
test -f /.dockerenv || { echo "Use a disposable Docker container" >&2; exit 1; }
export LC_ALL=C DEBIAN_FRONTEND=noninteractive
rm -f /etc/apt/sources.list.d/*
mkdir -p /repo/pool
cp /fixtures/deb-pool/* /repo/pool/
cp /fixtures/key.asc /usr/share/keyrings/himmelblau-fixture.asc
printf 'deb [signed-by=/usr/share/keyrings/himmelblau-fixture.asc] file:/repo ./\n' >/etc/apt/sources.list
stage() {
    cp /fixtures/deb-"$1"/* /repo/
    apt-get update
}
version() {
    actual=$(dpkg-query -W -f='${Status} ${Version}' "$1")
    test "$actual" = "install ok installed $2"
    printf 'VERIFIED %s %s\n' "$1" "$actual"
}

# Simulate an existing installation, before the browser requirement was added.
stage v1
apt-get install -y himmelblau-qr-greeter
version himmelblau-qr-greeter 1.0
stage hidden
if apt-get install -y himmelblau-qr-greeter; then
    echo 'ERROR: hidden browser unexpectedly resolved' >&2
    exit 1
fi
version himmelblau-qr-greeter 1.0
echo 'PASSED hidden dependency fails before upgrading existing greeter'

# Same repository, same trusted key, now publishes the missing provider.
stage v2
apt upgrade -y
version himmelblau-qr-greeter 2.0
version google-chrome-stable 150
version lab-browser-runtime 1.0
echo 'PASSED ordinary apt upgrade adds browser and its runtime dependency'

# Browser security updates are independent of Himmelblau package releases.
stage v3
apt-get upgrade -y
version himmelblau-qr-greeter 2.0
version google-chrome-stable 151
echo 'PASSED ordinary apt-get upgrade updates browser without a greeter update'

# Cold install uses the original native command too.
apt-get remove -y himmelblau-qr-greeter google-chrome-stable lab-browser-runtime
apt-get install -y himmelblau-qr-greeter
version himmelblau-qr-greeter 2.0
version google-chrome-stable 151
echo 'PASSED cold native installation resolves browser'

# An available Chromium candidate wins the DEB alternative over Chrome.
apt-get remove -y himmelblau-qr-greeter google-chrome-stable lab-browser-runtime
stage native
apt-get install -y himmelblau-qr-greeter
version chromium 150
if dpkg-query -W -f='${Status}' google-chrome-stable 2>/dev/null | grep -q 'install ok installed'; then
    echo 'ERROR: Chrome selected instead of available native Chromium' >&2
    exit 1
fi
echo 'PASSED native Chromium preference'
apt-get check
test -z "$(dpkg --audit)"
echo 'ALL_NATIVE_UPGRADE_TESTS_PASSED'
