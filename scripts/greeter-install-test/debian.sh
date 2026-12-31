#!/bin/sh
# Run only in a disposable Debian/Ubuntu container with the repository at /source.
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq systemd gcc libc6-dev >/dev/null
gcc -shared -fPIC /source/scripts/greeter-install-test/nss-fail.c -o /lib/libnss_hbfail.so.2
sed -i 's/^group:.*/group: files hbfail/' /etc/nsswitch.conf
mkdir -p /tmp/pkg/DEBIAN /tmp/pkg/usr/lib/sysusers.d /tmp/pkg/usr/lib/systemd/system
cp /source/src/qr-greeter/system/*.socket /tmp/pkg/usr/lib/systemd/system/
cp /source/src/qr-greeter/system/himmelblau-greeter.conf /tmp/pkg/usr/lib/sysusers.d/
cp /source/src/qr-greeter/scripts/postinst /tmp/pkg/DEBIAN/postinst
chmod 755 /tmp/pkg/DEBIAN/postinst
cat > /tmp/pkg/DEBIAN/control <<'CONTROL'
Package: himmelblau-greeter-install-test
Version: 1
Architecture: all
Maintainer: Test <test@example.org>
Depends: systemd, systemd-sysusers | systemd-standalone-sysusers
Description: Greeter provisioning test fixture (no browser payload)
CONTROL
# Demonstrate that the original invocation can return zero without a group.
cp /tmp/pkg/usr/lib/sysusers.d/himmelblau-greeter.conf /tmp/baseline.conf
status=0
systemd-sysusers /tmp/baseline.conf || status=$?
echo "Baseline sysusers exit: $status"
if getent -s files group himmelblau-greeter; then
    echo 'Baseline created group (newer systemd tolerates NSS errors)'
    sed -i '/^himmelblau-greeter:/d' /etc/group /etc/gshadow
else
    echo 'Baseline left group absent'
fi
if getent -s files group himmelblau-greeter; then
    echo 'Test requires an absent group before installation' >&2
    exit 1
fi
# Install the actual postinst and sysusers definition through dpkg.
dpkg-deb --build /tmp/pkg /tmp/greeter.deb >/dev/null
dpkg -i /tmp/greeter.deb
getent -s files group himmelblau-greeter
gid=$(getent -s files group himmelblau-greeter | cut -d: -f3)
# Upgrade/reconfigure must preserve a pre-existing administrator-selected GID.
sed -i "s/himmelblau-greeter:x:$gid:/himmelblau-greeter:x:984:/" /etc/group
sed -i 's/Version: 1/Version: 2/' /tmp/pkg/DEBIAN/control
dpkg-deb --build /tmp/pkg /tmp/greeter.deb >/dev/null
dpkg -i /tmp/greeter.deb
test "$(getent -s files group himmelblau-greeter | cut -d: -f3)" = 984
dpkg-reconfigure -f noninteractive himmelblau-greeter-install-test
echo 'PASS: install, upgrade, reconfigure with failing NSS; existing GID preserved'
