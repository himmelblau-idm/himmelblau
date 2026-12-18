#!/bin/sh
set -eu
test -f /.dockerenv || { echo "Use a disposable Docker container" >&2; exit 1; }
export LC_ALL=C
if command -v zypper >/dev/null; then
    manager=zypper
    rm -f /etc/zypp/repos.d/*.repo /etc/zypp/services.d/*
    repos=/etc/zypp/repos.d
else
    manager=dnf
    rm -f /etc/yum.repos.d/*.repo
    repos=/etc/yum.repos.d
    printf '[main]\nreposdir=/etc/yum.repos.d\n' >/etc/dnf/dnf.conf
fi
mkdir -p "$repos" /repo
printf '[himmelblau-fixture]\nname=Existing signed Himmelblau repository\nbaseurl=file:///repo\nenabled=1\ngpgcheck=1\nrepo_gpgcheck=1\ngpgkey=file:///fixtures/key.asc\n' >"$repos/himmelblau-fixture.repo"
rpm --import /fixtures/key.asc
stage() {
    rm -rf /repo/*
    cp -r /fixtures/rpm-"$1"/* /repo/
    if [ "$manager" = zypper ]; then
        zypper --non-interactive refresh --force
    else
        dnf clean all
        dnf makecache --refresh -y
    fi
}
install_greeter() {
    if [ "$manager" = zypper ]; then zypper --non-interactive install -y himmelblau-qr-greeter; else dnf install -y himmelblau-qr-greeter; fi
}
upgrade() {
    if [ "$manager" = zypper ]; then zypper --non-interactive update -y; else dnf upgrade -y; fi
}
version() {
    actual=$(rpm -q --qf '%{VERSION}' "$1")
    test "$actual" = "$2"
    printf 'VERIFIED %s %s\n' "$1" "$actual"
}
stage v1
install_greeter
version himmelblau-qr-greeter 1.0
stage hidden
set +e
install_greeter
hidden_rc=$?
set -e
printf 'HIDDEN_INSTALL_RC=%s\n' "$hidden_rc"
version himmelblau-qr-greeter 1.0
if rpm -q chromium >/dev/null 2>&1; then
    echo 'ERROR: hidden browser unexpectedly installed' >&2
    exit 1
fi
echo 'PASSED hidden dependency fails before upgrading existing greeter'
stage v2
upgrade
version himmelblau-qr-greeter 2.0
version chromium 150
version lab-browser-runtime 1.0
echo 'PASSED ordinary native upgrade installs browser and runtime dependency'
stage v3
upgrade
version himmelblau-qr-greeter 2.0
version chromium 151
echo 'PASSED independent browser upgrade'
rpmkeys --checksig /repo/chromium-151-1.noarch.rpm
if [ "$manager" = zypper ]; then zypper --non-interactive verify; else dnf check; fi
echo 'ALL_NATIVE_UPGRADE_TESTS_PASSED'
