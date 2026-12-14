#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

# Run before apt/dpkg: maintainer scripts cannot install dependencies while
# the package manager holds its locks (and dependencies precede postinst).
. /etc/os-release
if [ "$ID" != ubuntu ]; then
    echo 'This setup supports Ubuntu only.' >&2
    exit 1
fi
if [ "$(id -u)" != 0 ]; then
    echo "Run with sudo: $0 [local greeter .deb and other package paths]" >&2
    exit 1
fi
if [ "$#" -eq 0 ]; then
    set -- himmelblau-qr-greeter
fi
for browser in /usr/bin/chromium /usr/bin/google-chrome-stable /usr/bin/google-chrome /usr/bin/chromium-freeworld /usr/lib64/chromium-browser/chromium-browser; do
    if [ -x "$browser" ]; then
        case "$(readlink -f "$browser")" in /snap/*|/usr/bin/snap) continue ;; esac
        exec apt-get install -y "$@"
    fi
done
# Only real package candidates count: Ubuntu's unversioned virtual chromium
# provide from chromium-browser is a Snap wrapper, not a chromium candidate.
for browser_package in chromium google-chrome-stable; do
    candidate=$(LC_ALL=C apt-cache policy "$browser_package" | awk '/Candidate:/ {print $2; exit}')
    if [ -n "$candidate" ] && [ "$candidate" != '(none)' ]; then
        exec apt-get install -y "$browser_package" "$@"
    fi
done
if [ "$(dpkg --print-architecture)" != amd64 ]; then
    echo 'No native browser package available; Google Chrome supports Ubuntu amd64 only.' >&2
    exit 1
fi
if [ "${DEBIAN_FRONTEND:-}" = noninteractive ] || [ ! -t 0 ]; then
    echo 'Native Chromium or Chrome is required. Run this setup interactively to authorize the Google Chrome repository.' >&2
    exit 1
fi
cat <<'NOTICE'
Ubuntu's Chromium package is a Snap launcher and cannot run in the isolated
GDM sign-in service. This feature requires a native Chromium browser.
This setup will add Google's signing key and Google Chrome APT repository,
refresh APT, and install google-chrome-stable together with the greeter.
Google Chrome is third-party software subject to Google's terms.
Declining stops setup with an error and leaves the repositories unchanged.
NOTICE
printf 'Allow adding the Google Chrome repository and installing Chrome? [y/N] '
read -r consent || exit 1
case "$consent" in y|Y|yes|YES) ;; *) echo 'Setup declined.' >&2; exit 1 ;; esac

apt-get install -y ca-certificates curl gnupg
# Reuse an existing administrator-configured Chrome source, avoiding
# conflicting Signed-By settings for the same APT repository.
if ! grep -qsE '^[^#]*dl\.google\.com/linux/chrome/deb' \
    /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; then
setup_tmp=$(mktemp -d)
trap 'rm -rf "$setup_tmp"' EXIT HUP INT TERM
curl --fail --silent --show-error --location \
    https://dl.google.com/linux/linux_signing_key.pub -o "$setup_tmp/google.pub"
gpg --batch --yes --dearmor --output "$setup_tmp/google.gpg" "$setup_tmp/google.pub"
install -D -m 0644 "$setup_tmp/google.gpg" /usr/share/keyrings/himmelblau-google-chrome.gpg
cat > /etc/apt/sources.list.d/himmelblau-google-chrome.sources <<'SOURCE'
Types: deb
URIs: https://dl.google.com/linux/chrome/deb/
Suites: stable
Components: main
Architectures: amd64
Signed-By: /usr/share/keyrings/himmelblau-google-chrome.gpg
SOURCE
fi
apt-get update
apt-get install -y google-chrome-stable "$@"
