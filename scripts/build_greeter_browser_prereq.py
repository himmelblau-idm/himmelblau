#!/usr/bin/env python3
"""Build the RPM-only runtime prerequisite used by the greeter's %pre script."""
import argparse
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

# These are Chrome's non-rpmlib runtime requirements, expressed as capabilities
# so DNF and Zypper choose their own distro/architecture packages. The outer
# transaction installs them before the greeter calls the prerequisite's helper.
# The downloaded RPM still performs its complete native dependency check.
REQUIRES = [
    '/bin/sh', '/usr/bin/curl', '/usr/bin/rpmkeys',
    '/usr/sbin/update-alternatives', 'ca-certificates', 'liberation-fonts',
    'wget', 'xdg-utils',
    '(libcurl.so()(64bit) or libcurl-gnutls.so.4()(64bit) or libcurl-nss.so.4()(64bit) or libcurl.so.4()(64bit))',
    '(libgtk-3.so.0()(64bit) or libgtk-4.so.1()(64bit))',
] + [name + '()(64bit)' for name in [
    'libX11.so.6', 'libXcomposite.so.1', 'libXdamage.so.1', 'libXext.so.6',
    'libXfixes.so.3', 'libXrandr.so.2', 'libasound.so.2', 'libatk-1.0.so.0',
    'libatk-bridge-2.0.so.0', 'libatspi.so.0', 'libc.so.6', 'libcairo.so.2',
    'libcups.so.2', 'libdbus-1.so.3', 'libdl.so.2', 'libexpat.so.1',
    'libgbm.so.1', 'libgcc_s.so.1', 'libgio-2.0.so.0', 'libglib-2.0.so.0',
    'libgobject-2.0.so.0', 'libm.so.6', 'libnspr4.so', 'libnss3.so',
    'libnssutil3.so', 'libpango-1.0.so.0', 'libpthread.so.0', 'libsmime3.so',
    'libudev.so.1', 'libvulkan.so.1', 'libxcb.so.1', 'libxkbcommon.so.0',
]]



def package_metadata():
    """Metadata for the OBS aggregate spec; share the runtime requirements."""
    return {"generate_rpm": {"requires": list(REQUIRES), "assets": [
        {"source": "platform/rpm/greeter-prereq/install-browser",
         "dest": "%{_prefix}/libexec/himmelblau-qr-greeter-install-browser", "mode": "755"},
        {"source": "platform/rpm/greeter-prereq/google-linux-signing-key.asc",
         "dest": "/usr/share/himmelblau/greeter-browser/google-linux-signing-key.asc", "mode": "644"},
        {"source": "LICENSE", "dest": "/usr/share/licenses/himmelblau-qr-greeter-prereq/LICENSE", "mode": "644"},
    ]}}


def build(version, release, output):
    for value in [version, release]:
        if not re.fullmatch(r'[A-Za-z0-9._+~^]+', value):
            raise ValueError('Invalid RPM version/release: ' + value)
    root = Path(__file__).resolve().parent.parent
    assets = root / 'platform/rpm/greeter-prereq'
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='himmelblau-prereq-') as directory:
        top = Path(directory)
        (top / 'SOURCES').mkdir()
        for source in [assets / 'install-browser', assets / 'google-linux-signing-key.asc', root / 'LICENSE']:
            shutil.copyfile(source, top / 'SOURCES' / source.name)
        spec = '''Name: himmelblau-qr-greeter-prereq
Version: VERSION
Release: RELEASE
Summary: Native browser acquisition prerequisites for the Himmelblau greeter
License: MPL-2.0
BuildArch: noarch
Source0: install-browser
Source1: google-linux-signing-key.asc
Source2: LICENSE
REQUIREMENTS
%description
Installs the runtime requirements and signed-browser acquisition helper used by
the greeter's pre-install script when no native Chromium or Chrome is available.
%install
install -Dm0755 %{SOURCE0} %{buildroot}/usr/libexec/himmelblau-qr-greeter-install-browser
install -Dm0644 %{SOURCE1} %{buildroot}/usr/share/himmelblau/greeter-browser/google-linux-signing-key.asc
install -Dm0644 %{SOURCE2} %{buildroot}/usr/share/licenses/himmelblau-qr-greeter-prereq/LICENSE
%files
/usr/libexec/himmelblau-qr-greeter-install-browser
/usr/share/himmelblau/greeter-browser/google-linux-signing-key.asc
%license /usr/share/licenses/himmelblau-qr-greeter-prereq/LICENSE
'''.replace('VERSION', version).replace('RELEASE', release).replace(
            'REQUIREMENTS', '\n'.join('Requires: ' + requirement for requirement in REQUIRES))
        spec_path = top / 'prereq.spec'
        spec_path.write_text(spec)
        subprocess.run(['rpmbuild', '-bb', '--define', '_topdir ' + str(top), str(spec_path)], check=True)
        packages = list((top / 'RPMS/noarch').glob('*.rpm'))
        if len(packages) != 1:
            raise RuntimeError('Expected one prerequisite RPM')
        destination = output / packages[0].name
        shutil.copyfile(packages[0], destination)
        print(destination)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version', required=True)
    parser.add_argument('--release', default='1')
    parser.add_argument('--output', default='target/generate-rpm')
    args = parser.parse_args()
    build(args.version, args.release, args.output)
