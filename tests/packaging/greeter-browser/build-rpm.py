from pathlib import Path
import json
import shutil
import subprocess as s

root = Path('/fixtures')
keydir = Path('/tmp/fixture-keys')
keydir.mkdir(mode=0o700, exist_ok=True)
for name in ['pubring.kbx', 'trustdb.gpg', 'private-keys-v1.d']:
    source = root / 'signing' / name
    target = keydir / name
    if source.is_dir():
        shutil.copytree(source, target, dirs_exist_ok=True)
    else:
        shutil.copyfile(source, target)
repo_key = json.loads((root / 'fingerprints.json').read_text())['repository']
vendor_key = json.loads((root / 'fingerprints.json').read_text())['vendor']


def sign(path, key):
    s.run(['rpmsign', '--define', '_gpg_name ' + key, '--define', '_gpg_path ' + str(keydir), '--addsign', str(path)], check=True, stdout=s.DEVNULL)


packages = {}
for name, version, dependency, key in [
    ('himmelblau-qr-greeter', '1.0', '', repo_key),
    ('himmelblau-qr-greeter', '2.0', 'Requires: (chromium or chromium-freeworld or google-chrome-stable)', repo_key),
    ('chromium', '150', 'Requires: lab-browser-runtime = 1.0-1', vendor_key),
    ('chromium', '151', 'Requires: lab-browser-runtime = 1.0-1', vendor_key),
    ('lab-browser-runtime', '1.0', '', vendor_key),
    ('epel-release', '99', '', repo_key),
    ('lab-os-base', '1.0', 'Provides: glibc', repo_key),
]:
    payload = '''mkdir -p %{buildroot}/usr/share/himmelblau-native-fixture
printf fixture >%{buildroot}/usr/share/himmelblau-native-fixture/NAME
'''.replace('NAME', name)
    files = '/usr/share/himmelblau-native-fixture/' + name
    if name == 'epel-release':
        payload += '''mkdir -p %{buildroot}/etc/yum.repos.d
cat >%{buildroot}/etc/yum.repos.d/epel.repo <<'EOF'
[epel]
name=Vendor fixture
baseurl=file:///fixtures/$browser_fixture
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=file:///fixtures/vendor-key.asc
EOF
mkdir -p %{buildroot}/etc/dnf/vars
printf upstream-rpm >%{buildroot}/etc/dnf/vars/browser_fixture
'''
        files += '\n/etc/yum.repos.d/epel.repo\n/etc/dnf/vars/browser_fixture'
    spec = '''Name: %s
Version: %s
Release: 1
Summary: Native upgrade fixture, not a real browser
License: MIT
BuildArch: noarch
AutoReqProv: no
%s
%%description
Controlled native package-manager test fixture; not a real browser.
%%install
%s
%%files
%s
''' % (name, version, dependency, payload, files)
    path = root / ('fixture-' + name + '-' + version + '.spec')
    path.write_text(spec)
    s.run(['rpmbuild', '-bb', '--define', '_topdir /tmp/rpmbuild', str(path)], check=True, stdout=s.DEVNULL)
    rpm = Path('/tmp/rpmbuild/RPMS/noarch/%s-%s-1.noarch.rpm' % (name, version))
    sign(rpm, key)
    saved = root / ('%s-%s-1.noarch.rpm' % (name, version))
    shutil.copyfile(rpm, saved)
    packages[(name, version)] = saved


def repo(name, selected, signing_key, resign=False):
    directory = root / name
    directory.mkdir(exist_ok=True)
    for item in selected:
        source = packages[item]
        target = directory / source.name
        shutil.copyfile(source, target)
        if resign:
            s.run(['rpm', '--delsign', str(target)], check=True)
            sign(target, signing_key)
    s.run(['createrepo_c', '--update', str(directory)], check=True, stdout=s.DEVNULL)
    s.run(['gpg', '--homedir', str(keydir), '--batch', '--yes', '--local-user', signing_key,
           '--armor', '--detach-sign', str(directory / 'repodata/repomd.xml')], check=True)


g1 = ('himmelblau-qr-greeter', '1.0')
g2 = ('himmelblau-qr-greeter', '2.0')
runtime = ('lab-browser-runtime', '1.0')
repo('rpm-base', [('epel-release', '99')], repo_key)
repo('rpm-os-base', [('lab-os-base', '1.0')], repo_key)
repo('upstream-rpm', [('chromium', '150'), runtime], vendor_key)
repo('rpm-v1', [g1], repo_key)
repo('rpm-hidden', [g2, runtime], repo_key, resign=True)
repo('rpm-v2', [g2, runtime, ('chromium', '150')], repo_key, resign=True)
repo('rpm-v3', [g2, runtime, ('chromium', '151')], repo_key, resign=True)
