#!/usr/bin/env python3
"""Run in an RPM build container, with source /src and disposable output /fixtures.

Chrome payloads/keys are fixtures; the installed acquisition script and greeter
%pre are the production files. Only the download transport is replaced.
"""
import importlib.util
import itertools
import json
from pathlib import Path
import shutil
import subprocess as sp
import tempfile

root = Path('/fixtures')
root.mkdir(exist_ok=True)
keys = Path('/tmp/fixture-keys')
keys.mkdir(mode=0o700, exist_ok=True)
# Fresh local signing identities, unrelated to any production credentials.
for uid in ['Repository <repository@example.invalid>', 'Browser <browser@example.invalid>']:
    sp.run(['gpg', '--batch', '--homedir', str(keys), '--passphrase', '', '--quick-generate-key', uid, 'rsa2048', 'sign', '0'], check=True, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
fprs = [line.split(':')[9] for line in sp.check_output(['gpg', '--homedir', str(keys), '--with-colons', '--list-keys'], universal_newlines=True).splitlines() if line.startswith('fpr:')]
for name, fpr in zip(['repository', 'browser'], fprs):
    (root / (name + '.asc')).write_bytes(sp.check_output(['gpg', '--homedir', str(keys), '--armor', '--export', fpr]))


def sign(path, vendor=False):
    sp.run(['rpmsign', '--define', '_gpg_path ' + str(keys), '--define', '_gpg_name ' + fprs[int(vendor)], '--addsign', str(path)], check=True, stdout=sp.DEVNULL)


def package(name, version, fields='', script='', vendor=False):
    spec = root / 'fixture.spec'
    spec.write_text('''Name: NAME
Version: VERSION
Release: 1
Summary: Disposable packaging test fixture
License: MIT
AutoReqProv: no
FIELDS
%description
Not a real browser or desktop package.
%install
mkdir -p %{buildroot}/usr/share/greeter-package-test
echo VERSION >%{buildroot}/usr/share/greeter-package-test/NAME
SCRIPT
%files
/usr/share/greeter-package-test/NAME
'''.replace('NAME', name).replace('VERSION', str(version)).replace('FIELDS', fields).replace('SCRIPT', script))
    sp.run(['rpmbuild', '-bb', '--define', '_topdir /tmp/fixture-rpmbuild', str(spec)], check=True, stdout=sp.DEVNULL)
    source = next(Path('/tmp/fixture-rpmbuild/RPMS').glob('*/%s-%s-1.*.rpm' % (name, version)))
    target = root / source.name
    shutil.copyfile(source, target)
    sign(target, vendor)
    return target


# Build the real prerequisite with its real runtime requirements, replacing only
# its public key with our independent fixture browser key.
src = Path('/tmp/prereq-source')
(src / 'platform/rpm').mkdir(parents=True, exist_ok=True)
(src / 'scripts').mkdir()
shutil.copytree('/src/platform/rpm/greeter-prereq', src / 'platform/rpm/greeter-prereq')
shutil.copyfile(root / 'browser.asc', src / 'platform/rpm/greeter-prereq/google-linux-signing-key.asc')
shutil.copyfile('/src/LICENSE', src / 'LICENSE')
shutil.copyfile('/src/scripts/build_greeter_browser_prereq.py', src / 'scripts/build.py')
sp.run(['python3', str(src / 'scripts/build.py'), '--version', '2', '--output', str(root)], check=True, stdout=sp.DEVNULL)
helper = next(root.glob('himmelblau-qr-greeter-prereq-*.rpm'))
sign(helper)
module_spec = importlib.util.spec_from_file_location('builder', str(src / 'scripts/build.py'))
builder = importlib.util.module_from_spec(module_spec)
module_spec.loader.exec_module(builder)
provides = []
for requirement in builder.REQUIRES:
    if requirement.startswith('('): requirement = requirement[1:-1].split(' or ')[0]
    provides.append('Provides: ' + requirement)
runtime = package('fixture-browser-runtime', 1, '\n'.join(provides))
old = package('himmelblau-qr-greeter', 1)
metadata = Path('/src/src/qr-greeter/Cargo.toml').read_text().splitlines()
relationships = [json.loads(line.split(' = ', 1)[0]) for line in metadata if line.startswith('"(chromium or ')]
assert len(relationships) == 2
pre = Path('/src/src/qr-greeter/scripts/rpm-preinst').read_text()
greeter = package('himmelblau-qr-greeter', 2, 'Requires: ' + relationships[0] + '\nRecommends: ' + relationships[1], '%pre\n' + pre)
chromium = package('chromium', 2, 'Requires: fixture-browser-runtime')
chrome = package('google-chrome-stable', 2, 'Requires: fixture-browser-runtime', vendor=True)
future = package('google-chrome-stable', 3, 'Requires: fixture-browser-runtime', vendor=True)
wrong = package('google-chrome-stable', 4, 'Requires: fixture-browser-runtime')
missing = package('google-chrome-stable', 5, 'Requires: fixture-browser-runtime\nRequires: fixture-unavailable-runtime', vendor=True)
for name, browser in [('hidden', None), ('native', chromium), ('future', future)]:
    repo = root / ('repo-' + name)
    repo.mkdir(exist_ok=True)
    contents = [browser] if name == 'future' else [greeter, helper, runtime] + ([browser] if browser else [])
    for path in contents: shutil.copyfile(path, repo / path.name)
    sp.run(['createrepo_c', '--no-database', str(repo)], check=True, stdout=sp.DEVNULL)
(root / 'paths.json').write_text(json.dumps({name: str(path) for name, path in [('old', old), ('chrome', chrome), ('wrong', wrong), ('missing', missing)]}))
(root / 'curl').write_text('''#!/bin/sh
echo "$*" >>/tmp/fixture-browser-download
if [ "$FIXTURE_CASE" = offline ]; then exit 22; fi
while [ "$1" != --output ]; do shift; done
cp "$FIXTURE_BROWSER" "$2"
''')
(root / 'curl').chmod(0o755)
