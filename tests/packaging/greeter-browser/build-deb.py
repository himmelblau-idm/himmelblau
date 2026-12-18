from pathlib import Path
import hashlib
import shutil
import subprocess as s
import sys

ROOT = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parent
ROOT.mkdir(parents=True, exist_ok=True)
keydir = ROOT / 'signing'
keydir.mkdir(mode=0o700, exist_ok=True)
if not (ROOT / 'key.asc').exists():
    s.run(['gpg', '--homedir', str(keydir), '--batch', '--pinentry-mode', 'loopback', '--passphrase', '', '--quick-generate-key', 'Himmelblau fixture signing <fixture@example.invalid>', 'rsa2048', 'sign', '0'], check=True)
    with (ROOT / 'key.asc').open('wb') as f:
        s.run(['gpg', '--homedir', str(keydir), '--armor', '--export'], stdout=f, check=True)

def fingerprint(recipient):
    listing = s.check_output(['gpg', '--homedir', str(keydir), '--with-colons', '--list-keys', recipient], universal_newlines=True)
    return next(line.split(':')[9] for line in listing.splitlines() if line.startswith('fpr:'))

vendor = s.run(['gpg', '--homedir', str(keydir), '--list-keys', 'vendor@example.invalid'], stdout=s.DEVNULL, stderr=s.DEVNULL)
if vendor.returncode:
    s.run(['gpg', '--homedir', str(keydir), '--batch', '--pinentry-mode', 'loopback', '--passphrase', '', '--quick-generate-key', 'Browser vendor fixture <vendor@example.invalid>', 'rsa2048', 'sign', '0'], check=True)
import json
fingerprints = {'repository': fingerprint('fixture@example.invalid'), 'vendor': fingerprint('vendor@example.invalid')}
(ROOT / 'fingerprints.json').write_text(json.dumps(fingerprints))
for field, filename in [('repository', 'key.asc'), ('vendor', 'vendor-key.asc')]:
    with (ROOT / filename).open('wb') as handle:
        s.run(['gpg', '--homedir', str(keydir), '--armor', '--export', fingerprints[field]], stdout=handle, check=True)

pool = ROOT / 'deb-pool'
pool.mkdir(exist_ok=True)
records = {}
for name, version, deps in [
    ('himmelblau-qr-greeter', '1.0', ''),
    ('himmelblau-qr-greeter', '2.0', 'chromium (>= 1) | google-chrome-stable'),
    ('google-chrome-stable', '150', 'lab-browser-runtime (= 1.0)'),
    ('google-chrome-stable', '151', 'lab-browser-runtime (= 1.0)'),
    ('chromium', '150', 'lab-browser-runtime (= 1.0)'),
    ('lab-browser-runtime', '1.0', ''),
]:
    build = ROOT / 'deb-build' / (name + '-' + version)
    (build / 'DEBIAN').mkdir(parents=True, exist_ok=True)
    control = 'Package: %s\nVersion: %s\nArchitecture: all\nMaintainer: Fixture <fixture@example.invalid>\n' % (name, version)
    if deps:
        control += 'Depends: ' + deps + '\n'
    control += 'Description: Native repository solver fixture; not a real browser\n'
    (build / 'DEBIAN/control').write_text(control)
    payload = build / 'usr/share/himmelblau-native-fixture' / name
    payload.parent.mkdir(parents=True, exist_ok=True)
    payload.write_text('fixture ' + version + '\n')
    filename = name + '_' + version + '_all.deb'
    s.run(['dpkg-deb', '--root-owner-group', '--build', str(build), str(pool / filename)], check=True, stdout=s.DEVNULL)
    data = (pool / filename).read_bytes()
    records[(name, version)] = control + 'Filename: pool/' + filename + '\nSize: ' + str(len(data)) + '\nSHA256: ' + hashlib.sha256(data).hexdigest() + '\n'

greeter1 = ('himmelblau-qr-greeter', '1.0')
greeter2 = ('himmelblau-qr-greeter', '2.0')
runtime = ('lab-browser-runtime', '1.0')
stages = {
    'v1': [greeter1],
    'hidden': [greeter2, runtime],
    'v2': [greeter2, runtime, ('google-chrome-stable', '150')],
    'v3': [greeter2, runtime, ('google-chrome-stable', '151')],
    'native': [greeter2, runtime, ('chromium', '150'), ('google-chrome-stable', '150')],
}
for name, selected in stages.items():
    repo = ROOT / ('deb-' + name)
    repo.mkdir(exist_ok=True)
    (repo / 'Packages').write_text('\n'.join(records[key] for key in selected))
    with (repo / 'Release').open('wb') as f:
        s.run(['apt-ftparchive', '-o', 'APT::FTPArchive::Release::Origin=Himmelblau fixture', '-o', 'APT::FTPArchive::Release::Label=Himmelblau fixture', 'release', '.'], cwd=repo, stdout=f, check=True)
    s.run(['gpg', '--homedir', str(keydir), '--batch', '--yes', '--local-user', fingerprints['repository'], '--clearsign', '--output', str(repo / 'InRelease'), str(repo / 'Release')], check=True)
