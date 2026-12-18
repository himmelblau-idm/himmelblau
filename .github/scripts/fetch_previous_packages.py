#!/usr/bin/env python3
"""Download the latest signed 4.x release with a read-only Cloudsmith token.

Run in a disposable distro container. Credentials never enter package URLs,
command arguments, build layers, or the output directory.
"""
import argparse
import base64
import json
from functools import cmp_to_key
import os
from pathlib import Path
import re
import subprocess
import urllib.parse
import urllib.request

TARGETS = {'ubuntu26.04': ('deb', 'ubuntu', 'resolute'),
           'fedora44': ('rpm', 'fedora', '44')}
PACKAGES = ('himmelblau', 'nss-himmelblau')
BASE = 'https://dl.cloudsmith.io/basic/himmelblau/v_4'


def run(*args, capture=False):
    return subprocess.run(args, check=True, text=True, stdout=subprocess.PIPE if capture else None, timeout=600)


def release(version):
    # Cloudsmith DEBs use distro revisions such as 4.0.9-ubuntu26.04.
    # An epoch is packaging metadata; upstream prereleases remain ineligible.
    match = re.fullmatch(r'(?:[0-9]+:)?([0-9]+)\.([0-9]+)\.([0-9]+)(?:-[0-9A-Za-z.+~]+)?', version)
    if not match or re.search(r'-(?:rc|alpha|beta|pre)(?:[.0-9]|$)', version, re.I):
        return None
    return tuple(map(int, match.groups()))


def compare_versions(left, right, fmt):
    if fmt == 'deb':
        for operator, result in [('lt', -1), ('gt', 1)]:
            code = subprocess.run(['dpkg', '--compare-versions', left, operator, right], timeout=30).returncode
            if code == 0:
                return result
            if code != 1:
                raise RuntimeError('dpkg could not compare baseline versions')
        return 0
    import rpm
    def evr(value):
        epoch, colon, rest = value.partition(':')
        version, sep, revision = (rest if colon else value).rpartition('-')
        if not sep:
            version, revision = revision, ''
        return (epoch if colon else '0', version, revision)
    return rpm.labelCompare(evr(left), evr(right))


def select_version(versions, candidate, fmt='deb', candidate_native=None):
    ceiling = release(candidate)
    if ceiling is None or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', candidate):
        raise ValueError('Candidate workspace version must be a stable semantic version')
    available = sorted({v.strip() for v in versions if v.strip()})
    eligible = [v for v in available if release(v) is not None and release(v)[0] == 4]
    if not eligible:
        raise ValueError(f'No earlier stable 4.x package is available for this distro; '
                         f'candidate={candidate}, published={available!r}. '
                         'Use a newer candidate release; same-version reinstalls are not upgrades.')
    newest = max(map(release, eligible))
    if newest >= ceiling:
        raise ValueError(f'Latest published stable 4.x release {newest} is not older than candidate {candidate}; '
                         'bump the candidate version instead of choosing an older baseline')
    selected = max(eligible, key=cmp_to_key(lambda a, b: compare_versions(a, b, fmt)))
    native = candidate_native or candidate
    if release(native) != ceiling:
        raise ValueError('Built candidate version does not match the workspace release')
    if compare_versions(native, selected, fmt) <= 0:
        raise ValueError(f'Built candidate {native} is not newer than baseline {selected} in native package order')
    return selected


def available_versions(package, fmt):
    if fmt == 'deb':
        result = run('apt-cache', 'madison', package, capture=True).stdout
        return {line.split('|')[1].strip() for line in result.splitlines() if '|' in line}
    # dnf5 does not insert record separators for custom query formats.
    return set(run('dnf', 'repoquery', '--repo=himmelblau', '--available',
                   '--arch=x86_64', '--queryformat', '%{epoch}:%{version}-%{release}\\n',
                   package, capture=True).stdout.splitlines())


def verify_rpm(package):
    verification = run('rpmkeys', '--checksig', '--verbose', str(package), capture=True).stdout
    print(verification, end='', flush=True)
    # rpm 6 prints "OpenPGP ... signature"; rpm 4 uses "RSA/SHA256 Signature".
    # A digest-only OK is not a signature. The checked command also rejects
    # invalid signatures, digests, and unknown keys.
    if not re.search(r'\bsignature\b[^\n]*:\s*OK\s*$', verification, re.I | re.M):
        raise RuntimeError('Baseline RPM lacks a verified signature')


class PublicRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme != 'https':
            raise RuntimeError('Refusing a credential/download redirect outside HTTPS')
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        if redirected and urllib.parse.urlsplit(req.full_url).netloc != urllib.parse.urlsplit(newurl).netloc:
            redirected.remove_header('Authorization')
        return redirected


def download_key(token):
    auth = base64.b64encode(('token:' + token).encode()).decode()
    request = urllib.request.Request(BASE + '/gpg.key', headers={'Authorization': 'Basic ' + auth})
    try:
        with urllib.request.build_opener(PublicRedirect()).open(request, timeout=60) as response:
            return response.read()
    except Exception:
        raise RuntimeError('Cloudsmith signing-key download failed; credentials withheld') from None


def candidate_version(directory, fmt):
    versions = {}
    for package in sorted(directory.glob('*.' + fmt)):
        if fmt == 'deb':
            name = run('dpkg-deb', '--field', str(package), 'Package', capture=True).stdout.strip()
            version = run('dpkg-deb', '--field', str(package), 'Version', capture=True).stdout.strip()
        else:
            name = run('rpm', '-qp', '--qf', '%{NAME}', str(package), capture=True).stdout.strip()
            version = run('rpm', '-qp', '--qf', '%{EPOCHNUM}:%{VERSION}-%{RELEASE}', str(package), capture=True).stdout.strip()
        if name in PACKAGES:
            if name in versions:
                raise ValueError('Duplicate candidate package: ' + name)
            versions[name] = version
    if set(versions) != set(PACKAGES) or len(set(versions.values())) != 1:
        raise ValueError('Built daemon and NSS candidates must have the same native version')
    return versions[PACKAGES[0]]


def fetch(target, candidate, output, candidate_packages=None):
    token = os.environ.pop('CLOUDSMITH_ENTITLEMENT_TOKEN', '')
    if not token or any(c in token for c in '\n\r\"'):
        raise ValueError('Set CLOUDSMITH_ENTITLEMENT_TOKEN to a read-only v_4 entitlement token')
    fmt, distro, suite = TARGETS[target]
    output.mkdir(parents=True, exist_ok=False)
    credentials = []
    try:
        if fmt == 'deb':
            run('apt-get', 'update')
            run('apt-get', 'install', '-y', '--no-install-recommends', 'ca-certificates', 'gnupg')
        else:
            run('dnf', 'install', '-y', 'ca-certificates', 'dnf-plugins-core', 'python3-rpm')
        key = Path('/tmp/himmelblau-signing-key.asc')
        key.write_bytes(download_key(token))
        if fmt == 'deb':
            run('gpg', '--batch', '--yes', '--dearmor', '--output', '/tmp/himmelblau-signing-key.gpg', str(key))
            auth = Path('/etc/apt/auth.conf.d/himmelblau.conf')
            credentials.append(auth)
            auth.touch(mode=0o600)
            auth.write_text(f'machine dl.cloudsmith.io/basic/himmelblau/v_4 login token password {token}\n')
            repo = Path('/etc/apt/sources.list.d/himmelblau.list')
            credentials.append(repo)
            repo.write_text(f'deb [signed-by=/tmp/himmelblau-signing-key.gpg] {BASE}/deb/{distro} {suite} main\n')
            run('apt-get', 'update')
        else:
            repo = Path('/etc/yum.repos.d/himmelblau.repo')
            credentials.append(repo)
            repo.touch(mode=0o600)
            repo.write_text(f'[himmelblau]\nname=Himmelblau upgrade baseline\nbaseurl={BASE}/rpm/{distro}/{suite}/$basearch\nenabled=1\ngpgcheck=1\ngpgkey=file://{key}\nusername=token\npassword={token}\n')
        native = candidate_version(candidate_packages, fmt) if candidate_packages else candidate
        versions = [available_versions(package, fmt) for package in PACKAGES]
        print('Published daemon/NSS versions:', dict(zip(PACKAGES, map(sorted, versions))), flush=True)
        version = select_version(versions[0], candidate, fmt, native)
        if version not in versions[1]:
            raise ValueError(f'Latest daemon version {version} has no matching NSS package; refusing an older baseline')
        print(f'Downloading baseline {version} for {target}', flush=True)
        if fmt == 'deb':
            subprocess.run(['apt-get', 'download', *[f'{p}={version}' for p in PACKAGES]], cwd=output, check=True, timeout=600)
        else:
            run('rpm', '--import', str(key))
            run('dnf', 'download', '--repo=himmelblau', '--destdir', str(output), *[f'{p}-{version}.x86_64' for p in PACKAGES])
            for package in output.glob('*.rpm'):
                verify_rpm(package)
        files = sorted(output.glob('*.' + fmt))
        if len(files) != 2:
            raise RuntimeError('Baseline must contain exactly daemon and NSS packages')
        (output / 'baseline.json').write_text(json.dumps({'target': target, 'version': version}) + '\n')
    finally:
        for path in credentials:
            path.unlink(missing_ok=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('target', choices=TARGETS)
    parser.add_argument('candidate')
    parser.add_argument('output', type=Path)
    parser.add_argument('--candidate-packages', type=Path, required=True)
    args = parser.parse_args()
    fetch(args.target, args.candidate, args.output, args.candidate_packages)
