#!/usr/bin/env python3
"""Download a signed previous 4.x release with a read-only Cloudsmith token.

Run in a disposable distro container. Credentials never enter package URLs,
command arguments, build layers, or the output directory.
"""
import argparse
import base64
import json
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
    match = re.fullmatch(r'(\d+)\.(\d+)\.(\d+)(?:-[0-9][0-9A-Za-z.+]*)?', version)
    return tuple(map(int, match.groups())) if match else None


def select_version(versions, candidate):
    ceiling = release(candidate)
    if ceiling is None:
        raise ValueError('Candidate workspace version must be a stable semantic version')
    # Select an earlier upstream version, never reinstall the candidate version.
    eligible = {v.strip() for v in versions if release(v.strip()) is not None
                and release(v.strip())[0] == 4 and release(v.strip()) < ceiling}
    if not eligible:
        raise ValueError('No earlier stable 4.x package is available for this distro')
    return max(eligible, key=lambda v: (release(v), v))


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


def fetch(target, candidate, output):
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
            run('dnf', 'install', '-y', 'ca-certificates', 'dnf-plugins-core')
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
            versions = [line.split('|')[1].strip() for line in run('apt-cache', 'madison', 'himmelblau', capture=True).stdout.splitlines()]
        else:
            repo = Path('/etc/yum.repos.d/himmelblau.repo')
            credentials.append(repo)
            repo.touch(mode=0o600)
            repo.write_text(f'[himmelblau]\nname=Himmelblau upgrade baseline\nbaseurl={BASE}/rpm/{distro}/{suite}/$basearch\nenabled=1\ngpgcheck=1\ngpgkey=file://{key}\nusername=token\npassword={token}\n')
            versions = run('dnf', 'repoquery', '--repo=himmelblau', '--available', '--queryformat', '%{version}-%{release}', 'himmelblau', capture=True).stdout.splitlines()
        version = select_version(versions, candidate)
        print(f'Downloading baseline {version} for {target}', flush=True)
        if fmt == 'deb':
            subprocess.run(['apt-get', 'download', *[f'{p}={version}' for p in PACKAGES]], cwd=output, check=True, timeout=600)
        else:
            run('rpm', '--import', str(key))
            run('dnf', 'download', '--repo=himmelblau', '--destdir', str(output), *[f'{p}-{version}.x86_64' for p in PACKAGES])
            for package in output.glob('*.rpm'):
                verification = run('rpmkeys', '--checksig', '--verbose', str(package), capture=True).stdout
                if not re.search(r'Signature.*: OK', verification):
                    raise RuntimeError('Baseline RPM lacks a verified signature')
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
    args = parser.parse_args()
    fetch(args.target, args.candidate, args.output)
