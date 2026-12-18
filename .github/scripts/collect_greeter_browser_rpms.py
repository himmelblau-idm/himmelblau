#!/usr/bin/env python3
"""Collect a verified native browser and extra-repository dependencies in CI.

Run only inside a disposable build container. Ordinary client machines install
the resulting repository packages with their unchanged native package manager.
"""
import glob
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET

from greeter_browser_build import GreeterBrowser


def run(argv):
    p = subprocess.run(['env', 'LC_ALL=C'] + argv, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, universal_newlines=True)
    if p.returncode:
        print(p.stdout, flush=True)
    return p


def checked(argv):
    p = run(argv)
    if p.returncode:
        raise RuntimeError('Browser collection command failed: ' + repr(argv))
    return p.stdout


def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'wb') as handle:
        handle.write(data)


def dnf_packages(provider, baseline, directory):
    # The native Python/DNF API lets us resolve from an empty RPM database.
    # Dependencies installed just to run the collector must not mask missing
    # client dependencies. Only imports from extra repositories are republished;
    # ordinary BaseOS/AppStream packages remain the client's distro's packages.
    import dnf
    with dnf.Base() as base:
        base.conf.read()
        base.conf.substitutions.update_from_etc(base.conf.installroot, base.conf.varsdir)
        base.conf.install_weak_deps = False
        base.conf.skip_if_unavailable = True
        base.read_all_repos()
        for repo in base.repos.iter_enabled():
            repo.skip_if_unavailable = True
        base.fill_sack(load_system_repo=False)
        base.install(provider)
        base.resolve()
        selected = [p for p in base.transaction.install_set
                    if p.reponame not in baseline or p.name == provider]
        if not any(p.name == provider for p in selected):
            raise RuntimeError('Native resolver did not select a browser package')
        base.download_packages(selected)
        paths = []
        for package in selected:
            target = directory / os.path.basename(package.localPkg())
            shutil.copyfile(package.localPkg(), str(target))
            paths.append(target)
        return paths


def zypper_packages(provider, baseline, directory):
    cache = directory / 'zypp-cache'
    # Resolve the complete dependency graph without the collector's installed
    # packages hiding requirements, but keep normal repositories and key trust.
    checked(['zypper', '--non-interactive', '--gpg-auto-import-keys',
             '--disable-system-resolvables', '--pkg-cache-dir', str(cache),
             'install', '--download-only', '--no-recommends', provider])
    paths = []
    for path in cache.rglob('*.rpm'):
        alias = path.relative_to(cache).parts[0]
        name = checked(['rpm', '-qp', '--qf', '%{NAME}', str(path)]).strip()
        if alias not in baseline or name == provider:
            target = directory / path.name
            shutil.copyfile(str(path), str(target))
            paths.append(target)
    if not paths:
        raise RuntimeError('Zypper did not download a browser dependency set')
    shutil.rmtree(str(cache))
    return paths


def seal(paths, provider, destination, directory):
    records = []
    for path in paths:
        verification = checked(['rpmkeys', '--checksig', str(path)])
        if 'signatures ok' not in verification.lower():
            raise RuntimeError('Source RPM signature was not verified: ' + path.name)
        values = checked(['rpm', '-qp', '--qf', '%{NAME}\n%{EPOCHNUM}\n%{VERSION}-%{RELEASE}\n%{ARCH}\n', str(path)]).splitlines()
        name, epoch, version, arch = values
        original_sha = hashlib.sha256(path.read_bytes()).hexdigest()
        # Cloudsmith signs unsigned imports with the repository's own key. An
        # old client must not need Google's/EPEL's key to install a new dependency.
        checked(['rpm', '--delsign', str(path)])
        records.append({'filename': path.name, 'name': name, 'epoch': epoch,
                        'version': version, 'architecture': arch,
                        'source_sha256': original_sha,
                        'sha256': hashlib.sha256(path.read_bytes()).hexdigest()})
    if not any(r['name'] == provider for r in records):
        raise RuntimeError('Browser payload missing from collected artifacts')
    # Publish prerequisites before the browser becomes a candidate on clients.
    records.sort(key=lambda record: (record['name'] == provider, record['name']))
    (directory / 'manifest.json').write_text(json.dumps(
        {'provider': provider, 'destination': destination, 'packages': records}, indent=2) + '\n')


def main():
    if not os.path.isfile('/.dockerenv'):
        raise SystemExit('Browser collection runs only in a disposable Docker container')
    target, destination, output = sys.argv[1:]
    directory = Path(output)
    directory.mkdir(parents=True, exist_ok=True)
    manager = 'zypper' if target.startswith('sle') else 'dnf'
    if manager == 'dnf':
        import dnf
        with dnf.Base() as base:
            base.conf.read()
            base.conf.substitutions.update_from_etc(base.conf.installroot, base.conf.varsdir)
            base.read_all_repos()
            baseline = {r.id for r in base.repos.iter_enabled()}
    else:
        result = checked(['zypper', '--xmlout', 'repos'])
        baseline = {r.get('alias') for r in ET.fromstring(result).iter('repo') if r.get('enabled') == '1'}
    browser = GreeterBrowser(manager, target, run, print, write)
    browser.prepare()
    provider = next((name for name in ['chromium', 'chromium-freeworld', 'google-chrome-stable']
                     if run(['rpm', '-q', name]).returncode == 0), None)
    if not provider:
        raise RuntimeError('Native browser sources exhausted; no provider can be published')
    paths = (zypper_packages if manager == 'zypper' else dnf_packages)(provider, baseline, directory)
    seal(paths, provider, destination, directory)


if __name__ == '__main__':
    main()
