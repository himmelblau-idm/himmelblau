#!/usr/bin/env python3
"""Publish browser providers through the existing native package repositories.

Nothing in this module runs on client machines. APT/DNF/Zypper must see a real
browser in their initial repository metadata, including on ordinary upgrades.
"""
import argparse
import json
import os
from pathlib import Path
import platform
import subprocess
import time
import urllib.parse
import urllib.request


REPOSITORIES = ('himmelblau/nightly', 'himmelblau/v_3', 'himmelblau/v_4')
UBUNTU = ('ubuntu/jammy', 'ubuntu/noble', 'ubuntu/questing', 'ubuntu/resolute')
RPM_TARGETS = {
    'rocky8': ('rockylinux:8', 'el/8', 'dnf'),
    'rocky9': ('rockylinux:9', 'el/9', 'dnf'),
    'rocky10': ('rockylinux:10', 'el/10', 'dnf'),
    'amzn2023': ('amazonlinux:2023', 'amzn/2023', 'dnf'),
    'sle15sp7': ('registry.suse.com/bci/bci-base:15.7', 'sles/15', 'zypper'),
    'sle16': ('registry.suse.com/bci/bci-base:16.0', 'sles/16', 'zypper'),
}
GOOGLE_APT = {
    'name': 'Himmelblau greeter Chrome fallback',
    'upstream_url': 'https://dl.google.com/linux/chrome/deb/',
    'upstream_distribution': 'stable',
    'component': 'main',
    'distro_versions': list(UBUNTU),
    'mode': 'Proxy Only',
    'is_active': True,
    'verify_ssl': True,
    'gpg_key_url': 'https://dl.google.com/linux/linux_signing_key.pub',
    'gpg_verification': 'Reject Invalid',
    'auth_mode': 'None',
    'include_sources': False,
    'priority': 100,
}


class Cloudsmith:
    def __init__(self, key=None):
        self.key = key or os.environ.get('CLOUDSMITH_API_KEY')
        if not self.key:
            raise ValueError('CLOUDSMITH_API_KEY is required for repository administration')

    def request(self, path, method='GET', data=None):
        # Never follow redirects with the publishing credential.
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *args, **kwargs):
                return None
        request = urllib.request.Request(
            'https://api.cloudsmith.io/v1/' + path,
            data=json.dumps(data).encode() if data is not None else None,
            headers={'X-Api-Key': self.key, 'Content-Type': 'application/json'},
            method=method,
        )
        with urllib.request.build_opener(NoRedirect).open(request, timeout=60) as response:
            return json.load(response)

    def upstreams(self, repository):
        results = []
        page = 1
        while True:
            rows = self.request('repos/%s/upstream/deb/?page=%s&page_size=100' % (repository, page))
            results.extend(rows)
            if len(rows) < 100:
                return results
            page += 1


def ensure_apt_upstream(api, repository):
    if repository not in REPOSITORIES:
        raise ValueError('Unapproved package repository')
    path = 'repos/%s/upstream/deb/' % repository
    matches = [u for u in api.upstreams(repository) if u['name'] == GOOGLE_APT['name']]
    if len(matches) > 1:
        raise ValueError('Duplicate managed Chrome upstreams')
    if not matches:
        return api.request(path, 'POST', GOOGLE_APT)
    upstream = matches[0]
    different = any(
        (sorted(upstream.get(k, [])) != sorted(v) if k == 'distro_versions' else upstream.get(k) != v)
        for k, v in GOOGLE_APT.items()
    )
    if different:
        return api.request(path + upstream['slug_perm'] + '/', 'PATCH', GOOGLE_APT)
    return upstream


def configure_apt(api, repositories=REPOSITORIES, timeout=900):
    """Wait for ahead-of-time indexing before permitting greeter publication."""
    deadline = time.monotonic() + timeout
    for repository in repositories:
        upstream = ensure_apt_upstream(api, repository)
        while not upstream.get('available'):
            if time.monotonic() >= deadline:
                raise RuntimeError('Chrome upstream has not become available in ' + repository)
            time.sleep(10)
            upstream = api.request('repos/%s/upstream/deb/%s/' % (repository, upstream['slug_perm']))
        print('Native APT browser upstream available: ' + repository)


def publish_rpms(directory, repository, destination, api):
    """Upload verified imports so Cloudsmith signs with the EXISTING repo key.

    Proxying vendor-signed RPMs alone would require a new key on old clients.
    The collector verifies each source RPM, then removes its signature. Normal
    Cloudsmith upload signs the imported package using our repository key.
    """
    if repository not in REPOSITORIES:
        raise ValueError('Unapproved package repository')
    manifest = json.loads((directory / 'manifest.json').read_text())
    if manifest['destination'] != destination:
        raise ValueError('Artifact distribution does not match publication target')
    import hashlib
    for record in manifest['packages']:
        name = record['filename']
        if Path(name).name != name or not name.endswith('.rpm'):
            raise ValueError('Invalid browser artifact filename')
        path = directory / name
        if hashlib.sha256(path.read_bytes()).hexdigest() != record['sha256']:
            raise ValueError('Browser artifact checksum mismatch')
        query = 'format:rpm distribution:%s name:^%s$ version:^%s$' % (destination, record['name'], record['version'])
        endpoint = 'packages/%s/?%s' % (repository, urllib.parse.urlencode({'query': query, 'page_size': 500}))
        distro, release = destination.split('/')
        def matches():
            return [p for p in api.request(endpoint) if (
                p.get('format') == 'rpm' and p.get('name') == record['name']
                and p.get('version') == record['version']
                and (p.get('distro') or {}).get('slug') == distro
                and (p.get('distro_version') or {}).get('slug') == release
                and record['architecture'] in [a.get('name') for a in p.get('architectures', [])]
                and str(p.get('epoch') or '0') == str(record['epoch'])
            )]
        def ready(rows):
            return any(p.get('is_sync_completed') and p.get('is_sync_awaiting') is not True for p in rows)
        current = matches()
        if not current:
            subprocess.run(['cloudsmith', 'push', 'rpm', repository + '/' + destination,
                            str(path), '--no-republish', '--tags', 'greeter-browser-provider'], check=True)
        deadline = time.monotonic() + 1200
        while not ready(current):
            if time.monotonic() >= deadline:
                raise RuntimeError('Browser import did not synchronize: ' + name)
            current = matches()
            if not ready(current):
                time.sleep(10)


def collect_rpms(target, artifacts):
    image, destination, manager = RPM_TARGETS[target]
    if target == 'rocky8' and platform.machine() in ('aarch64', 'arm64'):
        raise ValueError('EL8 ARM builds are not supported')
    artifacts.mkdir(parents=True, exist_ok=True)
    tooling = Path(__file__).resolve().parent
    if manager == 'dnf':
        bootstrap = 'dnf -y install python3 ca-certificates rpm-sign dnf-plugins-core'
    else:
        bootstrap = 'zypper --non-interactive install -y python3 ca-certificates rpm-build'
        # SUSE can split ElementTree into a versioned stdlib XML package.
        bootstrap += (' && (python3 -c "import xml.etree.ElementTree"'
                      ' || zypper --non-interactive install -y "python$(python3 -c \'import sys; print(str(sys.version_info[0])+str(sys.version_info[1]))\')-xml"'
                      ' || zypper --non-interactive install -y python3-xml)')
    command = bootstrap + ' && exec python3 /tooling/collect_greeter_browser_rpms.py "$1" "$2" /artifacts'
    subprocess.run(['docker', 'run', '--rm', '--pull=always',
                    '-v', str(tooling) + ':/tooling:ro',
                    '-v', str(artifacts.resolve()) + ':/artifacts',
                    image, 'sh', '-ec', command, 'browser-collection', target, destination], check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['apt', 'collect', 'publish'])
    parser.add_argument('--repository', choices=REPOSITORIES)
    parser.add_argument('--destination')
    parser.add_argument('--artifacts', type=Path)
    parser.add_argument('--target', choices=sorted(RPM_TARGETS))
    args = parser.parse_args()
    if args.command == 'collect':
        if not (args.target and args.artifacts):
            parser.error('Collection requires target and artifacts')
        collect_rpms(args.target, args.artifacts)
        return
    api = Cloudsmith()
    if args.command == 'apt':
        configure_apt(api, [args.repository] if args.repository else REPOSITORIES)
    else:
        if not args.artifacts:
            parser.error('RPM publication requires artifacts')
        destination = args.destination or json.loads((args.artifacts / 'manifest.json').read_text())['destination']
        if destination not in {v[1] for v in RPM_TARGETS.values()}:
            parser.error('Unapproved browser destination')
        for repository in [args.repository] if args.repository else REPOSITORIES:
            publish_rpms(args.artifacts, repository, destination, api)


if __name__ == '__main__':
    main()
