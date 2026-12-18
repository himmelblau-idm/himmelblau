#!/usr/bin/env python3
"""Prepare a native greeter browser BEFORE invoking the package resolver.

Called automatically by make install and embedded in the published bootstrapper.
Never call this from a package maintainer script: resolution has already happened.
Python 3.6 compatible for EL8. All privileged operations can use installer adapters.
"""
import glob
import os
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import urllib.request
import xml.etree.ElementTree as ET


class GreeterBrowser:
    def __init__(self, manager, target, run, warn, write, info=None):
        self.manager, self.target = manager, target
        self.run, self.warn, self.write = run, warn, write
        self.info = info if info is not None else self.os_release()

    @staticmethod
    def os_release():
        info = {}
        try:
            with open('/etc/os-release') as handle:
                for line in handle:
                    key, sep, value = line.strip().partition('=')
                    if sep:
                        info[key] = value.strip('\"\'')
        except OSError:
            pass
        return info

    def call(self, argv):
        try:
            return self.run(['env', 'LC_ALL=C'] + argv)
        except Exception as err:
            # Privilege/logging adapters may use custom command-error classes.
            self.warn('Browser preparation: %s' % err)
            return subprocess.CompletedProcess(argv, 1, '')

    def install(self, *packages):
        if self.manager == 'apt':
            cmd = ['env', 'DEBIAN_FRONTEND=noninteractive', 'apt-get', '-o', 'Dpkg::Options::=--force-confdef', '-o', 'Dpkg::Options::=--force-confold', 'install', '-y']
        elif self.manager == 'zypper':
            cmd = ['zypper', '--non-interactive', 'install', '-y']
        else:
            cmd = [self.manager, '--setopt=*.skip_if_unavailable=True', 'install', '-y']
        return self.call(cmd + list(packages)).returncode == 0

    def refresh(self):
        if self.manager == 'apt':
            self.call(['apt-get', 'update'])
        elif self.manager == 'zypper':
            self.call(['zypper', '--non-interactive', '--gpg-auto-import-keys', 'refresh'])
        else:
            self.call([self.manager, '--setopt=*.skip_if_unavailable=True', 'makecache', '--refresh', '-y'])

    def installed(self):
        for name in ('chromium', 'chromium-freeworld', 'google-chrome-stable'):
            if self.manager == 'apt':
                p = self.call(['dpkg-query', '-W', '-f=${Status}', name])
                if p.returncode == 0 and (p.stdout or '').strip() == 'install ok installed':
                    return True
            elif self.call(['rpm', '-q', name]).returncode == 0:
                return True
        return False

    def candidate(self, name):
        if self.manager == 'apt':
            # Only a real candidate counts. Ubuntu's Snap wrapper Provides:
            # chromium is unversioned and cannot satisfy the greeter dependency.
            p = self.call(['apt-cache', 'policy', name])
            return p.returncode == 0 and bool(re.search(r'^\s*Candidate:\s+(?!\(none\))\S+', p.stdout or '', re.M))
        if self.manager == 'zypper':
            p = self.call(['zypper', '--non-interactive', '--xmlout', 'search', '--match-exact', '--type', 'package', name])
            try:
                return any(e.get('name') == name for e in ET.fromstring(p.stdout or '').iter('solvable'))
            except ET.ParseError:
                return False
        return self.call([self.manager, '--setopt=*.skip_if_unavailable=True', '-q', 'list', '--available', name]).returncode == 0

    def native(self):
        for name in ('chromium', 'chromium-freeworld'):
            if self.candidate(name) and self.install(name):
                return True
        return False

    def dnf_repo_option(self, name, option, value):
        setting = name + '.' + option + '=' + value
        if self.call([self.manager, 'config-manager', 'setopt', setting]).returncode:
            self.call([self.manager, 'config-manager', '--save', '--setopt=' + setting])

    def enable_dnf_repo(self, name):
        # DNF5 and DNF4 use different config-manager syntax. Missing repositories
        # and unavailable plugins are nonfatal; release packages are tried next.
        if self.call([self.manager, 'config-manager', 'setopt', name + '.enabled=1']).returncode == 0:
            return
        self.call([self.manager, 'config-manager', '--set-enabled', name])

    def rpm_native_repositories(self):
        distro = self.info.get('ID', '')
        major = self.info.get('VERSION_ID', '').split('.')[0]
        if self.target.startswith('rocky') or distro in ('rhel', 'rocky', 'almalinux', 'ol', 'oracle', 'oraclelinux', 'centos', 'centos_stream', 'centos-stream'):
            if major not in ('8', '9', '10'):
                return False
            # EPEL Chromium dependencies can also require the distro's builder
            # repository. Use the vendor's tooling and existing signing setup.
            self.install('dnf-plugins-core')
            for repo in ('powertools' if major == '8' else 'crb', 'ol%s_codeready_builder' % major):
                self.enable_dnf_repo(repo)
            if distro == 'rhel':
                arch = self.call(['rpm', '--eval', '%{_arch}']).stdout.strip()
                if re.match(r'^[a-zA-Z0-9_]+$', arch):
                    self.call(['subscription-manager', 'repos', '--enable=codeready-builder-for-rhel-%s-%s-rpms' % (major, arch)])
            release = 'oracle-epel-release-el' + major if distro in ('ol', 'oracle', 'oraclelinux') else 'epel-release'
            had_release = self.call(['rpm', '-q', release]).returncode == 0
            if not self.install(release):
                self.install('https://dl.fedoraproject.org/pub/epel/epel-release-latest-%s.noarch.rpm' % major)
            repo = 'ol%s_developer_EPEL' % major if distro in ('ol', 'oracle', 'oraclelinux') else 'epel'
            self.enable_dnf_repo(repo)
            if not had_release:
                # A newly added, unreachable optional repo must not prevent the
                # final greeter transaction from using another browser provider.
                self.dnf_repo_option(repo, 'skip_if_unavailable', 'True')
        elif self.target == 'amzn2023' or distro == 'amzn':
            # AL2023 is not EPEL binary compatible. SPAL is its native rebuild.
            had_release = self.call(['rpm', '-q', 'spal-release']).returncode == 0
            self.install('dnf-plugins-core')
            self.install('spal-release')
            self.enable_dnf_repo('amazonlinux-spal')
            if not had_release:
                self.dnf_repo_option('amazonlinux-spal', 'skip_if_unavailable', 'True')
        elif self.target.startswith('fedora') or self.target == 'rawhide':
            if not self.install('dnf5-plugins'):
                self.install('dnf-plugins-core')
            for repo in ('fedora', 'updates', 'rawhide'):
                self.enable_dnf_repo(repo)
        elif self.manager == 'zypper':
            version = self.info.get('VERSION_ID', '')
            arch = self.call(['rpm', '--eval', '%{_arch}']).stdout.strip()
            service_pack = re.match(r'^15(?:\.|-SP)([67])$', version, re.I)
            if service_pack:
                sp = service_pack.group(1)
                connected = self.call(['SUSEConnect', '-p', 'PackageHub/15.%s/%s' % (sp, arch)])
                if connected.returncode == 0:
                    self.refresh()
                    if self.native():
                        return True
                # These are the same public SLE Backports used by our builds.
                base = 'https://download.opensuse.org/repositories/openSUSE:/Backports:/SLE-15-SP' + sp
                for suffix, alias in (('/standard/', 'himmelblau-browser-backports'), (':/Update/standard/', 'himmelblau-browser-backports-update')):
                    self.call(['zypper', '--non-interactive', 'addrepo', '--refresh', base + suffix, alias])
            elif re.match(r'^16(?:\.\d+)?$', version):
                version = version if '.' in version else version + '.0'
                connected = self.call(['SUSEConnect', '-p', 'PackageHub/%s/%s' % (version, arch)])
                if connected.returncode == 0:
                    self.refresh()
                    if self.native():
                        return True
                prefix = 'ports/aarch64/' if arch == 'aarch64' else ''
                self.call(['zypper', '--non-interactive', 'addrepo', '--refresh', 'https://download.opensuse.org/' + prefix + 'distribution/leap/' + version + '/repo/oss/', 'himmelblau-browser-oss'])
            elif self.target == 'tumbleweed' or self.info.get('ID') == 'opensuse-tumbleweed':
                prefix = 'ports/aarch64/' if arch == 'aarch64' else ''
                self.call(['zypper', '--non-interactive', 'addrepo', '--refresh', 'https://download.opensuse.org/' + prefix + 'tumbleweed/repo/oss/', 'himmelblau-browser-oss'])
            else:
                return False
        else:
            return False
        self.refresh()
        return self.native()

    @staticmethod
    def fetch(url, destination):
        # Use system TLS trust, a bounded connection timeout, and streaming IO.
        context = ssl.create_default_context()
        if not ssl.get_default_verify_paths().cafile and not os.environ.get('SSL_CERT_FILE'):
            for bundle in ('/etc/pki/tls/certs/ca-bundle.crt', '/etc/ssl/ca-bundle.pem', '/var/lib/ca-certificates/ca-bundle.pem'):
                if os.path.isfile(bundle):
                    context.load_verify_locations(cafile=bundle)
                    break
        with urllib.request.urlopen(url, timeout=30, context=context) as source:
            if not source.geturl().startswith('https://'):
                raise ValueError('Browser download redirected outside HTTPS')
            with open(destination, 'wb') as output:
                shutil.copyfileobj(source, output)

    def google_repository(self, arch):
        try:
            with tempfile.TemporaryDirectory(prefix='himmelblau-browser-key-') as directory:
                key = os.path.join(directory, 'google.asc')
                self.fetch('https://dl.google.com/linux/linux_signing_key.pub', key)
                with open(key, 'rb') as source:
                    data = source.read(512 * 1024)
                if not data.startswith(b'-----BEGIN PGP PUBLIC KEY BLOCK-----'):
                    raise ValueError('Invalid Google signing key')
                if self.manager == 'apt':
                    paths = ['/etc/apt/sources.list'] + glob.glob('/etc/apt/sources.list.d/*.list') + glob.glob('/etc/apt/sources.list.d/*.sources')
                    for path in paths:
                        try:
                            with open(path) as source:
                                if any('dl.google.com/linux/chrome/deb' in line and not line.lstrip().startswith('#') for line in source):
                                    self.refresh()
                                    return self.candidate('google-chrome-stable') and self.install('google-chrome-stable')
                        except OSError:
                            pass
                    key_path = '/etc/apt/keyrings/himmelblau-google-chrome.asc'
                    if self.call(['install', '-d', '-m', '0755', os.path.dirname(key_path)]).returncode:
                        return False
                    self.write(key_path, data)
                    self.write('/etc/apt/sources.list.d/himmelblau-google-chrome.sources', ('Types: deb\nURIs: https://dl.google.com/linux/chrome/deb/\nSuites: stable\nComponents: main\nArchitectures: %s\nSigned-By: %s\n' % (arch, key_path)).encode())
                else:
                    os.chmod(directory, 0o755)
                    os.chmod(key, 0o644)
                    if self.call(['rpm', '--import', key]).returncode != 0:
                        return False
                    directory = '/etc/zypp/repos.d' if self.manager == 'zypper' else '/etc/yum.repos.d'
                    self.write(directory + '/himmelblau-google-chrome.repo', ('[himmelblau-google-chrome]\nname=Google Chrome\nbaseurl=https://dl.google.com/linux/chrome/rpm/stable/%s\nenabled=1\nskip_if_unavailable=True\ngpgcheck=1\ngpgkey=https://dl.google.com/linux/linux_signing_key.pub\n' % arch).encode())
            self.refresh()
            return self.candidate('google-chrome-stable') and self.install('google-chrome-stable')
        except Exception as err:
            # Installer IO adapters can raise their own error types. Try the
            # independent direct-package route before falling back to resolution.
            self.warn('Chrome repository preparation failed: %s' % err)
            return False

    def direct_chrome(self, arch):
        names = [arch]
        if arch == 'aarch64':
            names.append('arm64')
        for name in names:
            extension = 'deb' if self.manager == 'apt' else 'rpm'
            try:
                with tempfile.TemporaryDirectory(prefix='himmelblau-browser-') as directory:
                    path = os.path.join(directory, 'google-chrome-stable.' + extension)
                    self.fetch('https://dl.google.com/linux/direct/google-chrome-stable_current_%s.%s' % (name, extension), path)
                    os.chmod(directory, 0o755)
                    os.chmod(path, 0o644)
                    if extension == 'deb':
                        p = self.call(['dpkg-deb', '-f', path, 'Package', 'Architecture'])
                        if p.returncode or p.stdout.splitlines() != ['Package: google-chrome-stable', 'Architecture: ' + arch]:
                            continue
                    else:
                        p = self.call(['rpm', '-qp', '--qf', '%{NAME}\n%{ARCH}\n', path])
                        if p.returncode or p.stdout.splitlines() != ['google-chrome-stable', arch]:
                            continue
                        p = self.call(['rpm', '--checksig', path])
                        if p.returncode or 'signatures ok' not in p.stdout.lower():
                            continue
                    if self.install(path):
                        return True
            except (OSError, ValueError) as err:
                self.warn('Chrome package preparation failed: %s' % err)
        return False

    def prepare(self):
        if self.manager == 'rpm-ostree':
            # Fedora's configured repositories provide Chromium. Keep browser
            # and greeter in the SAME staged deployment; never overwrite it with
            # a separate rpm-ostree browser installation.
            return
        if self.installed():
            return
        self.refresh()
        if self.native():
            return
        # Minimal installs can lack usable TLS roots, including the roots
        # needed to reach the distro's own browser repositories.
        if self.install('ca-certificates'):
            self.call(['update-ca-certificates'] if self.manager in ('apt', 'zypper') else ['update-ca-trust', 'extract'])
            self.refresh()
            if self.native():
                return
        if self.manager != 'apt' and self.rpm_native_repositories():
            return
        if self.candidate('google-chrome-stable') and self.install('google-chrome-stable'):
            return
        command = ['dpkg', '--print-architecture'] if self.manager == 'apt' else ['rpm', '--eval', '%{_arch}']
        arch = self.call(command).stdout.strip()
        if arch not in (('amd64', 'arm64') if self.manager == 'apt' else ('x86_64', 'aarch64')):
            self.warn('No supported browser package architecture; using package-manager dependency resolution.')
            return
        if self.manager == 'apt' and self.direct_chrome(arch):
            return
        if self.google_repository(arch):
            return
        if self.manager != 'apt' and self.direct_chrome(arch):
            return
        self.warn('Browser acquisition exhausted; the package manager will report any missing greeter dependency.')


def prepare_greeter_browser(packages, manager, target, run, warn, write, info=None):
    if not any(p == 'himmelblau-qr-greeter' or re.match(r'^himmelblau-qr-greeter[_-]\d', os.path.basename(p)) for p in packages):
        return
    try:
        GreeterBrowser(manager, target, run, warn, write, info).prepare()
    except Exception as err:
        # Acquisition is auxiliary: the final real dependency remains mandatory.
        warn('Browser preparation failed; using package-manager dependency resolution: %s' % err)


def main():
    # A custom helper interpreter must not change native DNF's Python runtime.
    os.environ.pop('PYTHONHOME', None)
    info = GreeterBrowser.os_release()
    distro = info.get('ID', '')
    manager = 'apt' if distro in ('ubuntu', 'debian', 'linuxmint') else 'zypper' if 'suse' in distro or distro in ('sles', 'sled') else 'dnf'
    target = 'rocky' + info.get('VERSION_ID', '').split('.')[0] if distro in ('rhel', 'rocky', 'almalinux', 'ol', 'oracle', 'oraclelinux', 'centos') else 'amzn2023' if distro == 'amzn' else distro
    def run(argv):
        return subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True, check=False)
    def write(path, data):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'wb') as handle:
            handle.write(data)
        os.chmod(path, 0o644)
    prepare_greeter_browser(sys.argv[1:], manager, target, run, lambda message: print(message, file=sys.stderr), write, info)


if __name__ == '__main__':
    main()
