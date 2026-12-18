#!/usr/bin/env python3
"""Native-provider preference and automatic fallback without installer arguments."""
import ast
import importlib.util
from pathlib import Path
import subprocess
import sys
import unittest
from unittest import mock

SPEC = importlib.util.spec_from_file_location('greeter_browser', Path(__file__).with_name('greeter_browser_build.py'))
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class BrowserPreparationTests(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.messages = []
        self.writes = []
        self.candidates = set()
        self.installed = set()
        self.release_provider = False

    def runner(self, argv):
        if argv[:2] == ['env', 'LC_ALL=C']:
            argv = argv[2:]
        self.calls.append(argv)
        rc, out = 1, ''
        if argv[0] == 'dpkg-query':
            if argv[-1] in self.installed:
                rc, out = 0, 'install ok installed'
        elif argv[:2] == ['rpm', '-q']:
            rc = 0 if argv[-1] in self.installed else 1
        elif argv[:2] == ['apt-cache', 'policy']:
            rc, out = 0, '  Candidate: ' + ('150.0' if argv[-1] in self.candidates else '(none)')
        elif 'search' in argv:
            rc = 0
            out = '<stream><solvable name="chromium"/></stream>' if 'chromium' in self.candidates else '<stream/>'
        elif 'list' in argv:
            rc = 0 if argv[-1] in self.candidates else 1
        elif argv[0] == 'dpkg':
            rc, out = 0, 'amd64\n'
        elif argv[:2] == ['rpm', '--eval']:
            rc, out = 0, 'x86_64\n'
        elif argv[:2] == ['install', '-d']:
            rc = 0
        elif 'install' in argv:
            if argv[-1] in ('epel-release', 'spal-release', 'oracle-epel-release-el9') and self.release_provider:
                self.candidates.add('chromium')
                rc = 0
            elif argv[-1] in self.candidates:
                rc = 0
                self.installed.add(argv[-1])
        elif 'refresh' in argv or 'makecache' in argv:
            rc = 0
        return subprocess.CompletedProcess(argv, rc, out)

    def prepare(self, manager='apt', target='ubuntu24.04', info=None, packages=None):
        MODULE.prepare_greeter_browser(packages or ['himmelblau-qr-greeter'], manager, target, self.runner, self.messages.append, lambda p, d: self.writes.append((p, d)), info or {'ID': 'ubuntu', 'VERSION_ID': '24.04'})

    def test_no_browser_work_for_non_greeter_install(self):
        self.prepare(packages=['himmelblau', 'pam-himmelblau'])
        self.assertEqual(self.calls, [])

    def test_native_from_existing_repositories_wins_over_chrome_for_all_managers(self):
        for manager in ['apt', 'dnf', 'zypper']:
            with self.subTest(manager=manager), mock.patch.object(MODULE.GreeterBrowser, 'fetch', side_effect=AssertionError('No download for an existing native candidate')):
                self.calls.clear(); self.installed.clear()
                self.candidates = {'chromium', 'google-chrome-stable'}
                self.prepare(manager)
                self.assertEqual(self.installed, {'chromium'})
                self.assertFalse(self.writes)
                self.assertFalse(any('config-manager' in c for c in self.calls))

    def test_installed_browser_skips_refresh_and_install(self):
        self.installed.add('google-chrome-stable')
        self.prepare()
        self.assertFalse(any('install' in c or 'update' in c for c in self.calls))

    def test_ubuntu_virtual_snap_provide_is_not_a_candidate(self):
        b = MODULE.GreeterBrowser('apt', 'ubuntu24.04', self.runner, self.messages.append, mock.Mock(), {})
        self.assertFalse(b.candidate('chromium'))
        self.assertFalse(any('chromium-browser' in c for c in self.calls))

    def test_standard_extra_repositories_are_tried_before_chrome(self):
        for distro, target, release in [('rocky', 'rocky9', 'epel-release'), ('rhel', 'rocky9', 'epel-release'), ('ol', 'rocky9', 'oracle-epel-release-el9'), ('amzn', 'amzn2023', 'spal-release')]:
            with self.subTest(distro=distro), mock.patch.object(MODULE.GreeterBrowser, 'fetch', side_effect=AssertionError('Native extra repository must win')):
                self.calls.clear(); self.installed.clear(); self.candidates.clear()
                self.release_provider = True
                self.prepare('dnf', target, {'ID': distro, 'VERSION_ID': '2023' if distro == 'amzn' else '9.5'})
                self.assertIn('chromium', self.installed)
                self.assertTrue(any(c[-1] == release for c in self.calls))
                if distro == 'amzn':
                    self.assertFalse(any('epel-release' in ' '.join(c) for c in self.calls))

    def test_every_supported_el_major_uses_its_matching_epel_release(self):
        for major in ['8', '9', '10']:
            self.calls.clear()
            b = MODULE.GreeterBrowser('dnf', 'rocky' + major, self.runner, self.messages.append, mock.Mock(), {'ID': 'rhel', 'VERSION_ID': major})
            b.rpm_native_repositories()
            self.assertTrue(any('epel-release-latest-%s.noarch.rpm' % major in c[-1] for c in self.calls))

    def test_suse_uses_matching_native_backports_before_chrome(self):
        for version in ['15.6', '15.7', '15-SP7', '16.0']:
            with self.subTest(version=version):
                self.calls.clear()
                b = MODULE.GreeterBrowser('zypper', 'sle16', self.runner, self.messages.append, mock.Mock(), {'ID': 'sles', 'VERSION_ID': version})
                b.rpm_native_repositories()
                self.assertTrue(any('SUSEConnect' == c[0] for c in self.calls))
                self.assertTrue(any('addrepo' in c for c in self.calls))
                self.assertFalse(any('google' in ' '.join(c) for c in self.calls))

    def test_chrome_existing_candidate_follows_exhausted_native_paths(self):
        self.candidates.add('google-chrome-stable')
        with mock.patch.object(MODULE.GreeterBrowser, 'fetch', side_effect=AssertionError('Existing Chrome should not be downloaded')):
            self.prepare()
        self.assertEqual(self.installed, {'google-chrome-stable'})

    def test_arm64_chrome_is_attempted_when_native_sources_fail(self):
        for manager, arch in [('apt', 'arm64'), ('dnf', 'aarch64')]:
            b = MODULE.GreeterBrowser(manager, 'unknown', self.runner, self.messages.append, mock.Mock(), {})
            run = b.call
            b.call = lambda argv: subprocess.CompletedProcess(argv, 0, arch) if argv[0] == 'dpkg' or argv[:2] == ['rpm', '--eval'] else run(argv)
            with mock.patch.object(b, 'direct_chrome', return_value=False) as direct, mock.patch.object(b, 'google_repository', return_value=False):
                b.prepare()
                direct.assert_called_with(arch)

    def test_bad_download_identity_is_never_installed(self):
        b = MODULE.GreeterBrowser('apt', 'ubuntu24.04', self.runner, self.messages.append, mock.Mock(), {})
        def fetch(url, path):
            Path(path).write_bytes(b'fake package')
        with mock.patch.object(b, 'fetch', side_effect=fetch):
            self.assertFalse(b.direct_chrome('amd64'))
        self.assertFalse(any('install' in c for c in self.calls))

    def test_failure_preserves_final_package_manager_resolution(self):
        with mock.patch.object(MODULE.GreeterBrowser, 'direct_chrome', return_value=False), mock.patch.object(MODULE.GreeterBrowser, 'google_repository', return_value=False):
            self.prepare()
        self.assertTrue(any('exhausted' in msg for msg in self.messages))

    def test_ostree_keeps_browser_in_same_staged_transaction(self):
        self.prepare('rpm-ostree', 'fedora45')
        self.assertEqual(self.calls, [])

    def test_local_package_arguments_trigger_automatic_preparation(self):
        self.candidates.add('chromium')
        self.prepare(packages=['./packaging/himmelblau-qr-greeter_4.4.0_amd64.deb'])
        self.assertIn('chromium', self.installed)

    def test_failed_native_install_continues_to_browser_fallback(self):
        self.candidates.add('chromium')
        original = self.runner
        def failed_install(argv):
            if 'install' in argv and argv[-1] == 'chromium':
                return subprocess.CompletedProcess(argv, 1, 'unavailable dependency')
            return original(argv)
        b = MODULE.GreeterBrowser('apt', 'ubuntu24.04', failed_install, self.messages.append, mock.Mock(), {})
        with mock.patch.object(b, 'direct_chrome', return_value=True) as direct:
            b.prepare()
            direct.assert_called_once_with('amd64')

    def test_custom_installer_command_errors_do_not_abort_other_paths(self):
        class InstallerError(Exception):
            pass
        def missing(argv):
            raise InstallerError('command unavailable')
        b = MODULE.GreeterBrowser('dnf', 'rocky9', missing, self.messages.append, mock.Mock(), {})
        result = b.call(['missing-command'])
        self.assertEqual(result.returncode, 1)
        self.assertIn('command unavailable', self.messages[-1])

    def test_google_apt_key_is_scoped_and_architecture_specific(self):
        import builtins
        original_open = builtins.open
        def isolated_open(path, *args, **kwargs):
            if str(path).startswith('/etc/'):
                raise FileNotFoundError(str(path))
            return original_open(path, *args, **kwargs)
        def fetch(url, path):
            Path(path).write_bytes(b'-----BEGIN PGP PUBLIC KEY BLOCK-----\nfixture\n')
        b = MODULE.GreeterBrowser('apt', 'ubuntu24.04', self.runner, self.messages.append, lambda p, d: self.writes.append((p, d)), {})
        with mock.patch.object(b, 'fetch', side_effect=fetch), mock.patch.object(MODULE.glob, 'glob', return_value=[]), mock.patch.object(MODULE, 'open', side_effect=isolated_open, create=True):
            b.google_repository('arm64')
        source = dict(self.writes)['/etc/apt/sources.list.d/himmelblau-google-chrome.sources'].decode()
        self.assertIn('Architectures: arm64', source)
        self.assertIn('Signed-By: /etc/apt/keyrings/himmelblau-google-chrome.asc', source)
        self.assertFalse(any('apt-key' in c for c in self.calls))

    def test_compatible_with_el8_python36(self):
        source = Path(MODULE.__file__).read_text()
        if sys.version_info >= (3, 8):
            ast.parse(source, feature_version=(3, 6))
        else:
            ast.parse(source)


if __name__ == '__main__':
    unittest.main()
