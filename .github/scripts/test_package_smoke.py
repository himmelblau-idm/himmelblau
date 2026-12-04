"""Cheap smoke-tooling checks; no containers, root, network, or credentials."""

import copy
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import package_smoke as smoke
import package_smoke_guest as guest
from auth_smoke_assertions import assert_pam_result, assert_new_events


class SmokeTests(unittest.TestCase):
    def test_pam_failure_requires_authentication_denial(self):
        for result in (6, 7):
            assert_pam_result(result, False, False, False)
        for result in (19, 26):
            assert_pam_result(result, False, True, True)
            for denied, cancelled in ((False, False), (True, False), (False, True)):
                with self.assertRaises(AssertionError):
                    assert_pam_result(result, False, denied, cancelled)
        for result in (0, 4, 9, 10, 19, 26):
            with self.assertRaises(AssertionError):
                assert_pam_result(result, False, False, False)
        assert_pam_result(0, True, False, False)
        with self.assertRaises(AssertionError):
            assert_pam_result(7, True, True, False)

    def test_observation_requires_events_from_this_operation(self):
        with self.assertRaises(AssertionError):
            assert_new_events(["prt_access_token"], ["prt_access_token"], ["prt_access_token"])
        assert_new_events(["prt_access_token"], ["prt_access_token", "prt_access_token"], ["prt_access_token"])

    def test_authentication_scenario_is_forwarded_and_rejected_if_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            artifacts = root / "packages"
            artifacts.mkdir()
            (artifacts / "blaud").write_bytes(b"CI executable")
            (artifacts / "auth-client").write_bytes(b"CI executable")
            for name in smoke.AUTH_PACKAGES:
                (artifacts / (name + ".deb")).write_bytes(b"candidate")
            for scenario in smoke.SCENARIOS:
                with patch.object(smoke, "run") as run, patch.object(smoke.subprocess, "run"):
                    smoke.smoke("ubuntu26.04", artifacts, root / scenario, True, scenario)
                calls = [c.args for c in run.call_args_list]
                auth = next(c for c in calls if "/smoke/auth_smoke_guest.py" in c)
                self.assertEqual(auth[-1], scenario)
            with self.assertRaises(ValueError):
                smoke.smoke("ubuntu26.04", artifacts, root / "invalid", True, "typo")

    def test_authentication_uses_candidate_pam_broker_and_sso_packages(self):
        self.assertEqual(smoke.AUTH_PACKAGES, {
            'himmelblau', 'nss-himmelblau', 'pam-himmelblau',
            'himmelblau-broker', 'himmelblau-sso',
        })
        for target in smoke.TARGETS:
            recipe = smoke.runtime_containerfile(target, authentication=True)
            self.assertNotIn('python3-cryptography', recipe)
            self.assertIn('dbus-x11', recipe)

    def test_authentication_disconnects_network_before_configuring_or_logging_in(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            artifacts = root / 'packages'
            artifacts.mkdir()
            (artifacts / 'blaud').write_bytes(b'CI executable')
            (artifacts / 'auth-client').write_bytes(b'CI executable')
            for name in smoke.AUTH_PACKAGES:
                (artifacts / (name + '.deb')).write_bytes(b'candidate')
            with patch.object(smoke, 'run') as run, patch.object(smoke.subprocess, 'run'):
                smoke.smoke('ubuntu26.04', artifacts, root / 'logs', authentication=True)
            calls = [c.args for c in run.call_args_list]
            install = next(i for i, c in enumerate(calls) if 'apt-get' in c)
            disconnect = next(i for i, c in enumerate(calls) if c[:3] == ('podman', 'network', 'disconnect'))
            setup = next(i for i, c in enumerate(calls) if '/smoke/auth_smoke_setup.py' in c)
            auth = next(i for i, c in enumerate(calls) if '/smoke/auth_smoke_guest.py' in c)
            self.assertLess(install, disconnect)
            self.assertLess(disconnect, setup)
            self.assertLess(setup, auth)
            self.assertFalse(any('/smoke/package_smoke_guest.py' in c and 'services' in c for c in calls))
            self.assertTrue((root / 'logs/passed').exists())

    def test_nss_resolves_live_user_without_group_cache(self):
        output = 'tux@himmelblau-idm.org:x:861796083:861796083::/home/tux@himmelblau-idm.org:/bin/bash\n'
        with patch.object(guest, 'command', return_value=subprocess.CompletedProcess([], 0, output)) as run:
            guest.nss()
        run.assert_called_once_with('getent', 'passwd', 'tux@himmelblau-idm.org', timeout=60)

    def test_nss_rejects_missing_user_and_timeouts(self):
        for error in (subprocess.CalledProcessError(2, 'getent'), subprocess.TimeoutExpired('getent', 60)):
            with self.subTest(error=error), patch.object(guest, 'command', side_effect=error):
                with self.assertRaises(type(error)):
                    guest.nss()

    def test_nss_rejects_empty_wrong_or_malformed_records(self):
        valid = 'tux@himmelblau-idm.org:x:12345:67890:Tux:/home/tux:/bin/bash\n'
        cases = ['', 'root:x:0:0:root:/root:/bin/bash\n', valid * 2,
                 'tux@himmelblau-idm.org:x:12345\n']
        # Both UID and GID must be decimal ASCII numbers; they need not match.
        for field in (2, 3):
            for value in ('', '-1', 'invalid', '１２３'):
                fields = valid.rstrip('\n').split(':')
                fields[field] = value
                cases.append(':'.join(fields) + '\n')
        for output in cases:
            with self.subTest(output=output), patch.object(guest, 'command', return_value=subprocess.CompletedProcess([], 0, output)):
                with self.assertRaises(RuntimeError):
                    guest.nss()
        with patch.object(guest, 'command', return_value=subprocess.CompletedProcess([], 0, valid)):
            guest.nss()

    def test_main_and_stable_share_one_build_for_all_smoke_scenarios(self):
        import re
        workflow = (smoke.ROOT / '.github/workflows/package-smoke.yml').read_text()
        triggers = workflow.split('permissions:', 1)[0]
        self.assertEqual(re.findall(r'^  (\w+):$', triggers, re.M), ['pull_request', 'workflow_dispatch'])
        self.assertEqual(re.findall(r'branches: \[(.+)\]', triggers), ['main, stable-2.x, stable-3.x, stable-4.x, codex/mittelblau-021-authenticator-20261202, codex/fix-terminal-mfa-denial-2092'])
        self.assertIn('target: [ubuntu26.04, fedora44]', workflow)
        self.assertIn('contents: read', workflow)
        self.assertIn('persist-credentials: false', workflow)
        self.assertNotIn('secrets.', workflow)
        self.assertEqual(set(smoke.TARGETS), {'ubuntu26.04', 'fedora44'})
        self.assertEqual(workflow.count('package_smoke.py build '), 1)
        self.assertIn("build '${{ matrix.target }}' --authentication", workflow)
        self.assertIn("smoke '${{ matrix.target }}'\n", workflow)
        self.assertIn('scenarios=$(python3 .github/scripts/auth_smoke_matrix.py)', workflow)
        self.assertIn('for scenario in $scenarios; do', workflow)
        self.assertIn('|| failed=1', workflow)
        self.assertIn('exit "$failed"', workflow)
        self.assertIn('--authentication --authentication-scenario "$scenario"', workflow)
        self.assertFalse((smoke.ROOT / '.github/workflows/authentication-smoke.yml').exists())

    def test_basic_and_authentication_reuse_the_same_candidate_packages(self):
        for target, (_, _, fmt) in smoke.TARGETS.items():
            with self.subTest(target=target), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                artifacts = root / 'packages'
                artifacts.mkdir()
                (artifacts / 'blaud').write_bytes(b'CI executable')
                (artifacts / 'auth-client').write_bytes(b'CI executable')
                expected = sorted('/packages/' + name + '.' + fmt for name in smoke.AUTH_PACKAGES)
                for path in expected:
                    (artifacts / Path(path).name).write_bytes(b'candidate')
                for scenario in ('basic', 'normal', 'fallback'):
                    with patch.object(smoke, 'run') as run, patch.object(smoke.subprocess, 'run'):
                        smoke.smoke(target, artifacts, root / scenario,
                                    authentication=scenario != 'basic',
                                    authentication_scenario='fallback' if scenario == 'basic' else scenario)
                    calls = [c.args for c in run.call_args_list]
                    install = next(c for c in calls if 'apt-get' in c or 'dnf' in c)
                    self.assertEqual([p for p in install if str(p).startswith('/packages/')], expected)
                    self.assertEqual(sum(c[:2] == ('podman', 'run') for c in calls), 1)
                    self.assertEqual(calls[-1][:3], ('podman', 'rm', '--force'))
                    self.assertEqual(any('/smoke/auth_smoke_setup.py' in c for c in calls), scenario != 'basic')
                    self.assertEqual(any('/smoke/package_smoke_guest.py' in c and 'services' in c for c in calls), scenario == 'basic')

    def test_basic_rejects_incomplete_shared_package_sets(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(smoke, 'run') as run:
            root = Path(tmp)
            for count in (1, 3, 4, 6):
                artifacts = root / str(count)
                artifacts.mkdir()
                for index in range(count):
                    (artifacts / f'candidate-{index}.deb').write_bytes(b'candidate')
                with self.assertRaisesRegex(ValueError, 'candidate packages'):
                    smoke.smoke('ubuntu26.04', artifacts, root / f'logs-{count}')
            run.assert_not_called()

    def test_current_generator_supports_both_images(self):
        generator = smoke.load_generator(smoke.ROOT / 'scripts/gen_dockerfiles.py')
        before = copy.deepcopy(generator.DISTS)
        for target, (_, image, _) in smoke.TARGETS.items():
            rendered = smoke.render_builder(generator, target)
            self.assertIn('FROM ' + image, rendered)
            self.assertNotIn('SUSEConnect', rendered)
            self.assertIn('cargo', rendered)
        self.assertEqual(generator.DISTS, before)

    def test_older_generator_uses_family_fallback_without_editing_it(self):
        for target, (fallback, image, _) in smoke.TARGETS.items():
            generator = SimpleNamespace(DISTS={fallback: {'image': 'old', 'tpm': True}})
            before = copy.deepcopy(generator.DISTS)
            generator.render = lambda name, config: (name, config)
            name, config = smoke.render_builder(generator, target)
            self.assertEqual(name, target)
            self.assertEqual(config, {'image': image, 'tpm': True})
            self.assertEqual(generator.DISTS, before)

    def test_newer_generator_disables_local_library_patch(self):
        generator = SimpleNamespace(DISTS={'fedora44': {'image': 'old', 'selinux': True}})
        generator.render = lambda name, config, patch_libhimmelblau, arch='amd64': (name, config, patch_libhimmelblau, arch)
        name, config, local_patch, arch = smoke.render_builder(generator, 'fedora44')
        self.assertFalse(local_patch)
        self.assertEqual(arch, 'amd64')
        self.assertTrue(config['selinux'])

    def test_secret_dependent_recipe_is_rejected(self):
        generator = SimpleNamespace(DISTS={'fedora44': {'scc': True}}, render=lambda *args: '')
        with self.assertRaisesRegex(ValueError, 'registration'):
            smoke.render_builder(generator, 'fedora44')

    def test_runtime_is_minimal_and_uses_systemd(self):
        for target, (_, image, _) in smoke.TARGETS.items():
            text = smoke.runtime_containerfile(target)
            self.assertIn('FROM ' + image, text)
            self.assertIn('/usr/lib/systemd/systemd', text)
            self.assertNotIn('cargo', text)
            self.assertNotIn('DynamicUser=', text)

    def test_failed_install_collects_diagnostics_and_cleans_container(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            artifacts = root / 'packages'
            artifacts.mkdir()
            for name in smoke.PACKAGES:
                (artifacts / (name + '.deb')).write_bytes(b'candidate')
            calls = []
            def run(*args, **kwargs):
                calls.append(args)
                if 'apt-get' in args:
                    raise subprocess.CalledProcessError(1, args)
            with patch.object(smoke, 'run', side_effect=run), patch.object(smoke.subprocess, 'run') as diagnostics:
                with self.assertRaises(subprocess.CalledProcessError):
                    smoke.smoke('ubuntu26.04', artifacts, root / 'logs')
            self.assertEqual(calls[-1][:3], ('podman', 'rm', '--force'))
            self.assertEqual(diagnostics.call_count, 4)
            self.assertFalse((root / 'logs/passed').exists())

    def test_missing_candidate_fails_before_starting_container(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(smoke, 'run') as run:
            root = Path(tmp)
            with self.assertRaisesRegex(ValueError, 'two candidate'):
                smoke.smoke('fedora44', root / 'absent', root / 'logs')
            run.assert_not_called()

    def test_status_requires_successful_response(self):
        for code, output, expected in [(0, '', False), (0, 'not working!\n', False), (1, 'working!\n', False), (0, 'Banner\nworking!\n', True)]:
            self.assertEqual(guest.working(subprocess.CompletedProcess([], code, output)), expected)

    def test_wait_is_bounded(self):
        with patch.object(guest.time, 'monotonic', side_effect=[0, 1, 3]), patch.object(guest.time, 'sleep'):
            with self.assertRaises(RuntimeError):
                guest.wait_for(lambda: False, seconds=2)

    def test_health_rejects_restarts(self):
        with patch.object(guest, 'ready', return_value=True), patch.object(guest, 'properties', return_value={'MainPID': '123', 'NRestarts': '1', 'Result': 'success'}):
            with self.assertRaisesRegex(RuntimeError, 'Unhealthy'):
                guest.healthy()

    def test_health_rejects_changed_pid(self):
        healthy = {'MainPID': '123', 'NRestarts': '0', 'Result': 'success'}
        with patch.object(guest, 'ready', return_value=True), patch.object(guest.time, 'sleep'), patch.object(guest, 'properties', side_effect=[healthy, healthy, dict(healthy, MainPID='456')]):
            with self.assertRaisesRegex(RuntimeError, 'restarted'):
                guest.healthy()


if __name__ == '__main__':
    unittest.main()



