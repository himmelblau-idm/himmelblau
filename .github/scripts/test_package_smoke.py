"""Cheap smoke-tooling checks; no containers, root, network, or credentials."""

import copy
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import package_smoke as smoke
import package_smoke_guest as guest
import auth_smoke_setup as setup
from auth_smoke_assertions import assert_pam_result, assert_new_events


class SmokeTests(unittest.TestCase):
    def test_cached_build_shares_downloads_and_target_without_restoring_packages(self):
        for target, (_, _, fmt) in smoke.TARGETS.items():
            with self.subTest(target=target), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                output = root / "target" / ("debian" if fmt == "deb" else "generate-rpm")
                release = root / "target/release"
                release.mkdir(parents=True)
                (release / "reusable-dependency").write_text("compiled dependency")
                def run(*args, **kwargs):
                    if args[:2] != ("docker", "run"):
                        return
                    if args[-1] == smoke.builder_image(target):
                        output.mkdir()
                        for name in smoke.AUTH_PACKAGES:
                            (output / f"{name}.{fmt}").write_text("candidate from this build")
                    elif args[-1] == "tests/blaud/build.py":
                        fixture = root / "target/blaud/release"
                        fixture.mkdir(parents=True)
                        (fixture / "blaud").write_text("new fixture")
                        (fixture / "auth-client").write_text("new client")
                        (fixture.parent / "client-source-inventory.json").write_text("new inventory")
                with patch.object(smoke, "ROOT", root), patch.object(smoke, "prepare_builder") as prepare, \
                     patch.object(smoke, "run", side_effect=run) as commands, \
                     patch.object(smoke.subprocess, "check_output", side_effect=lambda args, **kwargs: Path(args[-2] if fmt == "deb" else args[-1]).stem):
                    smoke.build(target, root / "artifacts", True,
                                reuse_builder=True, cargo_cache=root / "cargo")
                prepare.assert_not_called()
                builds = [c.args for c in commands.call_args_list if c.args[:2] == ("docker", "run")]
                self.assertEqual(len(builds), 2)
                expected = {f"{root}:/himmelblau", f"{root / 'target'}:/himmelblau/target",
                            f"{root / 'cargo/registry'}:/root/.cargo/registry",
                            f"{root / 'cargo/git'}:/root/.cargo/git"}
                for command in builds:
                    self.assertEqual({command[i + 1] for i, arg in enumerate(command) if arg == "-v"}, expected)
                self.assertEqual((release / "reusable-dependency").read_text(), "compiled dependency")
                self.assertEqual(len(list((root / "artifacts").glob(f"*.{fmt}"))), 5)
                self.assertEqual((root / "artifacts/client-source-inventory.json").read_text(), "new inventory")
                self.assertEqual(commands.call_args_list[-1].args[:3], ("docker", "image", "rm"))

    def test_cache_does_not_bypass_stale_candidate_rejection(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            output = root / "target/debian"
            output.mkdir(parents=True)
            (output / "old.deb").write_text("stale")
            with patch.object(smoke, "ROOT", root), patch.object(smoke, "run") as run:
                with self.assertRaisesRegex(ValueError, "pre-existing package"):
                    smoke.build("ubuntu26.04", root / "artifacts", reuse_builder=True, cargo_cache=root / "cache")
                run.assert_not_called()

    def test_builder_cache_rotates_layers_and_identifies_actual_toolchain(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache = root / "cache"
            cache.mkdir()
            (cache / "index.json").write_text("old manifest")
            (cache / "unused-blob").write_text("old layer")
            next_cache = root / "cache-new"
            output = root / "outputs"
            def run(*args, **kwargs):
                if args[:3] == ("docker", "buildx", "build"):
                    next_cache.mkdir()
                    (next_cache / "index.json").write_text("new manifest")
                    (next_cache / "current-blob").write_text("new layer")
            with patch.object(smoke, "load_generator"), patch.object(smoke, "render_builder", return_value="FROM test\n"), \
                 patch.object(smoke, "run", side_effect=run) as commands, \
                 patch.object(smoke.subprocess, "check_output", side_effect=["rustc toolchain\n", "sha256:image\n"]), \
                 patch.dict(smoke.os.environ, {"GITHUB_OUTPUT": str(output)}):
                image = smoke.prepare_builder("fedora44", cache)
            command = commands.call_args.args
            self.assertIn(f"type=local,src={cache}", command)
            self.assertIn(f"type=local,dest={next_cache},mode=max,ignore-error=true", command)
            self.assertIn("--pull", command)
            self.assertIn("--load", command)
            self.assertEqual(image, "himmelblau-smoke-build-fedora44")
            self.assertEqual((cache / "index.json").read_text(), "new manifest")
            self.assertFalse((cache / "unused-blob").exists())
            self.assertFalse(next_cache.exists())
            expected = hashlib.sha256(b"fedora44\nlinux/amd64\nsha256:image\nrustc toolchain").hexdigest()
            self.assertEqual(output.read_text(), f"cache-identity={expected}\n")

    def test_builder_cache_miss_and_export_failure_keep_build_usable(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "missing-cache"
            with patch.object(smoke, "load_generator"), patch.object(smoke, "render_builder", return_value="FROM test\n"), \
                 patch.object(smoke, "run") as commands, \
                 patch.object(smoke.subprocess, "check_output", side_effect=["rustc toolchain", "sha256:image"]), \
                 patch.dict(smoke.os.environ, {}, clear=True):
                smoke.prepare_builder("ubuntu26.04", cache)
            self.assertNotIn("--cache-from", commands.call_args.args)
            self.assertFalse(cache.exists())

    def test_timing_records_failures_and_writes_a_phase_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch.object(smoke, "TIMING_FILE", root / "timings.jsonl"), \
                 patch.object(smoke, "TIMING_RECORDS", []), \
                 patch.object(smoke.time, "monotonic", side_effect=[10.0, 12.5]), \
                 patch.dict(smoke.os.environ, {"GITHUB_STEP_SUMMARY": str(root / "summary")}):
                with self.assertRaisesRegex(RuntimeError, "failed build"):
                    with smoke.timed("package_build", target="fedora44"):
                        raise RuntimeError("failed build")
                smoke.timing_summary("build", "fedora44")
            self.assertEqual(json.loads((root / "timings.jsonl").read_text()), {
                "phase": "package_build", "target": "fedora44", "seconds": 2.5, "result": "failure",
            })
            self.assertIn("| package_build | 1 | 2.5 | 1 |", (root / "summary").read_text())

    def test_cleanup_timeout_is_included_in_failed_scenario_timing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            artifacts = self.suite_artifacts(root, "fedora44")
            def run(*args, **kwargs):
                if args[:3] == ("podman", "rm", "--force"):
                    raise subprocess.TimeoutExpired(args, 60)
            records = []
            with patch.object(smoke, "TIMING_RECORDS", records), patch.object(smoke, "run", side_effect=run), \
                 patch.object(smoke, "collect_diagnostics"):
                with self.assertRaises(subprocess.TimeoutExpired):
                    smoke.smoke("fedora44", artifacts, root / "case", prepared_image="prepared")
            self.assertEqual(records[-1]["phase"], "scenario_total")
            self.assertEqual(records[-1]["result"], "failure")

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
        self.assertEqual(re.findall(r'^  (\w+):$', triggers, re.M), ['pull_request', 'workflow_dispatch', 'schedule'])
        self.assertEqual(re.findall(r'branches: \[(.+)\]', triggers), ['main, stable-2.x, stable-3.x, stable-4.x'])
        self.assertIn('target: [ubuntu26.04, fedora44]', workflow)
        self.assertIn('contents: read', workflow)
        self.assertIn('persist-credentials: false', workflow)
        self.assertNotIn('pull_request_target', workflow)
        self.assertNotIn('secrets.', workflow.split('  upgrade:', 1)[0])
        self.assertIn('github.event.pull_request.head.repo.full_name == github.repository', workflow)
        self.assertIn('secrets.CLOUDSMITH_ENTITLEMENT_TOKEN', workflow)
        self.assertEqual(set(smoke.TARGETS), {'ubuntu26.04', 'fedora44'})
        self.assertEqual(workflow.count('package_smoke.py build '), 1)
        self.assertIn("build '${{ matrix.target }}' --authentication", workflow)
        self.assertEqual(workflow.count('package_smoke.py smoke-all '), 1)
        self.assertIn("smoke-all '${{ matrix.target }}'", workflow)
        self.assertNotIn('for scenario in', workflow)
        self.assertIn('Require every inventoried client request witness', workflow)
        self.assertFalse((smoke.ROOT / '.github/workflows/authentication-smoke.yml').exists())

    def test_workflow_saves_only_build_caches_before_the_smoke_suite(self):
        import re
        workflow = (smoke.ROOT / '.github/workflows/package-smoke.yml').read_text()
        suite = workflow.index('name: Install packages once and run all isolated smoke scenarios')
        for label in ('builder layers', 'Cargo downloads', 'release compilation'):
            save = workflow.index('name: Save smoke ' + label)
            self.assertLess(save, suite)
        cleanup = workflow.index('name: Release saved compilation cache storage')
        self.assertGreater(cleanup, workflow.index('name: Save smoke release compilation'))
        self.assertLess(cleanup, suite)
        self.assertIn('--builder "$SMOKE_BUILDER"', workflow)
        self.assertIn('SMOKE_BUILDER: ${{ steps.buildx.outputs.name }}', workflow)
        cache_steps = '\n'.join(
            step for step in workflow.split('\n      - ') if 'uses: actions/cache/' in step
        )
        for path in ('target/debian', 'target/generate-rpm', 'smoke-artifacts', 'smoke-diagnostics'):
            self.assertNotRegex(cache_steps, rf'(?m)^\s+{re.escape(path)}/?\s*$')
        release = workflow.split('name: Restore smoke release compilation', 1)[1].split('name: Build candidate packages', 1)[0]
        self.assertIn('target/release', release)
        self.assertIn('target/blaud/release', release)
        self.assertIn('${{ steps.builder.outputs.cache-identity }}', release)
        self.assertIn('${{ github.run_id }}-${{ github.run_attempt }}', release)
        self.assertNotIn('ghcr.io/', workflow)

    def suite_artifacts(self, root, target):
        artifacts = root / 'packages'
        artifacts.mkdir()
        fmt = smoke.TARGETS[target][2]
        for name in smoke.AUTH_PACKAGES:
            (artifacts / f'{name}.{fmt}').write_bytes(b'candidate')
        (artifacts / 'blaud').write_bytes(b'CI executable')
        (artifacts / 'auth-client').write_bytes(b'CI executable')
        return artifacts

    def test_suite_installs_once_and_runs_all_isolated_guests(self):
        for target in smoke.TARGETS:
            with self.subTest(target=target), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                artifacts = self.suite_artifacts(root, target)
                diagnostics = root / 'diagnostics'
                with patch.object(smoke, 'run') as run, patch.object(smoke.subprocess, 'run'):
                    smoke.smoke_all(target, artifacts, diagnostics)
                calls = [c.args for c in run.call_args_list]
                builds = [c for c in calls if c[:2] == ('podman', 'build')]
                commits = [c for c in calls if c[:2] == ('podman', 'commit')]
                installs = [c for c in calls if 'apt-get' in c or 'dnf' in c]
                starts = [c for c in calls if c[:2] == ('podman', 'run')]
                setups = [c for c in calls if '/smoke/auth_smoke_setup.py' in c]
                auth = [c for c in calls if '/smoke/auth_smoke_guest.py' in c]
                services = [c for c in calls if '/smoke/package_smoke_guest.py' in c and 'services' in c]
                self.assertEqual(len(builds), 1)
                self.assertEqual(len(commits), 1)
                self.assertEqual(len(installs), 1)
                self.assertEqual(len(services), 1)
                sdk = [name for name, profile in smoke.SCENARIOS.items() if profile.get('driver') == 'sdk']
                installed = [name for name in smoke.SCENARIOS if name not in sdk]
                self.assertEqual(len(starts), 3 + len(installed))
                boots = [c for c in calls if '/smoke/package_smoke_guest.py' in c and 'boot' in c]
                self.assertEqual(boots[0][-1], 'boot')
                self.assertTrue(all(c[-2:] == ('boot', 'prepared') for c in boots[1:]))
                self.assertEqual([c[-1] for c in setups if c[-1] != '--shared-sdk'], installed)
                self.assertEqual([c[-2] for c in setups if c[-1] == '--shared-sdk'], sdk)
                self.assertEqual([c[-1] for c in auth], installed + sdk)
                # Each SDK case is collected before resetting the next case.
                for case in sdk:
                    auth_index = next(i for i, c in enumerate(calls) if '/smoke/auth_smoke_guest.py' in c and c[-1] == case)
                    self.assertIn('events.json', str(calls[auth_index + 1]))
                self.assertIn('--include-volumes=false', commits[0])
                hold = next(c for c in calls if '/smoke/package_smoke_guest.py' in c and c[-1] == 'hold')
                self.assertLess(calls.index(installs[0]), calls.index(hold))
                self.assertLess(calls.index(hold), calls.index(commits[0]))
                self.assertEqual(calls[calls.index(commits[0]) - 1][:2], ('podman', 'stop'))
                self.assertLess(calls.index(commits[0]), calls.index(services[0]))
                self.assertLess(calls.index(commits[0]), calls.index(setups[0]))
                self.assertEqual(starts[0][-1], builds[0][3])
                self.assertEqual({c[-1] for c in starts[1:]}, {commits[0][-1]})
                self.assertTrue(all('--pull=never' in c for c in starts))
                self.assertNotIn('--network=none', starts[0])
                self.assertNotIn('--network=none', starts[1])
                self.assertTrue(all('--network=none' in c for c in starts[2:]))
                self.assertEqual(sum(c[:3] == ('podman', 'rm', '--force') for c in calls), len(starts))
                self.assertEqual([c[-1] for c in calls if c[:3] == ('podman', 'image', 'rm')],
                                 [commits[0][-1], builds[0][3]])
                self.assertTrue((diagnostics / 'preparation/passed').exists())
                self.assertTrue((diagnostics / 'basic/passed').exists())
                self.assertTrue(all((diagnostics / name / 'passed').exists() for name in smoke.SCENARIOS))

    def test_sdk_fixture_rotation_restores_hosts_and_discards_backend_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'etc/systemd/system').mkdir(parents=True)
            (root / 'run').mkdir()
            hosts = root / 'etc/hosts'
            hosts.write_text('127.0.0.1 localhost\n')
            with patch.object(setup.subprocess, 'run') as run:
                setup.reset_sdk_fixture(root)
                run.assert_not_called()
                pki = root / 'run/fake-entra'
                pki.mkdir()
                for file in ('requests.jsonl', 'events.json', 'clock-offset', 'ca.pem', 'fido.key'):
                    (pki / file).write_text('old fixture state')
                hosts.write_text('127.0.0.1 localhost\n127.0.0.1 login.example.test\n')
                (root / 'etc/systemd/system/blaud.service').touch()
                setup.reset_sdk_fixture(root)
                run.assert_called_once_with(['systemctl', 'stop', 'blaud'], check=True, timeout=30)
                self.assertFalse(pki.exists())
                self.assertEqual(hosts.read_text(), '127.0.0.1 localhost\n')

    def test_sdk_reset_failure_and_cleanup_timeout_retry_without_reuse(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            artifacts = self.suite_artifacts(root, 'ubuntu26.04')
            scenarios = {'one': {'driver': 'sdk'}, 'two': {'driver': 'sdk'}, 'three': {'driver': 'sdk'}}
            diagnostics = root / 'diagnostics'
            calls = []
            def run(*args, **kwargs):
                calls.append(args)
                if args[:3] == ('podman', 'rm', '--force') and sum(
                        c[:3] == ('podman', 'rm', '--force') for c in calls) == 1:
                    raise subprocess.TimeoutExpired(args, 60)
                if args[-2:] == ('two', '--shared-sdk'):
                    raise subprocess.CalledProcessError(1, args)
            with patch.object(smoke, 'SCENARIOS', scenarios), patch.object(smoke, 'run', side_effect=run), \
                 patch.object(smoke, 'start_guest') as start, patch.object(smoke, 'collect_diagnostics') as collect:
                self.assertEqual(smoke.smoke_sdk_batch('ubuntu26.04', artifacts, diagnostics, 'prepared', scenarios), ['two'])
                self.assertEqual(start.call_count, 2)
                self.assertTrue(all(c.kwargs == {'offline': True, 'prepared': True} for c in start.call_args_list))
                self.assertEqual([c.args[2] if len(c.args) > 2 else c.kwargs['authentication']
                                  for c in collect.call_args_list], [True, False, True])
                self.assertEqual([c[-1] for c in calls if '/smoke/auth_smoke_guest.py' in c], ['one', 'three'])
                self.assertEqual(sum(c[:3] == ('podman', 'rm', '--force') for c in calls), 3)
                self.assertTrue((diagnostics / 'three/passed').exists())
                self.assertFalse((diagnostics / 'two/passed').exists())

    def test_sdk_cleanup_failure_is_bounded_and_fatal(self):
        with patch.object(smoke, "run", side_effect=subprocess.CalledProcessError(1, "rm")) as run:
            with self.assertRaisesRegex(RuntimeError, "refusing to reuse"):
                smoke.discard_sdk_guest("failed-guest")
            self.assertEqual(run.call_count, 2)
            self.assertTrue(all("--ignore" in call.args for call in run.call_args_list))

    def test_prepared_service_masks_block_boot_until_configured(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "var/tmp").mkdir(parents=True)
            units = root / "etc/systemd/system"
            units.mkdir(parents=True)
            with patch.object(guest, "command") as command:
                guest.hold_packaged_services()
                command.assert_called_once_with("systemctl", "mask", "--now", *guest.HELD_UNITS, timeout=120)
                command.reset_mock()
                guest.release_packaged_services(root)
                command.assert_not_called()
                for unit in guest.HELD_UNITS:
                    (units / unit).symlink_to("/dev/null")
                guest.check_held_units(root)
                guest.check_fresh_prepared_guest(root)
                guest.release_packaged_services(root)
                self.assertEqual(command.call_args_list[0].args, ("systemctl", "unmask", *guest.HELD_UNITS))
                self.assertEqual(command.call_args_list[1].args, ("systemctl", "daemon-reload"))
                (units / guest.HELD_UNITS[0]).unlink()
                with self.assertRaisesRegex(RuntimeError, "lacks boot-time mask"):
                    guest.check_held_units(root)

    def test_prepared_guest_rejects_reused_root_and_fixture_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "var/tmp").mkdir(parents=True)
            guest.check_fresh_prepared_guest(root)
            with self.assertRaises(FileExistsError):
                guest.check_fresh_prepared_guest(root)
            (root / "var/tmp/himmelblau-smoke-instance-marker").unlink()
            (root / "run/fake-entra").mkdir(parents=True)
            with self.assertRaisesRegex(RuntimeError, "authentication fixture state"):
                guest.check_fresh_prepared_guest(root)

    def test_prepared_suite_runs_remaining_cases_after_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            artifacts = self.suite_artifacts(root, 'ubuntu26.04')
            with patch.object(smoke, 'prepare_runtime') as prepare, patch.object(smoke, 'smoke') as probe, \
                 patch.object(smoke, 'run') as run, patch.object(smoke, 'SCENARIOS', {'normal': {}, 'fallback': {}}):
                probe.side_effect = [None, subprocess.CalledProcessError(1, 'guest'), None]
                with self.assertRaisesRegex(RuntimeError, 'Failed smoke scenarios: normal'):
                    smoke.smoke_all('ubuntu26.04', artifacts, root / 'diagnostics')
                self.assertEqual(probe.call_count, 3)
                self.assertEqual([c.kwargs['authentication_scenario'] for c in probe.call_args_list],
                                 ['fallback', 'normal', 'fallback'])
                image = prepare.call_args.args[-1]
                self.assertTrue(all(c.kwargs['prepared_image'] == image for c in probe.call_args_list))
                self.assertEqual(run.call_count, 2)

    def test_failed_preparation_never_runs_stale_image(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            artifacts = self.suite_artifacts(root, 'fedora44')
            with patch.object(smoke, 'prepare_runtime', side_effect=subprocess.CalledProcessError(1, 'commit')), \
                 patch.object(smoke, 'smoke') as probe, patch.object(smoke, 'run') as run:
                with self.assertRaises(subprocess.CalledProcessError):
                    smoke.smoke_all('fedora44', artifacts, root / 'diagnostics')
                probe.assert_not_called()
                self.assertEqual(run.call_count, 2)

    def test_preparation_failure_collects_diagnostics_without_committing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            artifacts = self.suite_artifacts(root, 'fedora44')
            calls = []
            def run(*args, **kwargs):
                calls.append(args)
                if 'dnf' in args:
                    raise subprocess.CalledProcessError(1, args)
            with patch.object(smoke, 'run', side_effect=run), patch.object(smoke, 'collect_diagnostics') as collect:
                with self.assertRaises(subprocess.CalledProcessError):
                    smoke.prepare_runtime('fedora44', artifacts, root / 'preparation', 'base', 'prepared')
                self.assertFalse(any(c[:2] == ('podman', 'commit') for c in calls))
                self.assertEqual(calls[-1][:3], ('podman', 'rm', '--force'))
                collect.assert_called_once()
                self.assertFalse((root / 'preparation/passed').exists())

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
