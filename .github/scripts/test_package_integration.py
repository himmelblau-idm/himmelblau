"""Integration-harness failure-path tests; no root, network or hypervisor."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch
import urllib.request

import fetch_previous_packages as fetch
import package_smoke as smoke
import package_upgrade_guest as upgrade
import package_vm as vm
import package_vm_guest as policy


class BaselineTests(unittest.TestCase):
    def test_selects_latest_stable_with_real_cloudsmith_distro_revision(self):
        versions = ['4.0.8-ubuntu26.04', '4.0.9-ubuntu26.04',
                    '4.0.9-rc.1', 'garbage', '3.9.99-1']
        self.assertEqual(fetch.select_version(versions, '4.0.10'), '4.0.9-ubuntu26.04')
        self.assertEqual(fetch.select_version(['4.0.9-ubuntu26.04'], '5.0.0'), '4.0.9-ubuntu26.04')

    def test_latest_is_required_even_when_an_older_baseline_exists(self):
        for latest in ('4.0.10-1', '4.0.11-1'):
            with self.subTest(latest=latest), self.assertRaisesRegex(ValueError, 'bump the candidate'):
                fetch.select_version(['4.0.8-1', latest], '4.0.10')
        with self.assertRaisesRegex(ValueError, 'No earlier'):
            fetch.select_version([], '4.0.10')
        with self.assertRaisesRegex(ValueError, 'semantic'):
            fetch.select_version(['4.0.9-1'], 'invalid')

    def test_packaging_revisions_use_native_order_and_keep_epoch(self):
        self.assertEqual(fetch.select_version(['4.0.9-2', '4.0.9-10'], '4.0.10'), '4.0.9-10')
        self.assertEqual(fetch.select_version(['4.0.9-1~x', '4.0.9-1'], '4.0.10'), '4.0.9-1')
        with self.assertRaisesRegex(ValueError, 'native package order'):
            fetch.select_version(['1:4.0.9-ubuntu26.04'], '4.0.10')
        self.assertEqual(fetch.select_version(['1:4.0.9-ubuntu26.04'], '4.0.10',
                                             candidate_native='1:4.0.10-ubuntu26.04'),
                         '1:4.0.9-ubuntu26.04')
        for version in ('4.0.9~rc1', '4.0.9-rc.1', '4.0.9-beta1'):
            self.assertIsNone(fetch.release(version))

    def test_native_order_uses_highest_epoch_across_upstream_releases(self):
        with self.assertRaisesRegex(ValueError, 'native package order'):
            fetch.select_version(['1:4.0.8-1', '4.0.9-1'], '4.0.10')
        self.assertEqual(fetch.select_version(['1:4.0.8-1', '4.0.9-1'], '4.0.10',
                                             candidate_native='1:4.0.10-1'), '1:4.0.8-1')
        with self.assertRaisesRegex(ValueError, 'workspace release'):
            fetch.select_version(['4.0.9-1'], '4.0.10', candidate_native='4.0.11-1')

    def test_candidate_reads_real_package_metadata_not_filenames(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for package in ('daemon', 'nss'):
                (root / (package + '.deb')).touch()
            def query(*args, **kwargs):
                name = 'himmelblau' if Path(args[2]).stem == 'daemon' else 'nss-himmelblau'
                return subprocess.CompletedProcess(args, 0, name if args[-1] == 'Package' else '1:4.0.10-1')
            with patch.object(fetch, 'run', side_effect=query):
                self.assertEqual(fetch.candidate_version(root, 'deb'), '1:4.0.10-1')
            with patch.object(fetch, 'run', return_value=subprocess.CompletedProcess([], 0, 'other')):
                with self.assertRaisesRegex(ValueError, 'same native version'):
                    fetch.candidate_version(root, 'deb')

    def test_dnf5_query_separates_every_package(self):
        def dnf(*args, **kwargs):
            # Emulate dnf5: the custom format itself provides the separator.
            fmt = args[args.index('--queryformat') + 1]
            records = [{'epoch': '0', 'version': '4.0.8', 'release': '1'},
                       {'epoch': '0', 'version': '4.0.9', 'release': '1'}]
            result = ''
            for record in records:
                line = fmt.replace(r'\n', '\n')
                for key, value in record.items():
                    line = line.replace('%{' + key + '}', value)
                result += line
            return subprocess.CompletedProcess(args, 0, result)
        with patch.object(fetch, 'run', side_effect=dnf):
            self.assertEqual(fetch.available_versions('himmelblau', 'rpm'), {'0:4.0.8-1', '0:4.0.9-1'})

    def test_rpm4_and_rpm6_signatures_but_not_digests_are_accepted(self):
        for signature in ('Header V4 RSA/SHA512 Signature, key ID abcd: OK',
                          'Header OpenPGP V4 RSA/SHA512 signature, key ID abcd: OK'):
            with patch.object(fetch, 'run', return_value=subprocess.CompletedProcess([], 0, signature)):
                fetch.verify_rpm(Path('baseline.rpm'))
        for verification in ('Payload SHA256 digest: OK', 'Header Signature: NOT OK', ''):
            with patch.object(fetch, 'run', return_value=subprocess.CompletedProcess([], 0, verification)):
                with self.assertRaisesRegex(RuntimeError, 'signature'):
                    fetch.verify_rpm(Path('baseline.rpm'))
        with patch.object(fetch, 'run', side_effect=subprocess.CalledProcessError(1, 'rpmkeys')):
            with self.assertRaises(subprocess.CalledProcessError):
                fetch.verify_rpm(Path('baseline.rpm'))

    def test_redirect_does_not_forward_entitlement_to_another_host(self):
        request = urllib.request.Request(fetch.BASE + '/gpg.key', headers={'Authorization': 'Basic secret'})
        handler = fetch.PublicRedirect()
        other = handler.redirect_request(request, None, 302, '', {}, 'https://cdn.example/key')
        self.assertIsNone(other.get_header('Authorization'))
        same = handler.redirect_request(request, None, 302, '', {}, fetch.BASE + '/another.key')
        self.assertEqual(same.get_header('Authorization'), 'Basic secret')
        with self.assertRaisesRegex(RuntimeError, 'HTTPS'):
            handler.redirect_request(request, None, 302, '', {}, 'http://dl.cloudsmith.io/key')

    def test_missing_token_fails_before_downloading(self):
        with patch.dict(fetch.os.environ, {}, clear=True), tempfile.TemporaryDirectory() as directory, patch.object(fetch, 'run') as run:
            with self.assertRaisesRegex(ValueError, 'ENTITLEMENT'):
                fetch.fetch('fedora44', '4.0.10', Path(directory) / 'output')
            run.assert_not_called()


class UpgradeTests(unittest.TestCase):
    def verify_fixture(self, before_version, actual_version, old_state, new_state):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            (state / 'snapshot.json').write_text(json.dumps({'version': before_version, 'persistent': old_state, 'identity': ['1', '2'], 'journal_cursor': 'checkpoint'}))
            with patch.object(upgrade, 'STATE', state), patch.object(upgrade, 'installed', return_value=actual_version), patch.object(upgrade, 'persistent', return_value=new_state), patch.object(upgrade, 'assert_disabled'), patch.object(upgrade, 'assert_no_starts'):
                upgrade.verify(True, '4.0.10-1')

    def test_reinstall_and_wrong_candidate_are_rejected(self):
        for before, actual in [('4.0.10-1', '4.0.10-1'), ('4.0.9-1', '4.0.8-1')]:
            with self.subTest(actual=actual), self.assertRaisesRegex(RuntimeError, 'different candidate'):
                self.verify_fixture(before, actual, {}, {})

    def test_changed_persistent_state_is_rejected(self):
        with self.assertRaisesRegex(RuntimeError, 'lost configuration'):
            self.verify_fixture('4.0.9-1', '4.0.10-1', {'keys': {'machine': 'old'}, 'pin': 'pin', 'config': 'config'}, {'keys': {'machine': 'new'}, 'pin': 'pin', 'config': 'config'})
        self.verify_fixture('4.0.9-1', '4.0.10-1', {'keys': {'machine': 'same'}, 'pin': 'pin', 'config': 'config'}, {'keys': {'machine': 'same', 'added': 'new'}, 'pin': 'pin', 'config': 'config'})

    def test_pin_rewrapping_preserves_effective_credential(self):
        import sqlite3
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            dbpath = root / 'cache.db'
            with sqlite3.connect(dbpath) as db:
                db.execute('CREATE TABLE hsm_int_t (key TEXT, value BLOB)')
                db.executemany('INSERT INTO hsm_int_t VALUES (?, ?)',
                               [('mk', b'wrapped-machine'), ('hmac', b'wrapped-hmac')])
                db.execute('CREATE TABLE hsm_data_t (key TEXT, value BLOB)')
            config = root / 'config'
            config.write_text('[global]')
            pin = root / 'hsm-pin-nopcr.enc'
            pin.write_bytes(b'ciphertext-1')
            with patch.object(upgrade, 'DB', dbpath), patch.object(upgrade, 'CONFIG', config), patch.object(upgrade, 'PIN_DIRECTORY', root), patch.object(upgrade.subprocess, 'check_output', return_value=b'same-pin\n') as decrypt:
                before = upgrade.persistent()
                pin.write_bytes(b'ciphertext-2')
                self.assertTrue(upgrade.preserved(before, upgrade.persistent()))
                decrypt.return_value = b'same-pin\n\n'
                self.assertFalse(upgrade.preserved(before, upgrade.persistent()))
                decrypt.return_value = b'same-pin\n'
                # Tagged keys are optional at startup, but must be retained once
                # present, even if a tag happens to match an internal key name.
                with sqlite3.connect(dbpath) as db:
                    db.execute('INSERT INTO hsm_data_t VALUES (?, ?)', ('mk', b'enrollment-key'))
                enrolled = upgrade.persistent()
                self.assertEqual(len(enrolled['keys']), 3)
                with sqlite3.connect(dbpath) as db:
                    db.execute('DELETE FROM hsm_data_t')
                self.assertFalse(upgrade.preserved(enrolled, upgrade.persistent()))
                with sqlite3.connect(dbpath) as db:
                    db.execute("UPDATE hsm_int_t SET value = ? WHERE key = 'mk'", (b'replaced-machine',))
                self.assertFalse(upgrade.preserved(before, upgrade.persistent()))
                with sqlite3.connect(dbpath) as db:
                    db.execute("DELETE FROM hsm_int_t WHERE key = 'hmac'")
                with self.assertRaisesRegex(RuntimeError, 'machine and HMAC'):
                    upgrade.persistent()

    def test_disabled_upgrade_rejects_listening_sockets_and_accepts_absent_ones(self):
        for code in (0, 1, 3, 4):
            with self.subTest(socket_status=code):
                def command(*args, **kwargs):
                    status = code if args[-1] in upgrade.SOCKETS else 1
                    return subprocess.CompletedProcess(args, status, '')
                with patch.object(upgrade.guest, 'command', side_effect=command):
                    if code in (3, 4):
                        upgrade.assert_disabled()
                    else:
                        with self.assertRaisesRegex(RuntimeError, 'socket'):
                            upgrade.assert_disabled()

    def test_disabled_upgrade_rejects_transient_start_history(self):
        for event in ({'_SYSTEMD_UNIT': 'himmelblaud.service'},
                      {'UNIT': 'himmelblaud-tasks.service', 'MESSAGE_ID': '7d4958e842da4a758f6c1cdc7b36dcc5'},
                      {'UNIT': 'himmelblaud.service', 'MESSAGE_ID': '39f53479d3a045ac8e11786248231fbf'}):
            with patch.object(upgrade.guest, 'command', return_value=subprocess.CompletedProcess([], 0, json.dumps(event))):
                with self.assertRaisesRegex(RuntimeError, 'transient'):
                    upgrade.assert_no_starts('checkpoint')
        records = '\n'.join(map(json.dumps, [{'UNIT': 'other.service'}, {'UNIT': 'himmelblaud.service', 'MESSAGE_ID': 'stopped'}]))
        with patch.object(upgrade.guest, 'command', return_value=subprocess.CompletedProcess([], 0, records)) as command:
            upgrade.assert_no_starts('checkpoint')
            self.assertIn('--after-cursor=checkpoint', command.call_args.args)

    def test_upgrade_lane_is_limited_to_main_and_stable_4(self):
        workflow = (smoke.ROOT / '.github/workflows/package-smoke.yml').read_text()
        self.assertIn("contains(fromJSON('[\"main\", \"stable-4.x\"]'), github.base_ref || github.ref_name)", workflow)

    def test_live_upgrade_must_replace_both_service_invocations(self):
        before = {'himmelblaud.service': '1' * 32, 'himmelblaud-tasks.service': '2' * 32}
        for after in (dict(before), dict(before, **{'himmelblaud.service': '3' * 32})):
            with self.assertRaisesRegex(RuntimeError, 'did not restart'):
                upgrade.require_restarted(before, after)
        upgrade.require_restarted(before, {unit: '3' * 32 for unit in before})
        for value in ('', '0' * 32, 'not-an-invocation'):
            with patch.object(upgrade.guest, 'command', return_value=subprocess.CompletedProcess([], 0, value)):
                with self.assertRaisesRegex(RuntimeError, 'live invocation'):
                    upgrade.invocations()

    def test_disabled_service_started_by_upgrade_is_a_failure(self):
        with patch.object(upgrade.guest, 'command', side_effect=[subprocess.CompletedProcess([], 1), subprocess.CompletedProcess([], 0)]):
            with self.assertRaisesRegex(RuntimeError, 'started'):
                upgrade.assert_disabled()

    def test_disabled_scenario_runs_after_active_scenario_failure(self):
        with patch.object(smoke, 'smoke', side_effect=[RuntimeError('active failed'), None]) as scenario, patch.object(smoke.argparse.ArgumentParser, 'parse_args', return_value=Mock(command='upgrade', target='fedora44')):
            with self.assertRaisesRegex(RuntimeError, 'active'):
                smoke.main()
            self.assertEqual([call.kwargs['scenario'] for call in scenario.call_args_list], ['active', 'disabled'])


class VMTests(unittest.TestCase):
    def test_vm_prerequisite_failure_clears_old_success_markers(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            logs = root / 'vm-diagnostics'
            logs.mkdir()
            markers = [logs / name for name in ('passed', 'tpm-passed', 'lifecycle-passed', 'policy-passed')]
            for marker in markers:
                marker.write_text('old success')
            with patch.object(vm, 'ROOT', root), patch.object(vm.Path, 'exists', return_value=False):
                with self.assertRaisesRegex(RuntimeError, 'KVM'):
                    vm.main('fedora44')
            self.assertTrue(all(not marker.exists() for marker in markers))

    def test_requires_exact_official_fedora_image_and_checksum(self):
        record = {'version': '44', 'arch': 'x86_64', 'variant': 'Cloud', 'subvariant': 'Cloud_Base',
                  'link': 'https://download.fedoraproject.org/pub/fedora/linux/releases/44/Cloud/x86_64/images/Fedora-Cloud-Base-Generic-44-1.7.x86_64.qcow2', 'sha256': 'a' * 64}
        self.assertEqual(vm.fedora_image([record]), (record['link'], record['sha256']))
        for records in [[], [record, record], [dict(record, sha256='')], [dict(record, link='https://untrusted.example/image.qcow2')]]:
            with self.assertRaises(ValueError):
                vm.fedora_image(records)

    def test_vm_exit_fails_instead_of_waiting_forever(self):
        with self.assertRaisesRegex(RuntimeError, 'QEMU exited'):
            vm.wait_for(lambda: True, type('DeadVM', (), {'poll': lambda self: 1})())

    def test_cloud_init_degraded_completion_requires_ready_systemd(self):
        for code in (0, 2):
            remote = Mock(side_effect=[subprocess.CompletedProcess([], code, '{"status":"done","errors":[]}', ''),
                                       subprocess.CompletedProcess([], 1, 'degraded\n', '')])
            vm.cloud_init_ready(remote)
        for code, status in [(1, '{"status":"done"}'), (2, '{"status":"error"}'),
                             (2, '{"status":"done","errors":["fatal"]}')]:
            with self.subTest(status=status), self.assertRaises(RuntimeError):
                vm.cloud_init_ready(Mock(return_value=subprocess.CompletedProcess([], code, status, 'error')))

    def test_swtpm_exit_fails_readiness(self):
        with self.assertRaisesRegex(RuntimeError, 'swtpm exited'):
            vm.wait_for(lambda: True, Mock(poll=lambda: None), tpm=Mock(poll=lambda: 1))

    def test_apparmor_requires_the_probe_process_to_be_confined(self):
        for context in ('unconfined', 'himmelblau-orchestrator-container (complain)'):
            with patch.object(Path, 'read_text', return_value='himmelblau-orchestrator-container (enforce)'), patch.object(policy.smoke, 'command', return_value=subprocess.CompletedProcess([], 0, context)):
                with self.assertRaisesRegex(RuntimeError, 'Probe process'):
                    policy.policy_checks('ubuntu26.04')
        with patch.object(Path, 'read_text', return_value='himmelblau-orchestrator-container (enforce)'), patch.object(policy.smoke, 'command', return_value=subprocess.CompletedProcess([], 0, 'himmelblau-orchestrator-container (enforce)\n')):
            policy.policy_checks('ubuntu26.04')

    def test_domain_permissive_is_rejected_even_when_global_enforcing(self):
        with patch.object(policy.smoke, 'command', side_effect=[subprocess.CompletedProcess([], 0, 'Enforcing\n'), subprocess.CompletedProcess([], 0, 'Permissive Types: 1\n   himmelblaud_tasks_t\n')]):
            with self.assertRaisesRegex(RuntimeError, 'permissive'):
                policy.enforcing_domains()

    def test_journal_binary_and_repeated_fields_preserve_denials(self):
        denial = 'avc:  denied { write } scontext=system_u:system_r:himmelblaud_t:s0'
        for message in (denial, list(denial.encode()), ['normal', list(denial.encode())],
                        'apparmor="DENIED" profile="himmelblau-orchestrator-container"'):
            with self.subTest(message=message):
                entry = json.dumps({'MESSAGE': message})
                with patch.object(policy.smoke, 'command', return_value=subprocess.CompletedProcess([], 0, entry)) as journal, patch.object(Path, 'exists', return_value=False):
                    with self.assertRaisesRegex(RuntimeError, 'denial'):
                        policy.no_policy_denials(0)
                    self.assertIn('--all', journal.call_args.args)
        entries = '\n'.join(json.dumps({'MESSAGE': message}) for message in
                            (None, [], ['normal', None], 5, [256], [255, 0]))
        with patch.object(policy.smoke, 'command', return_value=subprocess.CompletedProcess([], 0, entries)), patch.object(Path, 'exists', return_value=False):
            policy.no_policy_denials(0)


class HomeFixtureTests(unittest.TestCase):
    @staticmethod
    def fixture():
        import importlib.util
        spec = importlib.util.spec_from_file_location('home_fixture', smoke.ROOT / 'scripts/test_selinux_home_labels.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_socket_failure_resets_creation_context_and_removes_fixture_module(self):
        home = self.fixture()
        library = Mock()
        library.setsockcreatecon.return_value = 0
        commands, rules = [], []
        read_text = Path.read_text
        def semodule(args, **kwargs):
            commands.append(args)
            if args[1] == '-i':
                rules.append(Path(args[2]).read_text())
        with patch.object(home.Path, 'read_text', autospec=True, side_effect=lambda path: 'unconfined_u:unconfined_r:unconfined_t:s0' if str(path) == '/proc/self/attr/current' else read_text(path)), patch.object(home.ctypes, 'CDLL', return_value=library), patch.object(home.subprocess, 'run', side_effect=semodule), patch.object(home.socket, 'socket', side_effect=PermissionError('fixture failed')):
            with self.assertRaises(PermissionError):
                with home.daemon_peer_socket():
                    self.fail('Socket creation must fail')
        self.assertEqual(library.setsockcreatecon.call_args_list[-1].args, (None,))
        self.assertEqual([args[1] for args in commands], ['-i', '-r'])
        self.assertEqual(Path(commands[0][2]).stem, commands[1][2])
        # Fixture-only access must never grant the task/daemon more permissions.
        self.assertTrue(rules[0].startswith('(allow unconfined_t himmelblaud_t '))
        self.assertEqual(rules[0].count('(allow'), 1)
        self.assertNotIn('connectto', rules[0])
        self.assertNotIn('himmelblaud_tasks_t', rules[0])

    def test_fixture_cleanup_preserves_original_install_error(self):
        home = self.fixture()
        original = subprocess.CalledProcessError(1, ['semodule', '-i'])
        with patch.object(home.Path, 'read_text', return_value='unconfined_u:unconfined_r:unconfined_t:s0'), patch.object(home.subprocess, 'run', side_effect=[original, subprocess.TimeoutExpired('semodule', 30)]) as commands:
            with self.assertRaises(subprocess.CalledProcessError) as failure:
                with home.fixture_socket_permission():
                    self.fail('Failed installation must not enter fixture')
            self.assertIs(failure.exception, original)
            self.assertEqual(commands.call_count, 2)
            install, cleanup = [call.args[0] for call in commands.call_args_list]
            self.assertEqual(install[:2], ['semodule', '-i'])
            self.assertEqual(cleanup, ['semodule', '-r', Path(install[2]).stem])

    def test_confined_fixture_fails_before_installing_policy(self):
        home = self.fixture()
        with patch.object(home.Path, 'read_text', return_value='system_u:system_r:init_t:s0'), patch.object(home.subprocess, 'run') as command:
            with self.assertRaisesRegex(RuntimeError, 'unconfined_t'):
                with home.fixture_socket_permission():
                    self.fail('Confined fixture must not install policy')
            command.assert_not_called()


if __name__ == '__main__':
    unittest.main()
