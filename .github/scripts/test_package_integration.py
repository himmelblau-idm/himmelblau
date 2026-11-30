"""Integration-harness failure-path tests; no root, network or hypervisor."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import urllib.request

import fetch_previous_packages as fetch
import package_upgrade_guest as upgrade
import package_vm as vm
import package_vm_guest as policy


class BaselineTests(unittest.TestCase):
    def test_selects_latest_older_stable_not_candidate_future_or_prerelease(self):
        versions = ['4.0.8-1', '4.0.9-1.fc44', '4.0.10-1', '4.0.11-1',
                    '4.0.9-rc.1', 'garbage', '3.9.99-1', '5.0.0-1']
        self.assertEqual(fetch.select_version(versions, '4.0.10'), '4.0.9-1.fc44')
        self.assertEqual(fetch.select_version(['4.0.9-1'], '5.0.0'), '4.0.9-1')

    def test_refuses_absent_baseline_instead_of_testing_reinstallation(self):
        with self.assertRaisesRegex(ValueError, 'No earlier'):
            fetch.select_version(['4.0.10-1', '4.0.11-1'], '4.0.10')
        with self.assertRaisesRegex(ValueError, 'semantic'):
            fetch.select_version(['4.0.9-1'], 'invalid')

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
            (state / 'snapshot.json').write_text(json.dumps({'version': before_version, 'persistent': old_state, 'identity': ['1', '2']}))
            with patch.object(upgrade, 'STATE', state), patch.object(upgrade, 'installed', return_value=actual_version), patch.object(upgrade, 'persistent', return_value=new_state), patch.object(upgrade, 'assert_disabled'):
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
            with patch.object(upgrade, 'DB', dbpath), patch.object(upgrade, 'CONFIG', config), patch.object(upgrade, 'PIN_DIRECTORY', root), patch.object(upgrade.subprocess, 'check_output', return_value=b'same-pin\n'):
                before = upgrade.persistent()
                pin.write_bytes(b'ciphertext-2')
                self.assertTrue(upgrade.preserved(before, upgrade.persistent()))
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

    def test_disabled_service_started_by_upgrade_is_a_failure(self):
        with patch.object(upgrade.guest, 'command', side_effect=[subprocess.CompletedProcess([], 1), subprocess.CompletedProcess([], 0)]):
            with self.assertRaisesRegex(RuntimeError, 'started'):
                upgrade.assert_disabled()


class VMTests(unittest.TestCase):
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

    def test_domain_permissive_is_rejected_even_when_global_enforcing(self):
        with patch.object(policy.smoke, 'command', side_effect=[subprocess.CompletedProcess([], 0, 'Enforcing\n'), subprocess.CompletedProcess([], 0, 'Permissive Types: 1\n   himmelblaud_tasks_t\n')]):
            with self.assertRaisesRegex(RuntimeError, 'permissive'):
                policy.enforcing_domains()

    def test_kernel_denial_fails_the_check(self):
        entry = json.dumps({'MESSAGE': 'avc:  denied { write } scontext=system_u:system_r:himmelblaud_t:s0'})
        with patch.object(policy.smoke, 'command', return_value=subprocess.CompletedProcess([], 0, entry)):
            with self.assertRaisesRegex(RuntimeError, 'denial'):
                policy.no_policy_denials(0)


if __name__ == '__main__':
    unittest.main()

