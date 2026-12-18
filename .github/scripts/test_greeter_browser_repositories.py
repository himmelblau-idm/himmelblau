import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import greeter_browser_repositories as module
import collect_greeter_browser_rpms as collector


class RepositoryTests(unittest.TestCase):
    def test_debian_uses_existing_chromium_without_chrome_upstream(self):
        self.assertTrue(all(d.startswith('ubuntu/') for d in module.GOOGLE_APT['distro_versions']))
        self.assertEqual(set(module.GOOGLE_APT['distro_versions']), set(module.UBUNTU))

    def test_apt_mapping_does_not_fetch_nonexistent_google_jammy_suite(self):
        self.assertEqual(module.GOOGLE_APT['upstream_distribution'], 'stable')
        self.assertEqual(module.GOOGLE_APT['component'], 'main')
        self.assertEqual(module.GOOGLE_APT['mode'], 'Proxy Only')
        self.assertTrue(module.GOOGLE_APT['verify_ssl'])
        self.assertEqual(module.GOOGLE_APT['gpg_verification'], 'Reject Invalid')

    def test_create_upstream_only_when_missing(self):
        api = mock.Mock()
        api.upstreams.return_value = []
        module.ensure_apt_upstream(api, 'himmelblau/nightly')
        self.assertEqual(api.request.call_args.args[1:], ('POST', module.GOOGLE_APT))

    def test_unchanged_upstream_is_not_recreated_on_every_publish(self):
        api = mock.Mock()
        upstream = dict(module.GOOGLE_APT, slug_perm='test', available=True)
        upstream['distro_versions'] = list(reversed(upstream['distro_versions']))
        api.upstreams.return_value = [upstream]
        module.ensure_apt_upstream(api, 'himmelblau/nightly')
        api.request.assert_not_called()

    def test_update_drift_without_replacing_unrelated_upstreams(self):
        api = mock.Mock()
        old = dict(module.GOOGLE_APT, slug_perm='managed', verify_ssl=False)
        api.upstreams.return_value = [{'name': 'Unrelated registry'}, old]
        module.ensure_apt_upstream(api, 'himmelblau/nightly')
        self.assertTrue(api.request.call_args.args[0].endswith('/managed/'))
        self.assertEqual(api.request.call_args.args[1], 'PATCH')

    def test_refuse_duplicate_managed_upstreams(self):
        api = mock.Mock()
        api.upstreams.return_value = [module.GOOGLE_APT, module.GOOGLE_APT]
        with self.assertRaises(ValueError):
            module.ensure_apt_upstream(api, 'himmelblau/nightly')
        api.request.assert_not_called()

    def test_unapproved_repository_cannot_be_modified(self):
        api = mock.Mock()
        with self.assertRaises(ValueError):
            module.ensure_apt_upstream(api, 'another-org/production')
        api.request.assert_not_called()

    def test_do_not_consider_unindexed_upstream_ready(self):
        api = mock.Mock()
        api.upstreams.return_value = [dict(module.GOOGLE_APT, slug_perm='test', available=False)]
        with self.assertRaises(RuntimeError):
            module.configure_apt(api, ['himmelblau/nightly'], timeout=0)

    def test_native_default_rpm_targets_do_not_need_browser_imports(self):
        self.assertFalse(any(t.startswith('fedora') or t in ['tumbleweed', 'rawhide'] for t in module.RPM_TARGETS))
        self.assertEqual(set(module.RPM_TARGETS), {'rocky8', 'rocky9', 'rocky10', 'amzn2023', 'sle15sp7', 'sle16'})


class ImportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.path = self.root / 'chromium-150.x86_64.rpm'
        self.path.write_bytes(b'verified and stripped RPM fixture')
        self.record = {'filename': self.path.name, 'name': 'chromium', 'epoch': '0', 'version': '150-1', 'architecture': 'x86_64', 'sha256': hashlib.sha256(self.path.read_bytes()).hexdigest()}
        self.manifest = {'provider': 'chromium', 'destination': 'el/9', 'packages': [self.record]}
        (self.root / 'manifest.json').write_text(json.dumps(self.manifest))
        self.package = {'format': 'rpm', 'name': 'chromium', 'epoch': 0, 'version': '150-1', 'architectures': [{'name': 'x86_64'}], 'distro': {'slug': 'el'}, 'distro_version': {'slug': '9'}, 'is_sync_completed': True}

    def test_wrong_destination_is_rejected_before_upload(self):
        with self.assertRaises(ValueError), mock.patch.object(module.subprocess, 'run') as run:
            module.publish_rpms(self.root, 'himmelblau/nightly', 'el/8', mock.Mock())
        run.assert_not_called()

    def test_tampered_import_is_rejected_before_upload(self):
        self.path.write_bytes(b'changed bytes')
        with self.assertRaises(ValueError), mock.patch.object(module.subprocess, 'run') as run:
            module.publish_rpms(self.root, 'himmelblau/nightly', 'el/9', mock.Mock())
        run.assert_not_called()

    def test_already_synchronized_identity_is_not_republished(self):
        api = mock.Mock()
        api.request.return_value = [self.package]
        with mock.patch.object(module.subprocess, 'run') as run:
            module.publish_rpms(self.root, 'himmelblau/nightly', 'el/9', api)
        run.assert_not_called()

    def test_dependency_imports_wait_for_synchronization(self):
        api = mock.Mock()
        pending = dict(self.package, is_sync_completed=False)
        api.request.side_effect = [[], [pending], [self.package]]
        with mock.patch.object(module.subprocess, 'run') as run, mock.patch.object(module.time, 'sleep'):
            module.publish_rpms(self.root, 'himmelblau/nightly', 'el/9', api)
        run.assert_called_once()
        self.assertEqual(api.request.call_count, 3)

    def test_interrupted_pending_upload_is_waited_for_without_republishing(self):
        api = mock.Mock()
        api.request.side_effect = [dict(self.package, is_sync_completed=False)], [self.package]
        with mock.patch.object(module.subprocess, 'run') as run, mock.patch.object(module.time, 'sleep'):
            module.publish_rpms(self.root, 'himmelblau/nightly', 'el/9', api)
        run.assert_not_called()

    def test_signature_removed_only_after_source_signature_verification(self):
        calls = []
        def checked(argv):
            calls.append(argv)
            if argv[:2] == ['rpmkeys', '--checksig']:
                return 'digests signatures OK'
            if argv[:2] == ['rpm', '-qp']:
                return 'chromium\n0\n150-1\nx86_64\n'
            return ''
        with mock.patch.object(collector, 'checked', side_effect=checked):
            collector.seal([self.path], 'chromium', 'el/9', self.root)
        self.assertEqual(calls[0][:2], ['rpmkeys', '--checksig'])
        self.assertEqual(calls[-1][:2], ['rpm', '--delsign'])
        result = json.loads((self.root / 'manifest.json').read_text())
        self.assertIn('source_sha256', result['packages'][0])

    def test_unverified_source_never_becomes_an_import(self):
        with mock.patch.object(collector, 'checked', return_value='digests OK') as checked:
            with self.assertRaises(RuntimeError):
                collector.seal([self.path], 'chromium', 'el/9', self.root)
        self.assertEqual(checked.call_count, 1)


if __name__ == '__main__':
    unittest.main()
