"""Regressions for security-sensitive test drivers; no daemon or container needed."""
import base64
import hashlib
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import tomllib
import unittest
from unittest.mock import patch

from auth_smoke_matrix import SCENARIOS
from auth_smoke_assertions import assert_factor_witnesses, assert_rejection_witnesses
from auth_smoke_protocol import Daemon, assertion, totp_code


class ProtocolTests(unittest.TestCase):
    def test_totp_independent_rfc6238_sha1_vectors(self):
        for now, expected in ((59, '287082'), (1111111109, '081804'),
                              (1111111111, '050471'), (1234567890, '005924'),
                              (2000000000, '279037'), (20000000000, '353130')):
            self.assertEqual(totp_code(now), expected)

    def test_assertion_signs_authenticator_data_and_hash_of_exact_client_json(self):
        def decode(value):
            return base64.urlsafe_b64decode(value + '==')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key = root / 'private.pem'
            public = root / 'public.pem'
            subprocess.run(['openssl', 'ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', str(key)], check=True, capture_output=True)
            subprocess.run(['openssl', 'pkey', '-in', str(key), '-pubout', '-out', str(public)], check=True, capture_output=True)
            for fault in (None, 'challenge', 'origin', 'type', 'cross-origin', 'rp', 'presence', 'verification', 'backup', 'credential', 'signature'):
                with self.subTest(fault=fault):
                    data = json.loads(assertion('actual-daemon-challenge', key, fault=fault, count=42))
                    client = decode(data['clientDataJSON'])
                    auth = decode(data['authenticatorData'])
                    sig = root / 'signature'
                    sig.write_bytes(decode(data['signature']))
                    verified = subprocess.run(['openssl', 'dgst', '-sha256', '-verify', str(public), '-signature', str(sig)], input=auth + hashlib.sha256(client).digest(), capture_output=True)
                    self.assertEqual(verified.returncode == 0, fault != 'signature')
                    self.assertEqual(int.from_bytes(auth[33:37], 'big'), 42)
                    self.assertEqual(len(auth), 37)
                    if fault is None:
                        parsed = json.loads(client)
                        self.assertEqual(decode(parsed['challenge']), b'actual-daemon-challenge')
                        self.assertEqual(parsed['origin'], 'https://login.microsoftonline.com')
                        self.assertEqual(auth[32], 5)
                        self.assertEqual(auth[:32], hashlib.sha256(b'login.microsoftonline.com').digest())
                    # Every fault changes a security field or the signature, while
                    # other faults retain valid signatures to reach server checks.
                    else:
                        self.assertNotEqual(data, json.loads(assertion('actual-daemon-challenge', key, count=42)))

    def test_daemon_handles_fragmentation_and_rejects_truncation_or_other_replies(self):
        response = b'{"PamAuthenticateStepResponse":{"Password":{}}}'
        for chunks, expected in (([response[:10], response[10:]], {'Password': {}}),
                                 ([b'{', b''], None), ([b'"Error"'], None),
                                 ([b'{"Ok":{}}'], None)):
            with self.subTest(chunks=chunks):
                with patch.object(socket, 'socket') as factory:
                    factory.return_value.recv.side_effect = chunks
                    with Daemon() as daemon:
                        if expected is None:
                            with self.assertRaises(AssertionError):
                                daemon.start('tux@example.test')
                        else:
                            self.assertEqual(daemon.start('tux@example.test'), expected)
                    factory.return_value.close.assert_called_once()

    def test_factor_coverage_requires_selected_method_and_real_completion(self):
        begin = dict(method='POST', path='/common/SAS/BeginAuth', status=200, auth_method='PhoneAppOTP')
        finish = dict(method='POST', path='/common/SAS/ProcessAuth', status=302)
        profile = dict(method='PhoneAppOTP')
        assert_factor_witnesses([begin, finish], profile)
        for records in ([], [begin], [finish], [dict(begin, auth_method='OneWaySMS'), finish]):
            with self.assertRaises(AssertionError):
                assert_factor_witnesses(records, profile)
        voice = dict(method='TwoWayVoiceOffice')
        poll = dict(method='GET', path='/common/SAS/EndAuth', status=200)
        beginning = dict(begin, auth_method='TwoWayVoiceOffice')
        with self.assertRaises(AssertionError):
            assert_factor_witnesses([beginning, poll, finish], voice)
        assert_factor_witnesses([beginning, poll, poll, finish], voice)

    def test_bad_password_requires_an_actual_authentication_endpoint_rejection(self):
        denial = dict(method='POST', path='/common/login', status=400)
        assert_rejection_witnesses([denial], 'password')
        for rows in ([], [dict(denial, status=503)], [dict(denial, path='/__control')]):
            with self.assertRaises(AssertionError):
                assert_rejection_witnesses(rows, 'password')

        broker = dict(denial, path='/tenant/oauth2/token',
                      grant_type='urn:ietf:params:oauth:grant-type:jwt-bearer', signed_grant='password')
        assert_rejection_witnesses([broker], 'broker-password')
        for row in (dict(broker, signed_grant='device_auth'), dict(broker, status=503),
                    dict(broker, grant_type='password')):
            with self.assertRaises(AssertionError):
                assert_rejection_witnesses([row], 'broker-password')

    def test_bad_code_requires_a_negative_response_for_the_selected_factor(self):
        denial = dict(method='POST', path='/common/SAS/EndAuth', status=200,
                      auth_method='EmailOTP', auth_success=False)
        assert_rejection_witnesses([denial], 'code', 'EmailOTP')
        for row in (dict(denial, auth_success=True), dict(denial, auth_method='OneWaySMS'),
                    dict(denial, status=500), dict(denial, method='GET')):
            with self.assertRaises(AssertionError):
                assert_rejection_witnesses([row], 'code', 'EmailOTP')

    def test_voice_pending_is_not_a_denial_witness(self):
        denial = dict(method='GET', path='/common/SAS/EndAuth', status=200,
                      auth_method='TwoWayVoiceOffice', auth_success=False,
                      auth_result='AuthenticationFailed')
        assert_rejection_witnesses([denial], 'voice', 'TwoWayVoiceOffice')
        for row in (dict(denial, auth_result='AuthenticationPending'),
                    dict(denial, auth_result=None), dict(denial, auth_success=True),
                    dict(denial, auth_method='TwoWayVoiceMobile'), dict(denial, status=503)):
            with self.assertRaises(AssertionError):
                assert_rejection_witnesses([row], 'voice', 'TwoWayVoiceOffice')

    def test_protocol_client_matches_the_production_locked_client(self):
        root = Path(__file__).resolve().parents[2]
        def client(lock):
            packages = tomllib.loads(lock.read_text())['package']
            package, = [p for p in packages if p['name'] == 'libhimmelblau']
            return package['version'], package['source'], package.get('checksum')
        production = tomllib.loads((root / 'Cargo.toml').read_text())['workspace']['dependencies']['libhimmelblau']
        harness = tomllib.loads((root / 'tests/blaud/Cargo.toml').read_text())['dependencies']['libhimmelblau']
        self.assertEqual(production['git'], harness['git'])
        self.assertEqual(production['rev'], harness['rev'])
        self.assertRegex(production['rev'], r'^[0-9a-f]{40}$')
        self.assertTrue(client(root / 'Cargo.lock')[1].endswith('#' + production['rev']))
        self.assertEqual(client(root / 'Cargo.lock'), client(root / 'tests/blaud/Cargo.lock'))

    def test_inventory_keeps_every_supported_factor_and_configuration_in_ci(self):
        methods = {'PhoneAppOTP', 'OneWaySMS', 'ConsolidatedTelephony', 'EmailOTP',
                   'TwoWayVoiceOffice', 'TwoWayVoiceMobile', 'TwoWayVoiceAlternateMobile',
                   'AccessPass', 'FidoKey'}
        for method in methods:
            cases = [s for s in SCENARIOS.values() if s.get('method') == method and s.get('driver') != 'sdk' and not s.get('denied')]
            self.assertTrue(cases, method)
            self.assertTrue(any(s.get('hello') for s in cases), method)
            self.assertTrue(any(s.get('hello') is False for s in cases), method)
            self.assertTrue(any(s.get('console_password_only') for s in cases), method)
            if method != 'FidoKey':
                self.assertTrue(any(s.get('remote') for s in cases), method)
        self.assertTrue(any(s.get('primary') == 'fido' for s in SCENARIOS.values()))
        for method in methods:
            if method != 'FidoKey':
                self.assertTrue(any(s.get('method') == method and s.get('wrong_password') for s in SCENARIOS.values()), method)
        self.assertEqual({s.get('tap') for s in SCENARIOS.values() if s.get('tap')}, {'expired', 'future', 'disabled'})


if __name__ == '__main__':
    unittest.main()
