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
from auth_smoke_assertions import (assert_authenticator_retry_witnesses, assert_authorization_callback,
                                   assert_factor_witnesses, assert_rejection_witnesses)
from auth_smoke_protocol import Daemon, assertion, totp_code, notification_reply, read_request_records


class ProtocolTests(unittest.TestCase):
    def test_request_snapshot_requires_complete_records_and_rejects_corruption(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'requests.jsonl'
            self.assertEqual(read_request_records(path), [])
            first = b'{"status":200}\n'
            second = '{"method":"caf\u00e9"}'.encode()
            # Exercise every possible split, including inside a UTF-8 codepoint
            # and after the closing brace but before the commit newline.
            for split in range(len(second) + 1):
                with self.subTest(split=split), path.open('wb') as writer:
                    writer.write(first + second[:split]); writer.flush()
                    self.assertEqual(read_request_records(path), [{'status': 200}])
                    writer.write(second[split:] + b'\n'); writer.flush()
                    self.assertEqual(read_request_records(path),
                                     [{'status': 200}, {'method': 'caf\u00e9'}])
            path.write_bytes(first + b'{"malformed":}\n')
            with self.assertRaises(json.JSONDecodeError):
                read_request_records(path)
            path.write_bytes(first + b'  \n')
            with self.assertRaises(json.JSONDecodeError):
                read_request_records(path)

    def test_request_snapshot_splits_only_at_lf_boundaries(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'requests.jsonl'
            for malformed in (b'not-json\r{"status":200}\n', b'  \r\r\n'):
                with self.subTest(malformed=malformed):
                    path.write_bytes(malformed)
                    with self.assertRaises(json.JSONDecodeError):
                        read_request_records(path)
            path.write_bytes(b'\n\r\n{"status":200}\r\nnot-json\r')
            self.assertEqual(read_request_records(path), [{'status': 200}])
            path.write_bytes(b'{"status":200}\nnot-json\r{"next":1}')
            self.assertEqual(read_request_records(path), [{'status': 200}])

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
                    parsed = json.loads(client)
                    self.assertEqual(decode(parsed['challenge']), b'unrelated-challenge' if fault == 'challenge' else b'actual-daemon-challenge')
                    self.assertEqual(parsed['origin'], 'https://attacker.example.test' if fault == 'origin' else 'https://login.microsoftonline.com')
                    self.assertEqual(parsed['type'], 'webauthn.create' if fault == 'type' else 'webauthn.get')
                    self.assertEqual(parsed['crossOrigin'], fault == 'cross-origin')
                    self.assertEqual(auth[32], {'presence': 4, 'verification': 1, 'backup': 21}.get(fault, 5))
                    self.assertEqual(auth[:32], hashlib.sha256(b'wrong.example.test' if fault == 'rp' else b'login.microsoftonline.com').digest())
                    self.assertEqual(decode(data['id']), b'unknown' if fault == 'credential' else b'smoke-security-key')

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
        end = dict(method='POST', path='/common/SAS/EndAuth', status=200, auth_method='PhoneAppOTP', auth_success=True)
        assert_factor_witnesses([begin, end, finish], profile)
        with self.assertRaises(AssertionError):
            assert_factor_witnesses([begin, end, finish, finish], profile, attempt_start=3)
        for records in ([], [begin], [finish], [dict(begin, auth_method='OneWaySMS'), finish],
                        [begin, finish, end], [end, begin, finish],
                        [begin, end, dict(begin, auth_method='OneWaySMS'), finish]):
            with self.assertRaises(AssertionError):
                assert_factor_witnesses(records, profile)
        voice = dict(method='TwoWayVoiceOffice')
        poll = dict(method='GET', path='/common/SAS/EndAuth', status=200, auth_method='TwoWayVoiceOffice', auth_success=True, auth_result='Success')
        pending = dict(poll, auth_success=False, auth_result='AuthenticationPending')
        beginning = dict(begin, auth_method='TwoWayVoiceOffice')
        with self.assertRaises(AssertionError):
            assert_factor_witnesses([beginning, poll, finish], voice)
        assert_factor_witnesses([beginning, pending, poll, finish], voice)
        for polls in ([poll, poll], [poll, pending],
                      [dict(pending, auth_method='TwoWayVoiceMobile'), poll]):
            with self.assertRaises(AssertionError):
                assert_factor_witnesses([beginning, *polls, finish], voice)
        assert_factor_witnesses([beginning, pending], dict(voice, denied=True, poll_timeout=True))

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

    def test_prt_denial_requires_a_rejected_v3_exchange(self):
        denial = dict(method='POST', path='/tenant/oauth2/v2.0/token', status=400,
                      grant_type='urn:ietf:params:oauth:grant-type:jwt-bearer',
                      signed_grant='refresh_token', prt_protocol_version='3.0')
        assert_rejection_witnesses([denial], 'prt')
        for row in (dict(denial, status=503), dict(denial, prt_protocol_version=None),
                    dict(denial, signed_grant='password'), dict(denial, method='GET')):
            with self.assertRaises(AssertionError):
                assert_rejection_witnesses([row], 'prt')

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

    def test_daemon_utf8_and_exact_size_boundary(self):
        raw = json.dumps({'PamAuthenticateStepResponse': {'Input': 'é'}}, ensure_ascii=False).encode()
        split = raw.index('é'.encode()) + 1
        boundary = json.dumps({'PamAuthenticateStepResponse': 'x' * (1024 * 1024 - len(b'{"PamAuthenticateStepResponse": ""}'))}).encode()
        self.assertEqual(len(boundary), 1024 * 1024)
        cases = [([boundary], len(boundary), True), ([boundary + b' '], len(boundary), False),
                 ([raw[:split], raw[split:]], len(raw), True),
                 ([raw], len(raw), True), ([raw], len(raw) - 1, False),
                 ([raw[:split], b''], len(raw), False),
                 ([raw.replace('é'.encode(), b'\xff')], len(raw) + 10, False)]
        for chunks, limit, valid in cases:
            with self.subTest(limit=limit, valid=valid), patch.object(socket, 'socket') as factory, patch('auth_smoke_protocol.MAX_DAEMON_RESPONSE', limit):
                factory.return_value.recv.side_effect = chunks
                with Daemon() as daemon:
                    if valid:
                        self.assertEqual(daemon.start('tux@example.test'), json.loads(b''.join(chunks))['PamAuthenticateStepResponse'])
                    else:
                        with self.assertRaises(AssertionError):
                            daemon.start('tux@example.test')

    def test_callback_requires_exact_destination_and_real_code(self):
        callback = 'https://example.test/callback'
        assert_authorization_callback(callback + '?code=real', callback)
        for suffix in ('?error=access_denied&error_description=no_code=issued', '?code=', '?code=real&error=denied', '?code=a&code=b', '#code=real'):
            with self.assertRaises(AssertionError):
                assert_authorization_callback(callback + suffix, callback)
        with self.assertRaises(AssertionError):
            assert_authorization_callback('https://attacker.test/callback?code=real', callback)

    def test_delivery_failure_binds_method_and_status_on_same_row(self):
        profile = dict(method='EmailOTP', delivery_failure=True, denied=True)
        begin = dict(method='POST', path='/common/SAS/BeginAuth', auth_method='EmailOTP', status=400)
        assert_factor_witnesses([begin], profile)
        with self.assertRaises(AssertionError):
            assert_factor_witnesses([dict(begin, status=200), dict(begin, auth_method='OneWaySMS')], profile)

    def test_password_rejection_requires_password_grant(self):
        row = dict(method='POST', path='/common/oauth2/token', status=400, grant_type='password')
        assert_rejection_witnesses([row], 'password')
        with self.assertRaises(AssertionError):
            assert_rejection_witnesses([dict(row, grant_type='refresh_token')], 'password')

    def test_terminal_poll_mutations_are_rejected(self):
        for ngc in (True,False):
            profile=dict(method='PhoneAppNotification',**({'primary':'authenticator'} if ngc else {}))
            start=dict(method='POST',path='/common/GetOneTimeCode' if ngc else '/common/SAS/BeginAuth',status=200,auth_method='PhoneAppNotification')
            pending=dict(method='POST' if ngc else 'GET',path='/common/GetSessionState' if ngc else '/common/SAS/EndAuth',status=200,auth_method='PhoneAppNotification',authorization_state=0,auth_success=False,auth_result='AuthenticationPending')
            approved=dict(pending,authorization_state=2,auth_success=True,auth_result='Success')
            finish=dict(method='POST',path='/common/login' if ngc else '/common/SAS/ProcessAuth',status=302)
            assert_factor_witnesses([start,pending,approved,finish],profile)
            for rows in ([start,pending,approved,pending,finish],[start,pending,finish,approved]):
                with self.subTest(ngc=ngc,rows=rows), self.assertRaises(AssertionError):
                    assert_factor_witnesses(rows,profile)

    def test_sas_terminal_polls_cannot_be_followed_by_any_other_poll(self):
        for method in ('PhoneAppNotification', 'TwoWayVoiceOffice'):
            profile = dict(method=method)
            start = dict(method='POST', path='/common/SAS/BeginAuth', status=200, auth_method=method)
            pending = dict(start, method='GET', path='/common/SAS/EndAuth',
                           auth_success=False, auth_result='AuthenticationPending')
            approved = dict(pending, auth_success=True, auth_result='Success')
            denied = dict(pending, auth_result='AuthenticationFailed')
            finish = dict(method='POST', path='/common/SAS/ProcessAuth', status=302)
            assert_factor_witnesses([start, pending, approved, finish], profile)
            assert_factor_witnesses([start, pending, denied], dict(profile, denied=True))
            for rows in ([start, pending, denied, approved, finish],
                         [start, pending, denied, pending, approved, finish]):
                with self.assertRaises(AssertionError):
                    assert_factor_witnesses(rows, profile)
            with self.assertRaises(AssertionError):
                assert_factor_witnesses([start, pending, approved, denied], dict(profile, denied=True))
            for extra in (pending, approved, denied):
                with self.subTest(method=method, extra=extra):
                    with self.assertRaises(AssertionError):
                        assert_factor_witnesses([start, pending, approved, extra, finish], profile)
                    with self.assertRaises(AssertionError):
                        assert_factor_witnesses([start, pending, denied, extra], dict(profile, denied=True))

    def test_startup_unavailability_requires_both_failed_operations_and_no_credentials(self):
        from auth_smoke_assertions import assert_startup_failure
        start = dict(method='POST', path='/common/GetOneTimeCode', status=400,
                     auth_method='PhoneAppNotification', origin='installed', driver='libhimmelblau')
        fallback = dict(start, path='/tenant/oauth2/v2.0/devicecode')
        rows = [start, fallback]
        assert_startup_failure(26, rows, [])
        for result in (0, 6, 7, 19):
            with self.subTest(result=result), self.assertRaises(AssertionError):
                assert_startup_failure(result, rows, [])
        for changed in ([start], [fallback], [dict(start, status=503), fallback],
                        [start, dict(fallback, status=200)], [dict(start, origin='sdk'), fallback],
                        rows + [dict(start, path='/common/GetSessionState', status=200)],
                        rows + [dict(start, path='/common/login', status=302)],
                        rows + [dict(start, path='/EnrollmentServer/device/', status=200)],
                        rows + [dict(start, path='/tenant/oauth2/token', status=200, grant_type='authorization_code')]):
            with self.subTest(rows=changed), self.assertRaises(AssertionError):
                assert_startup_failure(26, changed, [])
        with self.assertRaises(AssertionError):
            assert_startup_failure(26, rows, ['Password:'])

    def test_installed_authenticator_recovery_is_exercised_by_both_pam_scenarios(self):
        from auth_smoke_matrix import failure_diagnostic
        for name, action in [('authenticator-ngc-denied', 'deny'),
                             ('authenticator-ngc-wrong-number', 'wrong-number')]:
            scenario = SCENARIOS[name]
            self.assertEqual(scenario['authenticator_retry'], action)
            self.assertEqual(scenario['primary'], 'authenticator')
            self.assertTrue(scenario['remote_ngc'])
            self.assertNotIn(scenario.get('driver'), ('daemon', 'sdk'))
            self.assertFalse(scenario.get('denied'))
            self.assertNotIn('tracked product issue', failure_diagnostic(name))
        self.assertTrue(SCENARIOS['authenticator-ngc-delivery-failed']['startup_failure'])
        self.assertNotIn('tracked product issue', failure_diagnostic('authenticator-ngc-delivery-failed'))

    def test_passwordless_retry_requires_a_new_challenge_after_the_terminal_denial(self):
        profile = dict(authenticator_retry='wrong-number')
        start = dict(method='POST', path='/common/GetOneTimeCode', status=200,
                     auth_method='PhoneAppNotification', origin='installed', driver='libhimmelblau')
        pending = dict(start, path='/common/GetSessionState', authorization_state=0)
        denied = dict(pending, authorization_state=1)
        approved = dict(pending, authorization_state=2)
        login = dict(start, path='/common/login', status=302)
        token = dict(start, path='/tenant/oauth2/token', grant_type='authorization_code')
        join = dict(start, path='/EnrollmentServer/device/')
        first = [start, pending, denied]
        second = [start, pending, approved, login]
        assert_authenticator_retry_witnesses(first + second + [token, join], profile)
        assert_authenticator_retry_witnesses([start, pending, pending, denied] + second, profile)
        for rows in (
                second, first, first + second[1:], first[:-1] + second,
                first + [pending] + second, first + [approved] + second,
                first + [start] + second, first + [start, approved, login],
                first + [login] + second, first + [token] + second,
                first + [join] + second, first + second[:-1],
                first + [start, pending, login, approved], first + second + [start],
                first + [dict(start, origin='sdk')] + second[1:],
                first + [dict(start, driver='fixture')] + second[1:],
                first + [dict(start, status=400)] + second[1:],
                first + [start, dict(pending, auth_method='PhoneAppOTP'), approved, login],
                first + [start, pending, dict(approved, authorization_state=True), login]):
            with self.subTest(rows=rows), self.assertRaises(AssertionError):
                assert_authenticator_retry_witnesses(rows, profile)

    def test_password_only_profile_rejects_any_mfa_attempt(self):
        assert_factor_witnesses([], dict(console_password_only=True, require_mfa=False))
        with self.assertRaises(AssertionError):
            assert_factor_witnesses([dict(path='/common/SAS/BeginAuth')], dict(console_password_only=True, require_mfa=False))

    def test_sdk_email_is_present_independently_of_installed_profiles(self):
        self.assertEqual(SCENARIOS['sdk-email']['driver'], 'sdk')
        self.assertEqual(SCENARIOS['sdk-email']['method'], 'EmailOTP')

    def test_authenticator_approval_requires_the_displayed_phone_number(self):
        delivery = dict(transaction='session-a', number='42')
        message = "Open your Authenticator app, and enter the number '42' to sign in."
        self.assertEqual(notification_reply(message, delivery), dict(transaction='session-a', number='42', decision='approve'))
        self.assertIsNone(notification_reply(message, delivery, 'pending'))
        for number in ('10', '99'):
            bounded = dict(delivery, number=number)
            text = f"Authenticator number '{number}'"
            self.assertEqual(notification_reply(text, bounded)['number'], number)
            self.assertNotEqual(notification_reply(text, bounded, 'wrong-number')['number'], number)
        self.assertEqual(notification_reply(message, delivery, 'deny')['decision'], 'deny')
        self.assertNotEqual(notification_reply(message, delivery, 'wrong-number')['number'], '42')
        for bad in ("number '41'", "number '0'", "no matching number"):
            with self.assertRaises(AssertionError):
                notification_reply(bad, delivery)

    def test_passwordless_authenticator_requires_pending_approval_and_completion(self):
        profile = dict(method='PhoneAppNotification', primary='authenticator')
        start = dict(method='POST', path='/common/GetOneTimeCode', status=200)
        pending = dict(method='POST', path='/common/GetSessionState', status=200, authorization_state=0)
        approved = dict(pending, authorization_state=2)
        finish = dict(method='POST', path='/common/login', status=302)
        assert_factor_witnesses([start, pending, approved, finish], profile)
        for rows in ([start, approved, finish], [start, pending, finish], [pending, approved, finish], [start, pending, approved]):
            with self.assertRaises(AssertionError):
                assert_factor_witnesses(rows, profile)
        with self.assertRaises(AssertionError):
            assert_rejection_witnesses([pending], 'notification', 'PhoneAppNotification')
        assert_rejection_witnesses([dict(pending, authorization_state=1)], 'notification', 'PhoneAppNotification')

    def test_poll_witnesses_cannot_borrow_from_a_failed_or_previous_attempt(self):
        start = dict(method='POST',path='/common/GetOneTimeCode',status=200)
        pending = dict(method='POST',path='/common/GetSessionState',status=200,authorization_state=0)
        approved = dict(pending,authorization_state=2)
        finish = dict(method='POST',path='/common/login',status=302)
        profile = dict(method='PhoneAppNotification',primary='authenticator')
        for rows in ([dict(start,status=400),pending,approved,finish], [start,approved,pending,finish],
                     [start,pending,finish,approved], [start,pending,approved,start,finish],
                     [start,pending,start,approved,finish]):
            with self.subTest(rows=rows), self.assertRaises(AssertionError):
                assert_factor_witnesses(rows,profile)
        assert_factor_witnesses([start,approved,finish],dict(profile,immediate_approval=True))
        start = dict(method='POST',path='/common/SAS/BeginAuth',status=200,auth_method='PhoneAppNotification')
        pending = dict(method='GET',path='/common/SAS/EndAuth',status=200,auth_method='PhoneAppNotification',auth_success=False,auth_result='AuthenticationPending')
        approved = dict(pending,auth_success=True,auth_result='Success')
        finish = dict(method='POST',path='/common/SAS/ProcessAuth',status=302)
        profile = dict(method='PhoneAppNotification')
        with self.assertRaises(AssertionError):
            assert_factor_witnesses([start,pending,start,approved,finish],profile)
        assert_factor_witnesses([start,approved,finish],dict(profile,immediate_approval=True))
        denied = dict(approved,auth_success=False,auth_result='AuthenticationFailed')
        assert_factor_witnesses([start,pending,denied],dict(profile,denied=True))
        with self.assertRaises(AssertionError):
            assert_factor_witnesses([start,pending,start,denied],dict(profile,denied=True))

    def test_password_only_rejects_remote_ngc_starts(self):
        profile = dict(console_password_only=True,require_mfa=False)
        assert_factor_witnesses([dict(method='POST',path='/common/login',status=302)],profile)
        for path in ('/common/GetOneTimeCode','/common/GetSessionState'):
            with self.assertRaises(AssertionError):
                assert_factor_witnesses([dict(method='POST',path=path,status=400)],profile)

    def test_daemon_reply_uses_one_deadline_across_fragments(self):
        with patch('auth_smoke_protocol.time.monotonic',side_effect=[0,40,61]), patch.object(socket,'socket') as factory:
            factory.return_value.recv.return_value = b'{'
            with Daemon() as daemon, self.assertRaisesRegex(AssertionError,'deadline'):
                daemon.start('user@example.test')
            self.assertEqual(factory.return_value.recv.call_count,1)

    def test_passwordless_fido_rejects_password_prompt(self):
        from auth_smoke_protocol import daemon_login
        with patch('auth_smoke_protocol.Daemon') as factory:
            factory.return_value.__enter__.return_value.start.return_value = {'Password': {}}
            with self.assertRaisesRegex(AssertionError,'passwordless FIDO'):
                daemon_login('user@example.test',{'primary':'fido'},'123456')

    def test_notification_action_is_replaced_atomically_with_private_permissions(self):
        from auth_smoke_protocol import acknowledge_notification
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root/'authenticator-delivery.json').write_text(json.dumps(dict(transaction='a',number='42')))
            acknowledge_notification("Authenticator number '42'",{},root)
            action = root/'authenticator-action.json'
            self.assertEqual(json.loads(action.read_text())['transaction'],'a')
            self.assertEqual(action.stat().st_mode & 0o777,0o600)
            self.assertFalse(list(root.glob('.authenticator-action-*')))

    def test_retry_phone_actions_follow_the_transaction_even_when_numbers_match(self):
        from auth_smoke_protocol import acknowledge_notification
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            actions = {'first': 'wrong-number', 'second': 'approve'}
            for transaction, expected in [('first', '43'), ('first', '43'), ('second', '42')]:
                delivery = dict(transaction=transaction, number='42')
                (root / 'authenticator-delivery.json').write_text(json.dumps(delivery))
                acknowledge_notification("Authenticator number '42'", {}, root,
                                         action_for_delivery=lambda d: actions[d['transaction']])
                response = json.loads((root / 'authenticator-action.json').read_text())
                self.assertEqual(response, dict(transaction=transaction, number=expected,
                                                decision='approve'))

    def test_delivery_denial_requires_a_new_method_bound_server_rejection(self):
        row = dict(method='POST', path='/common/SAS/BeginAuth', status=400, auth_method='PhoneAppNotification')
        assert_rejection_witnesses([row], 'delivery', 'PhoneAppNotification')
        assert_rejection_witnesses([dict(row, path='/common/GetOneTimeCode')], 'delivery', 'PhoneAppNotification')
        for change in (dict(status=503), dict(auth_method='OneWaySMS'), dict(path='/common/login'), dict(method='GET')):
            with self.assertRaises(AssertionError):
                assert_rejection_witnesses([dict(row, **change)], 'delivery', 'PhoneAppNotification')

    def test_protocol_client_matches_the_production_locked_client(self):
        root = Path(__file__).resolve().parents[2]
        def client(lock):
            packages = tomllib.loads(lock.read_text())['package']
            package, = [p for p in packages if p['name'] == 'libhimmelblau']
            return package['version'], package['source'], package.get('checksum')
        production = tomllib.loads((root / 'Cargo.toml').read_text())['workspace']['dependencies']['libhimmelblau']
        harness = tomllib.loads((root / 'tests/blaud/Cargo.toml').read_text())['dependencies']['libhimmelblau']
        self.assertEqual(production['version'].removeprefix('='), harness['version'].removeprefix('='))
        resolved = client(root / 'Cargo.lock')
        self.assertEqual(resolved[0], production['version'].removeprefix('='))
        self.assertTrue(resolved[1].startswith('registry+'))
        self.assertEqual(resolved, client(root / 'tests/blaud/Cargo.lock'))

    def test_inventory_keeps_every_supported_factor_and_configuration_in_ci(self):
        methods = {'PhoneAppNotification', 'PhoneAppOTP', 'OneWaySMS', 'ConsolidatedTelephony', 'EmailOTP',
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
                self.assertTrue(any(s.get('driver') != 'sdk' and s.get('method') == method and s.get('wrong_password') for s in SCENARIOS.values()), method)
        self.assertEqual({s.get('tap') for s in SCENARIOS.values() if s.get('tap')}, {'expired', 'future', 'disabled'})


if __name__ == '__main__':
    unittest.main()
