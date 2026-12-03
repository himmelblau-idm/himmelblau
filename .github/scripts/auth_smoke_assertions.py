"""Assertions shared by the installed-stack harness and its unit tests."""

from collections import Counter
from urllib.parse import urlsplit, parse_qs


def assert_pam_result(result, success, denied, cancelled):
    if success:
        assert result == 0, f"PAM result {result}, expected successful authentication"
        return
    # PAM_AUTH_ERR/PAM_PERM_DENIED are authentication denials. Conversation
    # cancellation (PAM_CONV_ERR/PAM_ABORT) counts only after an observed denial.
    assert result in (6, 7) or (result in (19, 26) and denied and cancelled), (
        f"PAM result {result} is not an authentication denial")


def assert_new_events(before, after, required):
    delta = Counter(after) - Counter(before)
    for event in required:
        assert delta[event] > 0, "missing new event: " + event


def assert_factor_witnesses(records, profile, *, attempt_start=0):
    """A successful conversation must actually use its declared MFA mechanism."""
    records = records[attempt_start:]
    method = profile.get('method')
    if profile.get('console_password_only') and profile.get('require_mfa') is False:
        assert not any(r['path'] in ('/common/SAS/BeginAuth', '/common/SAS/EndAuth', '/common/SAS/ProcessAuth') for r in records), 'password-only login attempted MFA'
    if not method or profile.get('driver') == 'sdk':
        return
    def matching(verb, path, statuses):
        return [r for r in records if r['method'] == verb and r['path'] == path and r['status'] in statuses]
    if method == 'PhoneAppNotification' and profile.get('primary') == 'authenticator':
        starts = matching('POST', '/common/GetOneTimeCode', (200, 400))
        assert starts, 'passwordless Authenticator was not attempted'
        if profile.get('delivery_failure'):
            assert any(r['status'] == 400 for r in starts), 'notification delivery did not fail'
            return
        polls = matching('POST', '/common/GetSessionState', (200,))
        if profile.get('immediate_approval'):
            assert len(polls) == 1 and polls[0].get('authorization_state') == 2, 'instant approval did not finish on first poll'
        else:
            assert any(r.get('authorization_state') == 0 for r in polls), 'Authenticator skipped pending approval'
        if not profile.get('denied'):
            assert any(r.get('authorization_state') == 2 for r in polls), 'Authenticator was not approved'
            assert matching('POST', '/common/login', (302,)), 'passwordless Authenticator did not complete'
        elif not profile.get('poll_timeout'):
            assert any(r.get('authorization_state') == 1 for r in polls), 'Authenticator denial was not terminal'
        return
    if method not in ('AccessPass', 'FidoKey'):
        begins = matching('POST', '/common/SAS/BeginAuth', (200, 400))
        assert any(r.get('auth_method') == method for r in begins), 'declared MFA method was not attempted'
        if profile.get('delivery_failure'):
            assert any(r['status'] == 400 and r.get('auth_method') == method for r in begins), 'delivery failure never reached BeginAuth'
        elif (method.startswith('TwoWayVoice') or method == 'PhoneAppNotification') and not profile.get('poll_timeout'):
            polls = [r for r in matching('GET', '/common/SAS/EndAuth', (200,)) if r.get('auth_method') == method]
            if profile.get('immediate_approval'):
                assert len(polls) == 1 and polls[0].get('auth_success') is True, 'instant approval did not finish on first poll'
            else:
                assert any(p.get('auth_result') == 'AuthenticationPending' and p.get('auth_success') is False and
                           any(t.get('auth_result') in ('Success', 'AuthenticationFailed') for t in polls[i + 1:])
                           for i, p in enumerate(polls)), 'voice/notification skipped pending poll'
    if not profile.get('denied'):
        if method in ('FidoKey', 'AccessPass'):
            assert matching('POST', '/common/login', (302,)) or matching('POST', '/common/SAS/ProcessAuth', (302,)), 'signed/passwordless factor did not finish'
        else:
            began = completed = False
            for r in records:
                if r['method'] == 'POST' and r['path'] == '/common/SAS/BeginAuth':
                    began = r['status'] == 200 and r.get('auth_method') == method
                    completed = False
                elif began and r['method'] == ('GET' if method.startswith('TwoWayVoice') or method == 'PhoneAppNotification' else 'POST') and r['path'] == '/common/SAS/EndAuth' and r.get('auth_method') == method and r['status'] == 200 and r.get('auth_success') is True:
                    completed = True
                elif completed and r['method'] == 'POST' and r['path'] == '/common/SAS/ProcessAuth' and r['status'] == 302:
                    break
            else:
                raise AssertionError('declared MFA factor did not complete before ProcessAuth')


def assert_rejection_witnesses(records, stage, method=None):
    """Reject unrelated errors and require a response to this operation's credential."""
    posts = [r for r in records if r['method'] == 'POST']
    if stage == 'password':
        assert any(r['status'] == 400 and
                   (r['path'] == '/common/login' or (r['path'].endswith('/token') and r.get('grant_type') == 'password'))
                   for r in posts), 'bad password has no server rejection witness'
    elif stage == 'prt':
        assert any(r['status'] == 400 and r['path'].endswith('/token') and
                   r.get('grant_type') == 'urn:ietf:params:oauth:grant-type:jwt-bearer' and
                   r.get('signed_grant') == 'refresh_token' and r.get('prt_protocol_version') == '3.0'
                   for r in posts), 'PRT rejection has no failed v3 exchange witness'
    elif stage == 'broker-password':
        assert any(r['status'] == 400 and r['path'].endswith('/token') and
                   r.get('grant_type') == 'urn:ietf:params:oauth:grant-type:jwt-bearer' and
                   r.get('signed_grant') == 'password' for r in posts), 'unsupported device password grant has no rejection witness'
    elif stage == 'delivery':
        assert any(r['method'] == 'POST' and r['path'] in ('/common/SAS/BeginAuth', '/common/GetOneTimeCode') and r['status'] == 400 and r.get('auth_method') == method for r in records), 'delivery failure has no method-bound rejection'
    elif stage == 'notification':
        assert any((r['path'] == '/common/GetSessionState' and r['method'] == 'POST' and r['status'] == 200 and r.get('authorization_state') == 1) or (r['path'] == '/common/SAS/EndAuth' and r['method'] == 'GET' and r['status'] == 200 and r.get('auth_method') == method and r.get('auth_success') is False and r.get('auth_result') == 'AuthenticationFailed') for r in records), 'notification has no terminal denial witness'
    elif stage == 'voice':
        assert any(r['method'] == 'GET' and r['path'] == '/common/SAS/EndAuth' and
                   r['status'] == 200 and r.get('auth_method') == method and
                   r.get('auth_success') is False and r.get('auth_result') == 'AuthenticationFailed'
                   for r in records), 'voice denial has no terminal EndAuth rejection witness'
    elif stage == 'fido' or method == 'AccessPass':
        assert any(r['status'] == 400 and r['path'] in
                   ('/common/login', '/common/SAS/ProcessAuth') for r in posts), 'bad assertion/TAP has no server rejection witness'
    else:
        assert any(r['path'] == '/common/SAS/EndAuth' and r['status'] == 200 and
                   r.get('auth_method') == method and r.get('auth_success') is False
                   for r in posts), 'bad code has no negative EndAuth response witness'


def assert_authorization_callback(location, callback):
    actual, expected = urlsplit(location), urlsplit(callback)
    query = parse_qs(actual.query, keep_blank_values=True)
    assert (actual.scheme, actual.netloc, actual.path) == (expected.scheme, expected.netloc, expected.path), 'unexpected OAuth callback'
    assert not actual.fragment and 'error' not in query and len(query.get('code', [])) == 1 and query['code'][0], 'authorization code missing or OAuth error returned'
