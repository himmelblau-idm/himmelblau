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


def assert_startup_failure(result, records, prompts):
    """A delivery/provider error is not a rejected credential or a polled denial."""
    assert result == 26, f"expected PAM_ABORT for unavailable startup, got {result}"
    assert not prompts, 'failed startup unexpectedly requested a credential'
    assert_rejection_witnesses(records, 'delivery', 'PhoneAppNotification')
    assert any(row['method'] == 'POST' and row['path'].endswith('/devicecode')
               and row['status'] == 400 for row in records), 'missing failed device-code fallback'
    assert all(row.get('origin') == 'installed' and row.get('driver') == 'libhimmelblau'
               for row in records if row['path'] == '/common/GetOneTimeCode'
               or row['path'].endswith('/devicecode')), 'startup must use the installed client'
    assert not any(row['path'] in ('/common/GetSessionState', '/common/login',
                                  '/EnrollmentServer/device/', '/EnrollmentServer/key/')
                   or (row['method'] == 'POST' and row['path'].endswith('/token')
                       and row.get('grant_type') not in ('srv_challenge', 'client_credentials'))
                   for row in records), 'failed startup progressed to authentication or enrollment'


def assert_new_events(before, after, required):
    delta = Counter(after) - Counter(before)
    for event in required:
        assert delta[event] > 0, "missing new event: " + event


def assert_authenticator_retry_witnesses(records, profile):
    """Check both Remote NGC challenges in the same installed PAM call."""
    assert profile['authenticator_retry'] in ('deny', 'wrong-number')
    observed = []
    for row in records:
        path = row['path']
        if path in ('/common/GetOneTimeCode', '/common/GetSessionState', '/common/login'):
            assert row['origin'] == 'installed' and row['driver'] == 'libhimmelblau', (
                'passwordless recovery must be exercised by the installed client')
            assert row['method'] == 'POST', 'unexpected Remote NGC request method'
            if path == '/common/login':
                assert row['status'] == 302, 'passwordless login did not complete'
                observed.append('login')
            else:
                assert row['status'] == 200 and row['auth_method'] == 'PhoneAppNotification', (
                    'Remote NGC operation failed or used another method')
                if path == '/common/GetOneTimeCode':
                    observed.append('start')
                else:
                    state = row.get('authorization_state')
                    assert type(state) is int and state in (0, 1, 2), 'invalid Remote NGC poll'
                    if state != 0 or observed[-1:] != ['pending']:
                        observed.append(('pending', 'denied', 'approved')[state])
        elif 200 <= row['status'] < 300 and row['method'] == 'POST' and (
                path in ('/EnrollmentServer/device/', '/EnrollmentServer/key/') or
                (path.endswith('/token') and row.get('grant_type') not in (
                    'srv_challenge', 'client_credentials'))):
            assert observed[-1:] == ['login'], 'token exchange or enrollment preceded recovery'

    expected = ['start', 'pending', 'denied', 'start', 'pending', 'approved', 'login']
    assert observed == expected, f'expected two ordered Remote NGC challenges, got {observed}'


def assert_factor_witnesses(records, profile, *, attempt_start=0):
    """A successful conversation must actually use its declared MFA mechanism."""
    records = records[attempt_start:]
    method = profile.get('method')
    if profile.get('console_password_only') and profile.get('require_mfa') is False:
        assert not any(r['path'] in ('/common/SAS/BeginAuth', '/common/SAS/EndAuth', '/common/SAS/ProcessAuth', '/common/GetOneTimeCode', '/common/GetSessionState') for r in records), 'password-only login attempted MFA'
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
        started = pending = approved = denied = completed = False
        poll_count = 0
        for row in records:
            if row['method'] == 'POST' and row['path'] == '/common/GetOneTimeCode':
                started = row['status'] == 200
                pending = approved = denied = completed = False
                poll_count = 0
            elif started and row['method'] == 'POST' and row['path'] == '/common/GetSessionState' and row['status'] == 200:
                poll_count += 1
                state = row.get('authorization_state')
                if state == 0:
                    assert not approved and not denied, 'pending poll after terminal result'
                    pending = True
                elif state in (1, 2):
                    assert not approved and not denied, 'poll after terminal result'
                    assert (poll_count == 1 if profile.get('immediate_approval') else pending), 'Authenticator skipped current pending approval'
                    approved, denied = state == 2, state == 1
            elif row['method'] == 'POST' and row['path'] == '/common/login' and row['status'] == 302:
                assert approved, 'passwordless completion preceded current approval'
                completed = True
        assert started, 'passwordless Authenticator start did not succeed'
        if profile.get('poll_timeout'):
            assert pending and not approved and not denied and not completed, 'invalid polling timeout witness'
        elif profile.get('denied'):
            assert denied and not completed, 'Authenticator denial was not terminal'
        else:
            assert approved and completed, 'passwordless Authenticator did not complete after approval'
        return
    if method not in ('AccessPass', 'FidoKey'):
        begins = matching('POST', '/common/SAS/BeginAuth', (200, 400))
        assert any(r.get('auth_method') == method for r in begins), 'declared MFA method was not attempted'
        if profile.get('delivery_failure'):
            assert any(r['status'] == 400 and r.get('auth_method') == method for r in begins), 'delivery failure never reached BeginAuth'
    if profile.get('denied') and not profile.get('delivery_failure') and not profile.get('poll_timeout') and (method.startswith('TwoWayVoice') or method == 'PhoneAppNotification'):
        began = pending = terminal = denied = False
        for row in records:
            if row['method'] == 'POST' and row['path'] == '/common/SAS/BeginAuth':
                began = row['status'] == 200 and row.get('auth_method') == method
                pending = terminal = denied = False
            elif began and row['method'] == 'GET' and row['path'] == '/common/SAS/EndAuth' and row['status'] == 200 and row.get('auth_method') == method:
                assert not terminal, 'poll after terminal factor denial'
                if row.get('auth_result') == 'AuthenticationPending':
                    pending = True
                elif row.get('auth_result') == 'AuthenticationFailed' and row.get('auth_success') is False:
                    assert pending, 'factor denial skipped its pending poll'
                    terminal = denied = True
                elif row.get('auth_success') is True:
                    terminal = True
        assert terminal and denied, 'factor did not become terminal after its current pending poll'
    if not profile.get('denied'):
        if method in ('FidoKey', 'AccessPass'):
            assert matching('POST', '/common/login', (302,)) or matching('POST', '/common/SAS/ProcessAuth', (302,)), 'signed/passwordless factor did not finish'
        else:
            began = completed = pending = witnessed = terminal = False
            poll_count = 0
            polling = method.startswith('TwoWayVoice') or method == 'PhoneAppNotification'
            for row in records:
                if row['method'] == 'POST' and row['path'] == '/common/SAS/BeginAuth':
                    began = row['status'] == 200 and row.get('auth_method') == method
                    completed = pending = witnessed = terminal = False
                    poll_count = 0
                elif began and row['method'] == ('GET' if polling else 'POST') and row['path'] == '/common/SAS/EndAuth' and row.get('auth_method') == method and row['status'] == 200:
                    assert not terminal, 'poll after terminal factor result'
                    poll_count += 1
                    if row.get('auth_result') == 'AuthenticationPending' and row.get('auth_success') is False:
                        assert not completed, 'pending poll after successful factor'
                        pending = True
                    elif row.get('auth_success') is True:
                        assert not polling or (poll_count == 1 if profile.get('immediate_approval') else pending), 'factor skipped current pending poll'
                        completed = terminal = True
                    elif polling and row.get('auth_result') == 'AuthenticationFailed' and row.get('auth_success') is False:
                        terminal = True
                elif row['method'] == 'POST' and row['path'] == '/common/SAS/ProcessAuth' and row['status'] == 302:
                    assert completed, 'declared MFA factor did not complete before ProcessAuth'
                    witnessed = True
            assert witnessed, 'declared MFA factor did not complete before ProcessAuth'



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
