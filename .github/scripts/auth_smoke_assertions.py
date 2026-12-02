"""Assertions shared by the installed-stack harness and its unit tests."""

from collections import Counter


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


def assert_factor_witnesses(records, profile):
    """A successful conversation must actually use its declared MFA mechanism."""
    method = profile.get('method')
    if not method or profile.get('driver') == 'sdk':
        return
    def matching(verb, path, statuses):
        return [r for r in records if r['method'] == verb and r['path'] == path and r['status'] in statuses]
    if method not in ('AccessPass', 'FidoKey'):
        begins = matching('POST', '/common/SAS/BeginAuth', (200, 400))
        assert any(r.get('auth_method') == method for r in begins), 'declared MFA method was not attempted'
        if profile.get('delivery_failure'):
            assert any(r['status'] == 400 for r in begins), 'delivery failure never reached BeginAuth'
        elif method.startswith('TwoWayVoice') and not profile.get('poll_timeout'):
            assert len(matching('GET', '/common/SAS/EndAuth', (200,))) >= 2, 'voice approval/denial skipped pending poll'
    if not profile.get('denied'):
        if method == 'FidoKey' or profile.get('primary') == 'tap':
            assert matching('POST', '/common/login', (302,)) or matching('POST', '/common/SAS/ProcessAuth', (302,)), 'signed/passwordless factor did not finish'
        else:
            assert matching('POST', '/common/SAS/ProcessAuth', (302,)), 'MFA did not finish through ProcessAuth'


def assert_rejection_witnesses(records, stage, method=None):
    """Reject unrelated errors and require a response to this operation's credential."""
    posts = [r for r in records if r['method'] == 'POST']
    if stage == 'password':
        assert any(r['status'] == 400 and
                   (r['path'] == '/common/login' or r['path'].endswith('/token'))
                   for r in posts), 'bad password has no server rejection witness'
    elif stage == 'broker-password':
        assert any(r['status'] == 400 and r['path'].endswith('/token') and
                   r.get('grant_type') == 'urn:ietf:params:oauth:grant-type:jwt-bearer' and
                   r.get('signed_grant') == 'password' for r in posts), 'unsupported device password grant has no rejection witness'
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
