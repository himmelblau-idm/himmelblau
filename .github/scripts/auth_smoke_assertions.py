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
