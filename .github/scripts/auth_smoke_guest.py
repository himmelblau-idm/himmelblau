#!/usr/bin/env python3
"""Exercise installed PAM, NSS, daemon, broker and native SSO host against fake Entra."""

import ctypes as C
import ctypes.util
import base64
import json
import os
from pathlib import Path
from urllib.parse import urlencode
import pwd
import select
import signal
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request
import urllib.error
from collections import Counter

# The configuration comes from the pinned Mittelblau backend via `blaud pki`.
_FIXTURE = json.loads(Path("/run/fake-entra/fixture.json").read_text())
DOMAIN, GROUP, HOSTS, OID, TAP, TENANT, USER = (
    _FIXTURE[k] for k in ("domain", "group", "hosts", "oid", "tap", "tenant", "user"))
from package_smoke_guest import command, wait_for, ready, release_packaged_services
from auth_smoke_assertions import (
    assert_authenticator_retry_witnesses, assert_authorization_callback, assert_factor_witnesses,
    assert_new_events, assert_pam_result, assert_rejection_witnesses, assert_startup_failure,
)
from auth_smoke_matrix import SCENARIOS, failure_diagnostic
from auth_smoke_protocol import Daemon, PASSWORD, totp, daemon_login, acknowledge_notification, read_request_records

PIN = "58294716"
PAM_SERVICE = "himmelblau-ci"


def control(path, value=None):
    # The test-only endpoints are reachable solely inside the disposable guest.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    request = urllib.request.Request("https://" + HOSTS[0] + path,
                                     data=None if value is None else json.dumps(value).encode(),
                                     headers={"Content-Type": "application/json", "x-mittelblau-driver": "fixture"})
    with opener.open(request, timeout=10) as response:
        return json.load(response)


def events():
    return [e["event"] for e in control("/__events")]


def requests():
    path = Path('/run/fake-entra/requests.jsonl')
    return read_request_records(path)


def pam(responses, success=True, account=USER, rejection=None, setup_fault=None, *, action_for_delivery=None, startup_failure=False):
    """Use libpam and the installed module; abort unexpected conversations."""
    class Message(C.Structure):
        _fields_ = [("style", C.c_int), ("text", C.c_char_p)]

    class Response(C.Structure):
        _fields_ = [("text", C.c_void_p), ("code", C.c_int)]

    Callback = C.CFUNCTYPE(C.c_int, C.c_int, C.POINTER(C.POINTER(Message)),
                          C.POINTER(C.POINTER(Response)), C.c_void_p)

    class Conversation(C.Structure):
        _fields_ = [("callback", Callback), ("data", C.c_void_p)]

    libc = C.CDLL(ctypes.util.find_library("c"))
    libc.calloc.argtypes, libc.calloc.restype = [C.c_size_t, C.c_size_t], C.c_void_p
    libc.strdup.argtypes, libc.strdup.restype = [C.c_char_p], C.c_void_p
    libc.free.argtypes = [C.c_void_p]
    pending = iter(responses)
    prompts = []
    notices = []
    errors = []
    cancelled_after_denial = []
    request_mark = len(requests())
    tap_rejections = events().count("tap_rejected") if rejection == ("tap",) else 0

    def observed_denial():
        if rejection == ("tap",):
            return events().count("tap_rejected") > tap_rejections
        if rejection:
            try:
                assert_rejection_witnesses(requests()[request_mark:], *rejection)
            except AssertionError:
                return False
            return True
        return any(any(word in text.lower() for word in ("authentication failed", "authentication failure", "failed to authenticate", "incorrect", "invalid", "denied")) for text in notices)

    @Callback
    def converse(count, messages, reply, _):
        allocated = libc.calloc(count, C.sizeof(Response))
        output = C.cast(allocated, C.POINTER(Response))
        try:
            for i in range(count):
                msg = messages[i].contents
                if msg.style in (1, 2):
                    prompt = msg.text.decode()
                    prompts.append(prompt)
                    answer = next(pending, None)
                    if answer is None and not success:
                        # The packaged PAM module retries after a denial. End
                        # that conversation only after observing the denial.
                        assert observed_denial(), "retry without an authentication denial"
                        cancelled_after_denial.append(True)
                        for j in range(count):
                            libc.free(output[j].text)
                        libc.free(allocated)
                        return 19
                    assert answer is not None, "unexpected extra PAM prompt"
                    expected, value = answer
                    matches = expected.lower() in prompt.lower()
                    if expected == "Temporary Access Pass" and prompt.strip() == "Code:":
                        matches = any(expected in text for text in notices)
                    assert matches, "unexpected PAM prompt: " + prompt
                    if setup_fault and expected == "Confirm PIN" and value == PIN:
                        control("/__control", {"failure": setup_fault})
                    output[i].text = libc.strdup((value() if callable(value) else value).encode())
                else:
                    assert msg.style in (3, 4)
                    notice = msg.text.decode()
                    notices.append(notice)
                    acknowledge_notification(notice, SCENARIOS[_FIXTURE['scenario']],
                                             action_for_delivery=action_for_delivery)
            reply[0] = output
            return 0
        except Exception as error:
            errors.append(type(error).__name__ + ": " + str(error))
            for i in range(count):
                libc.free(output[i].text)
            libc.free(allocated)
            return 19

    lib = C.CDLL(ctypes.util.find_library("pam"))
    lib.pam_start.argtypes = [C.c_char_p, C.c_char_p, C.POINTER(Conversation), C.POINTER(C.c_void_p)]
    for name in ("pam_authenticate", "pam_acct_mgmt", "pam_end"):
        getattr(lib, name).argtypes = [C.c_void_p, C.c_int]
    handle = C.c_void_p()
    conv = Conversation(converse, None)
    assert lib.pam_start(PAM_SERVICE.encode(), account.encode(), C.byref(conv), C.byref(handle)) == 0
    try:
        result = lib.pam_authenticate(handle, 0)
        assert not errors, "unexpected PAM conversation: " + repr(prompts) + "; " + repr(errors)
        if startup_failure:
            assert_startup_failure(result, requests()[request_mark:], prompts)
        else:
            assert_pam_result(result, success, observed_denial(), bool(cancelled_after_denial))
        assert next(pending, None) is None, "PAM did not consume expected prompts"
        if success:
            assert lib.pam_acct_mgmt(handle, 0) == 0
    finally:
        lib.pam_end(handle, 0)


def configure_group_uid_collision():
    """Give ci-users a GID that only a local passwd entry uses as its UID (#2079)."""
    command("systemd-sysusers", "--inline", "g hb-smoke-primary -",
            "u hb-smoke-local 42079:hb-smoke-primary")
    passwd = command("getent", "-s", "files", "passwd", "hb-smoke-local").stdout.strip().split(":")
    uid, primary_gid = passwd[2:4]
    assert uid != primary_gid, "the local user needs a different primary GID"
    local_group = command("getent", "-s", "files", "group", uid, check=False)
    assert local_group.returncode == 2, f"expected GID {uid} to be absent from local groups"
    command("aad-tool", "idmap", "group-add", "--object_id", GROUP, "--gid", uid)
    return int(uid)


def native_read(process):
    def exact(length):
        result = b""
        deadline = time.monotonic() + 60
        while len(result) < length:
            assert time.monotonic() < deadline, "native messaging timeout"
            readable, _, _ = select.select([process.stdout], [], [], 1)
            if readable:
                chunk = os.read(process.stdout.fileno(), length - len(result))
                assert chunk, "native messaging host closed its output"
                result += chunk
        return result
    length, = struct.unpack("<I", exact(4))
    assert 0 < length < 1024 * 1024
    return json.loads(exact(length))


def native(process, method, **args):
    payload = json.dumps(dict(command=method, **args)).encode()
    process.stdin.write(struct.pack("<I", len(payload)) + payload)
    process.stdin.flush()
    response = native_read(process)
    assert response["command"] == method
    return response["message"]


def broker_request(method, request):
    """Call the daemon under the fixture user's UID, bypassing interactive fallback."""
    assert os.geteuid() == pwd.getpwnam(USER).pw_uid != 0
    payload = {method: ["0.0", "ci-broker", json.dumps(request)]}
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
        stream.settimeout(30)
        stream.connect("/run/himmelblaud/broker_sock")
        stream.sendall(json.dumps(payload).encode())
        response = b""
        while len(response) < 1024 * 1024:
            chunk = stream.recv(4096)
            assert chunk, "broker closed without a complete response"
            response += chunk
            try:
                return json.loads(response)
            except json.JSONDecodeError:
                pass
        raise AssertionError("broker response exceeds size limit")


def broker_token(request):
    return broker_request("acquireTokenSilently", request)["brokerTokenResponse"]


def cached_prt_child(present):
    # A nonce-free cookie is signed locally using only the live in-memory PRT.
    response = broker_request("acquirePrtSsoCookie", {"account": {"username": USER}})
    if present:
        assert response["account"]["username"].lower() == USER
        assert response["cookieName"] == "x-ms-RefreshTokenCredential"
        parts = response["cookieContent"].split(".")
        assert len(parts) == 3 and all(parts), "expected a signed PRT cookie"
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=="))
        assert isinstance(claims.get("iat"), int) and "request_nonce" not in claims
    else:
        assert "cookieContent" not in response, "broker still holds the rejected PRT"
        assert response["error"]["context"] == "Failed to fetch prt sso cookie"


def assert_cached_prt(present):
    if not present:
        # The broker maps several provider failures to the same error. Match a
        # new cache-miss diagnostic from this probe, excluding earlier requests.
        entry = command("journalctl", "-u", "himmelblaud", "-n1", "-o", "json").stdout
        cursor = json.loads(entry)["__CURSOR"]
    result = command("runuser", "-u", USER, "--", "python3", __file__, "cached-prt-child",
                     "present" if present else "absent", check=False, timeout=40)
    assert result.returncode == 0, "broker PRT probe failed:\n" + result.stderr
    if not present:
        command("journalctl", "--sync")
        messages = command("journalctl", "-u", "himmelblaud", "--after-cursor", cursor,
                           "-o", "cat", "--no-pager").stdout
        assert 'Failed to fetch prt sso cookie: NotFound { what: "account_id", where_: "refresh_cache" }' in messages, \
            "broker cookie failure did not report a missing in-memory PRT"


def sso_child(expect_failure=False):
    assert os.geteuid() == pwd.getpwnam(USER).pw_uid != 0
    broker = subprocess.Popen(["/usr/sbin/himmelblau_broker"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    host = None
    try:
        # Wait for the real broker to own its D-Bus name.
        wait_for(lambda: command("dbus-send", "--session", "--print-reply", "--dest=org.freedesktop.DBus",
                                 "/org/freedesktop/DBus", "org.freedesktop.DBus.NameHasOwner",
                                 "string:com.microsoft.identity.broker1").stdout.find("boolean true") >= 0, seconds=30)
        host = subprocess.Popen(["linux-entra-sso"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, bufsize=0)
        assert native_read(host)["command"] == "brokerStateChanged"
        accounts = native(host, "getAccounts")["accounts"]
        assert len(accounts) == 1
        account = accounts[0]
        assert account["username"].lower() == USER and account["localAccountId"] == OID
        assert account["realm"] == TENANT and account["environment"] == HOSTS[0]
        before = events()
        token = native(host, "acquireTokenSilently", account=account, scopes=["https://graph.microsoft.com/.default"])
        if expect_failure:
            failure = token.get("brokerTokenResponse", token)
            assert "error" in failure and not failure.get("accessToken")
            return
        assert_new_events(before, events(), ["prt_access_token"])
        token = token["brokerTokenResponse"]
        assert token.get("accessToken"), "broker returned no access token"
        claims = json.loads(base64.urlsafe_b64decode(token["accessToken"].split(".")[1] + "=="))
        assert claims["tid"] == TENANT and claims["upn"] == USER
        assert claims["aud"] == "https://graph.microsoft.com"
        profile = SCENARIOS[_FIXTURE['scenario']]
        methods = claims.get('amr')
        assert isinstance(methods, list), 'SSO token has no authentication methods'
        assert bool(set(methods) & {'mfa', 'ngcmfa'}) == profile.get('require_mfa', True), 'SSO changed authentication assurance'
        if profile.get('push_delivery_failure'):
            assert 'ngcmfa' not in methods, 'failed push granted Authenticator assurance'
        if profile.get('method') == 'PhoneAppNotification':
            assert 'ngcmfa' in methods, 'Authenticator SSO lost ngcmfa assurance'
        timed = native(host, "acquirePrtSsoCookie", account=account, ssoUrl="https://" + HOSTS[0] + "/")
        payload = json.loads(base64.urlsafe_b64decode(timed['cookieContent'].split('.')[1] + '=='))
        assert isinstance(payload.get('iat'), int) and 'request_nonce' not in payload
        challenge = form_request('/common/oauth2/token', {'grant_type': 'srv_challenge'})
        nonce = challenge['Nonce']
        cookie = native(host, 'acquirePrtSsoCookie', account=account,
                        ssoUrl='https://' + HOSTS[0] + '/?' + urlencode({'sso_nonce': nonce}))
        assert cookie['cookieName'] == 'x-ms-RefreshTokenCredential'
        verify_cookie(cookie['cookieContent'])
        wrong = dict(account, username="other@" + DOMAIN)
        denied = native(host, "acquireTokenSilently", account=wrong)
        assert "error" in denied and not denied.get("accessToken")
        request = dict(account=account, authParameters=dict(
            account=account, requestedScopes=["https://graph.microsoft.com/.default"],
            clientId="d7b530a4-7680-4c23-a8bf-c52c121d2e87",
            redirectUri="https://login.microsoftonline.com/common/oauth2/nativeclient"))
        assert broker_token(request).get("accessToken"), "same-account broker control failed"
        # Check both username locations independently under the same peer UID.
        for cross_account in (dict(request, account=wrong),
                              dict(request, authParameters=dict(request["authParameters"], account=wrong))):
            denied = broker_token(cross_account)
            assert not denied.get("accessToken")
            assert denied["error"]["context"] == "Invalid request for user!", "unexpected broker denial"
    finally:
        for process in (host, broker):
            if process:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def sso(expect_failure=False):
    args = ["runuser", "-u", USER, "--", "dbus-run-session", "--", "python3", __file__, "sso-child"]
    if expect_failure:
        args.append("failure")
    result = command(*args, timeout=180, check=False)
    if result.returncode:
        raise RuntimeError("SSO child failed:\n" + result.stderr)


def form_request(path, data):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(urllib.request.Request('https://' + HOSTS[0] + path,
                     data=urlencode(data).encode(), headers={'x-mittelblau-driver': 'fixture'}), timeout=10) as response:
        return json.load(response)


def verify_cookie(cookie):
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args):
            return None
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    url = 'https://' + HOSTS[0] + '/common/oauth2/authorize?' + urlencode(dict(
        client_id='ci', response_type='code', redirect_uri='https://example.test/callback',
        resource='https://graph.microsoft.com'))
    request = urllib.request.Request(url, headers={'x-ms-refreshtokencredential': cookie, 'x-mittelblau-driver': 'fixture'})
    try:
        opener.open(request, timeout=10)
    except urllib.error.HTTPError as response:
        assert response.code == 302, 'PRT cookie rejected'
        assert_authorization_callback(response.headers.get('Location', ''), 'https://example.test/callback')
    else:
        raise AssertionError('PRT proof did not authorize')
    # The same nonce-bound proof must not authorize a second time.
    try:
        opener.open(request, timeout=10)
    except urllib.error.HTTPError as response:
        assert response.code == 400, 'PRT cookie replay not rejected'
    else:
        raise AssertionError('PRT cookie replay accepted')


def authenticate_with_push_retry(profile):
    mark = len(requests())
    decisions = {}

    def respond(delivery):
        transaction = delivery['transaction']
        assert transaction, 'missing phone transaction'
        if transaction in decisions:
            return decisions[transaction]
        if not decisions:
            decision = profile['authenticator_retry']
        else:
            assert len(decisions) == 1, 'PAM requested a third push'
            assert_rejection_witnesses(requests()[mark:], 'notification', 'PhoneAppNotification')
            early_success = {'device_joined', 'prt_issued', 'hello_registered', 'mfa_authenticated'}
            assert early_success.isdisjoint(events()), 'first push authenticated or enrolled the account despite rejection'
            decision = 'approve'
        decisions[transaction] = decision
        return decision

    # Both challenges must occur in one call to the installed PAM module.
    pam([], action_for_delivery=respond)
    assert len(decisions) == 2, 'PAM did not present two distinct phone transactions'
    assert_authenticator_retry_witnesses(requests()[mark:], profile)


def authenticate_profile(profile, negatives=True):
    if profile.get('authenticator_retry') and negatives:
        authenticate_with_push_retry(profile)
        return
    method = profile.get('method', '')
    before = events()
    if negatives and profile.get('wrong_password'):
        mark = len(requests())
        pam([('Password', 'fake-password-that-must-fail')], success=False, rejection=('password',))
        assert_rejection_witnesses(requests()[mark:], 'password')
        assert not set(events()) & {'device_joined', 'prt_issued', 'hello_registered', 'mfa_authenticated', 'fido_authenticated'}
        assert not Path('/run/fake-entra/delivered-code').exists() and not Path('/run/fake-entra/authenticator-delivery.json').exists(), 'bad password triggered delivery'
    if profile.get('driver') == 'daemon':
        if negatives and profile.get('wrong_factor'):
            mark = len(requests())
            daemon_login(USER, profile, PIN, invalid=True)
            assert_rejection_witnesses(requests()[mark:], 'fido')
            assert not set(events()) & {'device_joined', 'prt_issued', 'hello_registered', 'fido_authenticated'}
        mark = len(requests())
        daemon_login(USER, profile, PIN)
        assert_factor_witnesses(requests(), profile, attempt_start=mark)
        if profile.get('post_success_fault'):
            before = events()
            mark = len(requests())
            daemon_login(USER, dict(profile, fido_fault=profile['post_success_fault']), PIN, invalid=True)
            assert_rejection_witnesses(requests()[mark:], 'fido')
            assert events() == before, 'stale FIDO assertion issued tokens or changed enrollment'
            mark = len(requests())
            daemon_login(USER, profile, PIN)
            assert_factor_witnesses(requests(), profile, attempt_start=mark)
            assert events().count('hello_registered') == 0
        return
    factor = (totp if method == 'PhoneAppOTP' else
              TAP if method == 'AccessPass' else
              lambda: Path('/run/fake-entra/delivered-code').read_text())
    prompts = [] if profile.get('primary') in ('tap', 'authenticator') else [('Password', PASSWORD)]
    if method and not method.startswith('TwoWayVoice') and method != 'PhoneAppNotification':
        if negatives and profile.get('wrong_factor'):
            mark = len(requests())
            pam(prompts + [('Code:', 'invalid-factor')], success=False, rejection=('code', method))
            assert_rejection_witnesses(requests()[mark:], 'code', method)
            assert not set(events()) & {'device_joined', 'prt_issued', 'hello_registered', 'mfa_authenticated'}
        prompts += [('Code:', factor)]
    if profile.get('hello', True) and not profile.get('denied'):
        prompts += [('New PIN', PIN), ('Confirm PIN', PIN)]
    mark = len(requests())
    pam(prompts, success=not profile.get('denied'), startup_failure=profile.get('startup_failure', False),
        rejection=('delivery', method) if profile.get('delivery_failure') else ('notification', method) if profile.get('denied') and method == 'PhoneAppNotification' and not profile.get('delivery_failure') else ('voice', method) if profile.get('denied') and method.startswith('TwoWayVoice') else None)
    assert_factor_witnesses(requests(), profile, attempt_start=mark)
    if profile.get('push_delivery_failure'):
        assert any(r['path'] == '/common/GetOneTimeCode' and r['status'] == 400 for r in requests()[mark:]), 'missing failed push before TOTP fallback'
        assert 'mfa_delivery_failed' in events()
    if profile.get('passwordless') and profile.get('method') == 'PhoneAppOTP' and not profile.get('remote_ngc'):
        assert not any(r['path'] == '/common/GetOneTimeCode' for r in requests()[mark:]), 'unenrolled Authenticator was attempted'
    if profile.get('denied'):
        if method.startswith('TwoWayVoice'):
            assert_rejection_witnesses(requests()[mark:], 'voice', method)
        assert not set(events()) & {'device_joined', 'prt_issued', 'hello_registered', 'mfa_authenticated'}, 'denied call reached enrollment'


def audit_events():
    assert not any(e["event"] == "unexpected_request" for e in control("/__events")), "unexpected fake Entra request"


def sealed_hello_credentials():
    # Open the same WAL database as the daemon, read-only, after each completed step.
    tags = [f"{USER.lower()}/{tag}" for tag in ("hello_decoupled", "hello_prt")]
    db = sqlite3.connect("file:/var/cache/himmelblaud/himmelblau.cache.db?mode=ro", uri=True)
    try:
        rows = dict(db.execute("SELECT key, value FROM hsm_data_t WHERE key IN (?, ?)", tags))
        return rows.get(tags[0]), rows.get(tags[1])
    finally:
        db.close()


def check_signin_frequency(fault, expected_faults):
    key, old_prt = sealed_hello_credentials()
    assert key and old_prt, "expected an enrolled decoupled Hello key and a sealed PRT"
    assert_cached_prt(True)
    with Daemon() as daemon:
        assert daemon.start(USER) == "Pin", "expected an ordinary Hello login"
        before = events()
        control("/__control", {"failure": fault})
        # Daemon.step enforces a 60-second deadline, including lock reacquisition.
        prompt = daemon.step("Pin", cred=PIN)
        assert isinstance(prompt, dict) and "Input" in prompt, "70043 did not advance to code entry"
        assert "Temporary Access Pass" in prompt["Input"]["msg"], "expected a TAP challenge"
        observed = events()[len(before):]
        faults = [e for e in observed if e in ("prt_consent_required", "prt_signin_frequency_expired")]
        assert faults == expected_faults, f"expected {expected_faults}, observed {faults}"
        assert sealed_hello_credentials() == (key, None), "expected only the rejected PRT to be removed"
        assert_cached_prt(False)
        assert daemon.step("Input", cred=TAP) == "Success", "reauthentication did not finish with the existing PIN"

    kept_key, new_prt = sealed_hello_credentials()
    assert kept_key == key and new_prt and new_prt != old_prt, "replacement PRT was not sealed to the existing key"
    assert_cached_prt(True)
    assert_new_events(before, events(), ["tap_accepted", "prt_issued"])
    assert events().count("device_joined") == 1 and "hello_registered" not in events(), "unexpected reenrollment"


def main():
    if sys.argv[1] == "cached-prt-child":
        assert sys.argv[2] in ("present", "absent")
        cached_prt_child(sys.argv[2] == "present")
        return
    if sys.argv[1] == "sso-child":
        sso_child(len(sys.argv) > 2)
        return
    scenario = sys.argv[2] if len(sys.argv) > 2 else "fallback"
    assert scenario in SCENARIOS, "unknown authentication scenario"
    profile = SCENARIOS[scenario]
    is_fallback = profile.get("failure") in ("post-provision", "post-provision-consent")
    legacy_lifecycle = scenario == "normal" or is_fallback
    os.environ["LC_ALL"] = "C"
    signal.alarm(600)
    if profile.get('driver') == 'sdk':
        # No client process, home, temporary directory or cache is reused
        # across protocol scenarios, including in the shared SDK guest.
        with tempfile.TemporaryDirectory(prefix="himmelblau-sdk-") as home:
            command("env", f"HOME={home}", f"XDG_CACHE_HOME={home}", f"XDG_CONFIG_HOME={home}",
                    f"XDG_DATA_HOME={home}", f"XDG_STATE_HOME={home}", f"XDG_RUNTIME_DIR={home}", f"TMPDIR={home}",
                    "/packages/auth-client", "/run/fake-entra", scenario, timeout=300)
        print(scenario + ': pinned-client protocol checks passed')
        return
    config = Path("/etc/himmelblau/himmelblau.conf")
    collision_uid = configure_group_uid_collision() if scenario == "normal" else None
    config.write_text(f"[global]\ndomains = {DOMAIN}\ndomain = {DOMAIN}\nhsm_type = soft\n"
                      f"enable_passwordless = {'true' if profile.get('passwordless', legacy_lifecycle or profile.get('primary') in ('tap', 'authenticator')) else 'false'}\n"
                      f"enable_hello = {str(profile.get('hello', True)).lower()}\n"
                      f"enable_passwordless_security_key = {str(profile.get('primary') == 'fido' and not profile.get('experimental_fido')).lower()}\n"
                      f"allow_console_password_only = {str(profile.get('console_password_only', False)).lower()}\n"
                      f"enable_experimental_passwordless_fido = {str(profile.get('experimental_fido', False)).lower()}\n"
                      "apply_policy = false\ncn_name_mapping = false\n"
                      + ("connection_timeout = 5\n" if is_fallback else "")
                      + f"pam_allow_groups = {GROUP}\n"
                      + (f"mfa_method = {profile.get('requested_method', profile['method'])}\n" if profile.get('method') else ""))
    service = "himmelblau-ci"
    # PAM passes the configured service name to the daemon; sshd is explicitly
    # classified as remote without requiring an actual network connection.
    if profile.get('remote'):
        service = "sshd-himmelblau-ci"
    Path('/etc/pam.d/' + service).write_text("auth required pam_himmelblau.so\naccount required pam_himmelblau.so\n")
    global PAM_SERVICE
    PAM_SERVICE = service
    release_packaged_services()
    command("systemctl", "restart", "himmelblaud", "himmelblaud-tasks", timeout=120)
    wait_for(ready)
    if legacy_lifecycle:
        pam([("Temporary Access Pass", "X" * len(TAP))], success=False, rejection=("tap",))
        assert "tap_rejected" in events() and "device_joined" not in events()
        pam([("Temporary Access Pass", TAP), ("New PIN", "12"),
             ("New PIN", PIN), ("Confirm PIN", "mismatch"),
             ("New PIN", PIN), ("Confirm PIN", PIN)],
            success=not is_fallback,
            rejection=("prt",) if is_fallback else None,
            setup_fault=profile.get("failure") if is_fallback else None)
        control("/__control", {"failure": None})
        if is_fallback:
            pam([("PIN", PIN)])
    else:
        authenticate_profile(profile)
        if profile.get('denied'):
            if profile.get('legacy_tap_wrong_length'):
                assert 'tap_rejected' in events(), 'legacy TAP was not checked by the server'
            assert not set(events()) & {'device_joined', 'prt_issued', 'hello_registered'}
            if profile.get('legacy_tap_wrong_length'):
                before_recovery = events()
                pam([('Temporary Access Pass', TAP)])
                assert_new_events(before_recovery, events(),
                                  ['tap_accepted', 'device_joined', 'prt_issued', 'groups_read'])
                assert pwd.getpwnam(USER).pw_uid > 0
                sso()
                audit_events()
                print(scenario + ': malformed TAP rejected; subsequent PAM login and SSO passed')
                return
            if profile.get('delivery_failure'):
                assert 'mfa_delivery_failed' in events()
                assert not Path('/run/fake-entra/delivered-code').exists()
                assert not Path('/run/fake-entra/authenticator-delivery.json').exists()
            audit_events()
            print(scenario + (': startup unavailable; no enrollment or PRT' if profile.get('startup_failure')
                              else ': explicit authentication denial; no enrollment or PRT'))
            return
    # Subsequent PIN/lifecycle checks use a local PAM service. Remote initial
    # authentication has already been tested with its mandatory MFA policy.
    if profile.get('remote'):
        Path('/etc/pam.d/himmelblau-ci').write_text('auth required pam_himmelblau.so\naccount required pam_himmelblau.so\n')
        PAM_SERVICE = 'himmelblau-ci'
    initial = events()
    expected_cloud_keys = 1 if profile.get("method") == "PhoneAppNotification" else 0
    required = ["device_joined", "prt_issued", "groups_read"]
    if legacy_lifecycle or profile.get('primary') == 'tap':
        required.append('tap_accepted')
    elif profile['method'] == 'FidoKey':
        required.append('fido_authenticated')
    elif profile.get('method') and profile['method'] != 'AccessPass' and profile.get('primary') != 'authenticator':
        required.append('mfa_authenticated')
    if is_fallback:
        required += ["post_provision_consent_rejected" if scenario == "fallback-consent" else "post_provision_prt_rejected"]
    else:
        assert "post_provision_prt_rejected" not in initial
    assert_new_events([], initial, required)
    # The allowed group is deliberately on the second Graph membership page.
    assert initial.count("groups_read") >= 2, "Graph membership pagination was not followed"
    account = pwd.getpwnam(USER)
    assert account.pw_uid > 0 and account.pw_gid > 0
    group = command("getent", "group", GROUP).stdout.strip().split(":")
    assert len(group) == 4 and group[0] == "ci-users" and USER in group[3].split(",")
    if collision_uid is not None:
        result = command("getent", "-s", "himmelblau", "group", str(collision_uid))
        by_gid = result.stdout.strip().split(":")
        assert by_gid == group and by_gid[2] == str(collision_uid), f"unexpected NSS group: {by_gid}"
        assert account.pw_gid != collision_uid, "expected ci-users to be a supplementary group"
        assert collision_uid in os.getgrouplist(USER, account.pw_gid), f"{USER} is missing GID {collision_uid}"
    before = events()
    sso()
    assert_new_events(before, events(), ["prt_access_token"])
    if profile.get('authenticator_retry'):
        assert initial.count('device_joined') == 1
        assert 'hello_registered' not in events()
        audit_events()
        print(scenario + ': rejected push, approved retry in one PAM call, NSS and SSO passed')
        return
    if not profile.get('hello', True):
        assert 'hello_registered' not in events()
        command('systemctl', 'restart', 'himmelblaud', timeout=120)
        wait_for(ready)
        if profile.get('restart_broker_password_unsupported'):
            before_rejection = events()
            mark = len(requests())
            pam([('Password', PASSWORD)], success=False, rejection=('broker-password',))
            assert_rejection_witnesses(requests()[mark:], 'broker-password')
            assert not (Counter(events()) - Counter(before_rejection)).keys() & {
                'device_joined', 'prt_issued', 'mfa_authenticated', 'hello_registered'}
            audit_events()
            print(scenario + ': initial password-only SSO passed; unsupported device password grant rejected after restart')
            return
        authenticate_profile(profile, negatives=False)
        assert events().count('device_joined') == 1
        sso()
        audit_events()
        print(scenario + ': fresh password/MFA after restart, NSS and SSO passed')
        return
    before = events()
    pam([("PIN", "96825470")], success=False)
    assert events() == before, "wrong PIN reached Entra"
    pam([("PIN", PIN)])
    assert events().count("hello_registered") == expected_cloud_keys
    assert events().count("device_joined") == 1
    assert events().count("tap_accepted") == (1 if legacy_lifecycle or profile.get("primary") == "tap" else 0)
    # Exercise the daemon's restart path, including its systemd FD store.
    command("systemctl", "restart", "himmelblaud", timeout=120)
    wait_for(ready)
    pam([("PIN", PIN)])
    before = events()
    sso()
    assert_new_events(before, events(), ["prt_access_token"])
    assert events().count("hello_registered") == expected_cloud_keys
    if "expected_prt_faults" in profile:
        check_signin_frequency(scenario, profile["expected_prt_faults"])
    # Clear tokens explicitly: newer systemd units preserve the FD store even
    # across stop/start. The PIN must restore SSO from persisted material.
    command("systemctl", "stop", "himmelblaud", "himmelblaud-tasks", timeout=120)
    command("systemctl", "clean", "--what=fdstore", "himmelblaud")
    command("systemctl", "start", "himmelblaud", "himmelblaud-tasks", timeout=120)
    wait_for(ready)
    pam([("PIN", PIN)])
    assert pwd.getpwnam(USER).pw_uid == account.pw_uid
    before = events()
    sso()
    assert_new_events(before, events(), ["prt_access_token"])
    assert events().count("hello_registered") == expected_cloud_keys
    control("/__control", {"failure": "token"})
    before = events()
    sso(expect_failure=True)
    assert_new_events(before, events(), ["token_rejected"])
    control("/__control", {"failure": None})
    observed = control("/__events")
    Path("/run/auth-events.json").write_text(json.dumps(observed, indent=2))
    assert not any(e["event"] == "unexpected_request" for e in observed), "unexpected fake Entra request"
    # Lose the service, restart the daemon so its online probe runs, then unlock.
    command("systemctl", "stop", "blaud")
    command("systemctl", "stop", "himmelblaud", "himmelblaud-tasks", timeout=120)
    command("systemctl", "start", "himmelblaud", "himmelblaud-tasks", timeout=120)
    wait_for(lambda: command("systemctl", "is-active", "--quiet", "himmelblaud", check=False).returncode == 0
             and Path("/var/run/himmelblaud/socket").is_socket())
    pam([("PIN", "96825470")], success=False)
    pam([("PIN", PIN)])
    command("systemctl", "is-active", "--quiet", "himmelblaud", "himmelblaud-tasks")
    print(scenario + ": device join, PIN, PAM/NSS, native SSO, restart and offline checks passed")


if __name__ == "__main__":
    try:
        main()
    except BaseException:
        print(failure_diagnostic(sys.argv[2] if len(sys.argv)>2 else "fallback"), file=sys.stderr)
        raise

