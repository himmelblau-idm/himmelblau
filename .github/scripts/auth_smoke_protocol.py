"""Software authenticator and bounded client for the installed daemon's PAM socket.

No credentials or assertions are printed. FIDO signs the daemon's actual challenge;
verification and enrollment still run in the real client and server.
"""
import base64
import hashlib
import hmac
import json
import os
import tempfile
import re
from pathlib import Path
import socket
import struct
import subprocess
import time


def read_request_records(path):
    """Read committed JSONL records while the fake server appends a new one."""
    if not path.exists():
        return []
    # Newline is the record boundary. The writer may be in the middle of a
    # JSON token or UTF-8 character; never parse that uncommitted suffix.
    # Malformed completed records must still fail the smoke test.
    return [json.loads(line) for line in path.read_bytes().splitlines(keepends=True)
            if line.endswith(b'\n') and line not in (b'\n', b'\r\n')]


PASSWORD = 'Smoke-test-password-42!'
TOTP_SECRET = b'12345678901234567890'
# unix_user_online_auth_step defaults to 180 polls when the SDK advertises
# no limit. Mittelblau SAS advertises 60. Exceed both, and require the daemon's
# explicit timeout diagnostic so a changed limit cannot silently pass.
VOICE_TIMEOUT_POLL = 180 + 1
MAX_DAEMON_RESPONSE = 1024 * 1024


def url64(value):
    return base64.urlsafe_b64encode(value).rstrip(b'=').decode()


_last_totp_step = None


def totp(now=None):
    global _last_totp_step
    now = time.time() if now is None else now
    # Avoid crossing a time step during a slower packaged-client round trip.
    if now % 30 > 25 or int(now) // 30 == _last_totp_step:
        time.sleep(31 - now % 30)
        now = time.time()
    _last_totp_step = int(now) // 30
    return totp_code(now)


def totp_code(now):
    digest = hmac.digest(TOTP_SECRET, struct.pack('>Q', int(now) // 30), 'sha1')
    offset = digest[-1] & 15
    return f'{(int.from_bytes(digest[offset:offset+4], "big") & 0x7fffffff) % 1000000:06}'


def assertion(challenge, key, fault=None, count=1):
    origin = 'https://login.microsoftonline.com'
    client = dict(type='webauthn.get', challenge=url64(challenge.encode()),
                  origin=origin, crossOrigin=False)
    if fault == 'challenge':
        client['challenge'] = url64(b'unrelated-challenge')
    if fault == 'origin':
        client['origin'] = 'https://attacker.example.test'
    if fault == 'type':
        client['type'] = 'webauthn.create'
    if fault == 'cross-origin':
        client['crossOrigin'] = True
    data = json.dumps(client, separators=(',', ':')).encode()
    rp = b'wrong.example.test' if fault == 'rp' else b'login.microsoftonline.com'
    flags = {'presence': 4, 'verification': 1, 'backup': 21}.get(fault, 5)
    auth = hashlib.sha256(rp).digest() + bytes([flags]) + struct.pack('>I', count)
    signed = auth + hashlib.sha256(data).digest()
    signature = subprocess.run(['openssl', 'dgst', '-sha256', '-sign', str(key)],
                               input=signed, capture_output=True, check=True, timeout=10).stdout
    if fault == 'signature':
        signature = signature[:-1] + bytes([signature[-1] ^ 1])
    return json.dumps(dict(id=url64(b'unknown' if fault == 'credential' else b'smoke-security-key'),
                           clientDataJSON=url64(data), authenticatorData=url64(auth),
                           signature=url64(signature)))


def notification_reply(message, delivery, action='approve'):
    match = re.search(r"number '([1-9][0-9])'", message)
    assert match, 'Authenticator number was not displayed'
    number = match[1]
    assert number == delivery['number'], 'displayed Authenticator number differs from phone delivery'
    assert action in ('approve', 'deny', 'wrong-number', 'pending')
    if action == 'pending':
        return None
    if action == 'wrong-number':
        number = str(10 + (int(number) - 9) % 90)
    return dict(transaction=delivery['transaction'], number=number,
                decision='deny' if action == 'deny' else 'approve')


def acknowledge_notification(message, profile, directory=Path('/run/fake-entra'), *, action_for_delivery=None):
    if 'Authenticator' not in message or 'number' not in message:
        return
    delivery_path = directory / 'authenticator-delivery.json'
    assert delivery_path.is_file(), 'Authenticator prompt has no phone delivery file'
    delivery = json.loads(delivery_path.read_text())
    decision = action_for_delivery(delivery) if action_for_delivery else profile.get('authenticator_action', 'approve')
    action = notification_reply(message, delivery, decision)
    if action is not None:
        path = directory / 'authenticator-action.json'
        with tempfile.NamedTemporaryFile(mode='w', dir=directory, prefix='.authenticator-action-', delete=False) as output:
            temporary = Path(output.name)
            try:
                json.dump(action, output)
                output.close()
                os.replace(temporary, path)
            finally:
                temporary.unlink(missing_ok=True)


class Daemon:
    def __enter__(self):
        self.stream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.stream.settimeout(60)
        self.stream.connect('/var/run/himmelblaud/socket')
        return self

    def __exit__(self, *args):
        self.stream.close()

    def request(self, request):
        deadline = time.monotonic() + 60
        self.stream.settimeout(60)
        self.stream.sendall(json.dumps(request).encode())
        response = b''
        while True:
            remaining = deadline - time.monotonic()
            assert remaining > 0, 'daemon response deadline exceeded'
            self.stream.settimeout(remaining)
            chunk = self.stream.recv(4096)
            assert chunk, 'daemon closed without a complete response'
            response += chunk
            assert len(response) <= MAX_DAEMON_RESPONSE, 'daemon response exceeds size limit'
            try:
                decoded = json.loads(response)
            except UnicodeDecodeError as error:
                if error.reason == 'unexpected end of data' and error.end == len(response):
                    continue
                raise AssertionError('invalid UTF-8 in daemon response') from error
            except json.JSONDecodeError:
                continue
            assert isinstance(decoded, dict) and 'PamAuthenticateStepResponse' in decoded, 'unexpected daemon response'
            return decoded['PamAuthenticateStepResponse']

    def step(self, kind, **values):
        return self.request({'PamAuthenticateStep': {kind: values} if values else kind})

    def start(self, user, remote=False, force=False):
        return self.request({'PamAuthenticateInit': [user, 'remote:sshd' if remote else 'himmelblau-ci', False, force]})


_fido_counter = 0
_last_assertion = None


def daemon_login(user, scenario, pin, invalid=False):
    """Drive FIDO/negative-policy cases, requiring an explicit final verdict."""
    global _fido_counter, _last_assertion
    with Daemon() as daemon:
        response = daemon.start(user, scenario.get('remote', False), force=True)
        password_seen = False
        factor_seen = False
        for _ in range(65):
            if isinstance(response, str):
                if response == 'MFAPollWait' and scenario.get('poll_timeout'):
                    response = daemon.step('MFAPoll', poll_attempt=VOICE_TIMEOUT_POLL)
                    continue
                assert response == 'Success' and not invalid and not scenario.get('denied'), 'unexpected terminal auth result'
                assert factor_seen, 'FIDO authentication bypassed the authenticator'
                return
            assert isinstance(response, dict) and len(response) == 1
            kind, value = next(iter(response.items()))
            if kind in ('Denied', 'InitDenied'):
                assert invalid or scenario.get('denied'), 'authentication was denied'
                if invalid or scenario.get('legacy_tap_wrong_length'):
                    assert factor_seen, 'negative case never submitted its credential'
                assert value, 'denial has no diagnostic'
                diagnostic = str(value).lower()
                assert not any(word in diagnostic for word in ('network outage', 'temporarily unavailable', 'offline')), 'infrastructure failure is not an authentication denial'
                if scenario.get('poll_timeout'):
                    assert 'timed out' in diagnostic, 'expected explicit polling timeout'
                return
            if kind == 'Password':
                assert scenario.get('primary') != 'fido', 'passwordless FIDO requested a password'
                assert not password_seen, 'repeated password prompt'
                password_seen = True
                response = daemon.step('Password', cred=PASSWORD)
            elif kind == 'Fido':
                factor_seen = True
                assert scenario['primary'] == 'fido' or password_seen, 'password + FIDO omitted password'
                fault = scenario.get('fido_fault', 'signature') if invalid else None
                count = _fido_counter if fault == 'counter' else _fido_counter + 1
                signed = (_last_assertion if fault == 'replay' else
                          assertion(value['fido_challenge'], Path('/run/fake-entra/' + ('fido-rsa.key' if scenario.get('key_algo') == 'rsa' else 'fido.key')), fault, count))
                if not invalid:
                    _fido_counter = count
                    _last_assertion = signed
                response = daemon.step('Fido', assertion=signed)
            elif kind == 'Input':
                assert scenario.get('legacy_tap_wrong_length'), 'unexpected code prompt'
                factor_seen = True
                fixture = json.loads(Path('/run/fake-entra/fixture.json').read_text())
                response = daemon.step('Input', cred=fixture['tap'] + 'x')
            elif kind == 'MFAPoll':
                assert scenario.get('poll_timeout'), 'unexpected polling challenge'
                acknowledge_notification(value.get('msg', ''), scenario)
                response = daemon.step('MFAPoll', poll_attempt=1)
            elif kind == 'SetupPin':
                assert not invalid and not scenario.get('denied'), 'failed factor reached PIN provisioning'
                response = daemon.step('SetupPin', pin=pin)
            else:
                raise AssertionError('unexpected authentication stage: ' + kind)
        raise AssertionError('authentication exceeded stage limit')
