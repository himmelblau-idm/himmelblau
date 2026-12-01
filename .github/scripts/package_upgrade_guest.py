#!/usr/bin/env python3
"""Assert real package transactions preserve configuration and initialized state.

No enrollment or authenticated-user fixture is created. The persistent HSM key,
PIN and unauthenticated identity mapping are checked, not cached user logins.
"""
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

import package_smoke_guest as guest

STATE = Path('/var/lib/himmelblau-upgrade-test')
CONFIG = Path('/etc/himmelblau/himmelblau.conf')
DB = Path('/var/cache/himmelblaud/himmelblau.cache.db')
PIN_DIRECTORY = Path('/var/lib/himmelblaud')
SOCKETS = ('himmelblaud.socket', 'himmelblaud-tasks.socket', 'himmelblaud-broker.socket')
START_MESSAGES = {'7d4958e842da4a758f6c1cdc7b36dcc5', '39f53479d3a045ac8e11786248231fbf'}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def installed():
    if Path('/etc/debian_version').exists():
        return guest.command('dpkg-query', '-W', '-f=${Version}', 'himmelblau').stdout.strip()
    return guest.command('rpm', '-q', '--qf', '%{VERSION}-%{RELEASE}', 'himmelblau').stdout.strip()


def identity():
    fields = guest.command('getent', 'passwd', 'tux@himmelblau-idm.org', timeout=60).stdout.strip().split(':')
    if len(fields) != 7 or fields[0] != 'tux@himmelblau-idm.org' or not all(v.isascii() and v.isdigit() for v in fields[2:4]):
        raise RuntimeError('Invalid baseline/candidate passwd response')
    return fields[2:4]


def persistent():
    with closing(sqlite3.connect(f'file:{DB}?mode=ro', uri=True)) as db:
        if db.execute('PRAGMA integrity_check').fetchone() != ('ok',):
            raise RuntimeError('Cache database integrity check failed')
        # Startup keys live in hsm_int_t. Tagged enrollment keys in hsm_data_t
        # may legitimately be absent before the first authenticated login.
        internal = db.execute('SELECT key, value FROM hsm_int_t ORDER BY key').fetchall()
        tagged = db.execute('SELECT key, value FROM hsm_data_t ORDER BY key').fetchall()
    if not {'mk', 'hmac'}.issubset(key for key, _ in internal):
        raise RuntimeError('The baseline did not initialize persistent machine and HMAC keys')
    keys = [(table + ':' + key, value) for table, rows in
            [('hsm_int_t', internal), ('hsm_data_t', tagged)] for key, value in rows]
    pin = next((p for name in ('hsm-pin-nopcr.enc', 'hsm-pin.enc', 'hsm-pin')
                if (p := PIN_DIRECTORY / name).is_file()), None)
    if pin is None:
        raise RuntimeError('The baseline did not initialize an HSM PIN')
    if pin.suffix == '.enc':
        # systemd can legitimately rewrap the same PIN with fresh ciphertext
        # on every boot. Compare its effective value, never encrypted bytes.
        data = subprocess.check_output(['systemd-creds', 'decrypt', '--name=hsm-pin', str(pin), '-'],
                                       stderr=subprocess.PIPE, timeout=30)
    else:
        data = pin.read_bytes()
    return {'keys': {key: digest(value.encode() if isinstance(value, str) else value) for key, value in keys},
            'pin': digest(data), 'config': digest(CONFIG.read_bytes())}


def preserved(before, after):
    return (before['config'] == after['config'] and before['pin'] == after['pin']
            and all(after['keys'].get(key) == value for key, value in before['keys'].items()))


def assert_disabled():
    for unit in guest.SERVICES:
        if guest.command('systemctl', 'is-enabled', '--quiet', unit, check=False).returncode == 0:
            raise RuntimeError('Upgrade enabled a deliberately disabled service')
        if guest.command('systemctl', 'is-active', '--quiet', unit, check=False).returncode == 0:
            raise RuntimeError('Upgrade started a deliberately disabled service')

    for unit in SOCKETS:
        code = guest.command('systemctl', 'is-active', '--quiet', unit, check=False).returncode
        if code == 0:
            raise RuntimeError('Upgrade left an activation socket listening: ' + unit)
        if code not in (3, 4):  # inactive or not installed on this build
            raise RuntimeError('Could not inspect activation socket: ' + unit)


def journal_checkpoint():
    # Keep the checkpoint usable after restarting the systemd container.
    Path('/var/log/journal').mkdir(parents=True, exist_ok=True)
    guest.command('journalctl', '--flush')
    guest.command('journalctl', '--sync')
    output = guest.command('journalctl', '--no-pager', '-n', '0', '--show-cursor').stdout
    for line in output.splitlines():
        if line.startswith('-- cursor: '):
            return line.removeprefix('-- cursor: ').strip()
    raise RuntimeError('Could not checkpoint service start history')


def assert_no_starts(cursor):
    guest.command('journalctl', '--sync')
    records = guest.command('journalctl', '--no-pager', '--all', '-o', 'json',
                            '--after-cursor=' + cursor).stdout
    for line in records.splitlines():
        entry = json.loads(line)
        if (entry.get('_SYSTEMD_UNIT') in guest.SERVICES
                or (entry.get('UNIT') in guest.SERVICES
                    and entry.get('MESSAGE_ID') in START_MESSAGES)):
            raise RuntimeError('Upgrade started a disabled service, including a transient invocation')


def invocations():
    result = {}
    for unit in guest.SERVICES:
        value = guest.command('systemctl', 'show', '--property=InvocationID', '--value', unit).stdout.strip()
        if len(value) != 32 or any(c not in '0123456789abcdef' for c in value) or value == '0' * 32:
            raise RuntimeError('Service has no live invocation: ' + unit)
        result[unit] = value
    return result


def require_restarted(before, after):
    if any(after.get(unit) == value for unit, value in before.items()):
        raise RuntimeError('Upgrade did not restart every previously active daemon')


def prepare(disabled):
    guest.main_services()
    # A comment is intentionally retained byte-for-byte by the transaction.
    with CONFIG.open('a') as config:
        config.write('# Preserve local configuration across package upgrades\n')
    guest.command('systemctl', 'enable', *guest.SERVICES)
    STATE.mkdir(mode=0o700)
    snapshot = {
        'version': installed(), 'identity': identity(), 'persistent': persistent(),
        'invocations': invocations(),
    }
    if disabled:
        guest.command('systemctl', 'disable', '--now', *guest.SERVICES)
        # Socket activation must not restart the deliberately stopped services.
        for unit in SOCKETS:
            guest.command('systemctl', 'disable', '--now', unit, check=False)
        assert_disabled()
        snapshot['journal_cursor'] = journal_checkpoint()
    (STATE / 'snapshot.json').write_text(json.dumps(snapshot))


def verify(disabled, expected, transaction=False):
    before = json.loads((STATE / 'snapshot.json').read_text())
    actual = installed()
    if actual != expected or actual == before['version']:
        raise RuntimeError('Package manager did not install a different candidate version')
    if disabled:
        assert_disabled()
        assert_no_starts(before['journal_cursor'])
        # Inspect the existing database without starting the daemon.
    else:
        guest.healthy()
        if transaction:
            require_restarted(before['invocations'], invocations())
        if identity() != before['identity']:
            raise RuntimeError('Upgrade changed the existing UID/GID mapping')
    if not preserved(before['persistent'], persistent()):
        raise RuntimeError('Upgrade lost configuration, persistent HSM keys, or PIN')
    print('Upgrade state checks passed (' + ('disabled' if disabled else 'active') + ')', flush=True)


if __name__ == '__main__':
    action, scenario = sys.argv[1:3]
    if action == 'prepare':
        prepare(scenario == 'disabled')
    elif action == 'verify':
        verify(scenario == 'disabled', sys.argv[3], transaction='--transaction' in sys.argv[4:])
    else:
        raise ValueError('Unknown upgrade action')
