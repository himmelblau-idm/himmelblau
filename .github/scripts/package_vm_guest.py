#!/usr/bin/env python3
"""Run policy and TPM checks inside a disposable VM, never on the runner."""
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

import package_smoke_guest as smoke
from package_upgrade_guest import persistent, preserved

STATE = Path('/var/lib/himmelblau-vm-test.json')
HOME = Path('/home/ci')


def run(*args, timeout=600):
    print('+', ' '.join(map(str, args)), flush=True)
    subprocess.run(list(map(str, args)), check=True, timeout=timeout)


def enforcing_domains():
    if smoke.command('getenforce').stdout.strip() != 'Enforcing':
        raise RuntimeError('SELinux must be globally enforcing')
    permissive = smoke.command('seinfo', '--permissive').stdout
    for domain in ('himmelblaud_t', 'himmelblaud_tasks_t', 'himmelblaud_orchestrator_t'):
        if re.search(r'^\s*(?:type\s+)?' + domain + r'[,;\s]*$', permissive, re.M):
            raise RuntimeError('Test domain is permissive: ' + domain)
    for unit, domain in [('himmelblaud', 'himmelblaud_t'), ('himmelblaud-tasks', 'himmelblaud_tasks_t')]:
        pid = smoke.command('systemctl', 'show', unit, '-p', 'MainPID', '--value').stdout.strip()
        if ':' + domain + ':' not in Path('/proc/' + pid + '/attr/current').read_text():
            raise RuntimeError('Daemon is running outside its SELinux domain')


def enforce_test_policy():
    # The shipped module currently declares these domains permissive. Compile
    # a stricter TEST-ONLY copy in the disposable VM; never change source policy
    # or mistake global Enforcing for actual domain enforcement.
    directory = Path('/usr/share/selinux/packages/himmelblaud')
    source = directory / 'himmelblaud.te'
    text = source.read_text()
    text = re.sub(r'^\s*permissive\s+himmelblaud(?:_tasks|_orchestrator)?_t\s*;\s*$', '', text, flags=re.M)
    source.write_text(text)
    subprocess.run(['make', '-f', '/usr/share/selinux/devel/Makefile', 'himmelblaud.pp'], cwd=directory, check=True, timeout=300)
    run('semodule', '-i', directory / 'himmelblaud.pp')
    paths = [Path(shutil.which(name)).resolve() for name in ('himmelblaud', 'himmelblaud_tasks')]
    paths += [Path(p) for p in ('/etc/himmelblau', '/usr/lib/himmelblau', '/run/himmelblaud',
                               '/var/lib/himmelblaud', '/var/cache/himmelblaud',
                               '/var/cache/nss-himmelblau', '/var/cache/himmelblau-policies') if Path(p).exists()]
    run('restorecon', '-RF', *paths)


def policy_checks(target):
    if target == 'fedora44':
        enforcing_domains()
        run('python3', HOME / 'regression/test_selinux_home_labels.py')
    else:
        profiles = Path('/sys/kernel/security/apparmor/profiles').read_text()
        if 'himmelblau-orchestrator-container (enforce)' not in profiles.splitlines():
            raise RuntimeError('Packaged AppArmor profile is not loaded in enforce mode')
        context = smoke.command('aa-exec', '-p', 'himmelblau-orchestrator-container',
                                '--', '/usr/bin/cat', '/proc/self/attr/current').stdout.strip()
        if context != 'himmelblau-orchestrator-container (enforce)':
            raise RuntimeError('Probe process did not enter the packaged AppArmor profile: ' + context)


def message_text(value):
    """Decode journal binary fields and repeated fields without losing denials."""
    if value is None:
        return ''
    if isinstance(value, list):
        if all(type(part) is int and 0 <= part <= 255 for part in value):
            return bytes(value).decode('utf-8', errors='replace')
        return '\n'.join(message_text(part) for part in value)
    return str(value)


def no_policy_denials(since):
    entries = smoke.command('journalctl', '--no-pager', '--all', '-o', 'json', '--since', '@' + str(since)).stdout
    messages = [message_text(json.loads(line).get('MESSAGE')) for line in entries.splitlines()]
    audit = Path('/var/log/audit/audit.log')
    if audit.exists():
        for line in audit.read_text().splitlines():
            timestamp = re.search(r'msg=audit\((\d+)(?:\.\d+)?:', line)
            if timestamp and int(timestamp[1]) >= since:
                messages.append(line)
    for message in messages:
        if ('avc:  denied' in message or re.search(r'avc:\s+denied', message) or 'apparmor="DENIED"' in message) and 'himmelblau' in message:
            raise RuntimeError('Kernel logged a Himmelblau policy denial; see diagnostics')


def prepare(target):
    fmt = 'rpm' if target == 'fedora44' else 'deb'
    wanted = {'himmelblau', 'nss-himmelblau',
              'himmelblau-selinux' if fmt == 'rpm' else 'himmelblau-apparmor'}
    selected = {}
    for package in sorted((HOME / 'packages').rglob('*.' + fmt)):
        query = ('rpm', '-qp', '--qf', '%{NAME}', str(package)) if fmt == 'rpm' else ('dpkg-deb', '--field', str(package), 'Package')
        name = smoke.command(*query).stdout.strip()
        if name in wanted:
            if name in selected:
                raise RuntimeError('Duplicate VM candidate package: ' + name)
            selected[name] = package
    packages = list(selected.values())
    if len(packages) != 3:
        raise RuntimeError('VM tests require exactly daemon, NSS and native policy packages')
    config = Path('/etc/himmelblau/himmelblau.conf')
    config.parent.mkdir(exist_ok=True)
    config.write_text('[global]\ndomain = himmelblau-idm.org\nhsm_type = tpm\ntpm_tcti_name = device:/dev/tpmrm0\ncn_name_mapping = false\nselinux = ' + ('true' if fmt == 'rpm' else 'false') + '\n')
    if fmt == 'rpm':
        run('dnf', 'install', '-y', 'python3', 'tpm2-tools', 'audit', 'setools-console', 'policycoreutils-python-utils', 'selinux-policy-devel', timeout=900)
        run('dnf', 'install', '-y', '--setopt=install_weak_deps=False', *packages, timeout=900)
    else:
        run('apt-get', 'update')
        run('env', 'DEBIAN_FRONTEND=noninteractive', 'apt-get', 'install', '-y', '--no-install-recommends', 'python3', 'tpm2-tools', 'apparmor', 'apparmor-utils', *packages, timeout=900)
    run('systemctl', 'stop', *smoke.SERVICES)
    if not Path('/dev/tpmrm0').exists():
        raise RuntimeError('QEMU did not expose a TPM resource-manager device')
    run('tpm2_getcap', '-T', 'device:/dev/tpmrm0', 'properties-fixed')
    since = int(time.time())
    run('systemctl', 'enable', *smoke.SERVICES)
    run('systemctl', 'start', *smoke.SERVICES)
    smoke.healthy()
    smoke.nss()
    before = persistent()
    run('systemctl', 'restart', *smoke.SERVICES)
    smoke.healthy()
    if not preserved(before, persistent()):
        raise RuntimeError('TPM-backed daemon state did not survive service restart')
    STATE.write_text(json.dumps({'persistent': before, 'since': since}))
    STATE.chmod(0o600)
    print('TPM-backed state survived service restart', flush=True)


def lifecycle(target):
    # Real user-manager execution enables the existing opt-in lifecycle suite.
    run('loginctl', 'enable-linger', 'ci')
    uid = smoke.command('id', '-u', 'ci').stdout.strip()
    run('systemctl', 'start', f'user@{uid}.service')
    run('runuser', '-u', 'ci', '--', 'env', 'XDG_RUNTIME_DIR=/run/user/' + uid,
        'DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/' + uid + '/bus', 'HIMMELBLAU_SYSTEMD_TESTS=1',
        'python3', HOME / 'regression/test_systemd_fdstore.py', '-v')


def verify(target):
    smoke.healthy()
    smoke.nss()
    run('tpm2_getcap', '-T', 'device:/dev/tpmrm0', 'properties-fixed')
    if not preserved(json.loads(STATE.read_text())['persistent'], persistent()):
        raise RuntimeError('TPM-backed daemon state did not survive reboot')
    print('TPM-backed services passed after reboot', flush=True)


def strict_policy(target):
    since = int(time.time())
    if target == 'fedora44':
        run('systemctl', 'stop', *smoke.SERVICES)
        enforce_test_policy()
    else:
        run('apparmor_parser', '-r', '/etc/apparmor.d/himmelblau-orchestrator-container')
    run('systemctl', 'restart', *smoke.SERVICES)
    smoke.healthy()
    smoke.nss()
    policy_checks(target)
    no_policy_denials(since)
    print('Strict policy checks passed', flush=True)


if __name__ == '__main__':
    action, target = sys.argv[1:]
    if action == 'prepare':
        prepare(target)
    elif action == 'verify':
        verify(target)
    elif action == 'policy':
        strict_policy(target)
    elif action == 'lifecycle':
        lifecycle(target)
    else:
        raise ValueError('Unknown VM probe')
