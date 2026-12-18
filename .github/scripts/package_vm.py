#!/usr/bin/env python3
"""Boot disposable cloud-image VMs with a persistent emulated TPM 2.0."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shlex
import socket
import subprocess
import tempfile
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[2]


def run(*args, **kwargs):
    print('+', shlex.join(map(str, args)), flush=True)
    return subprocess.run(list(map(str, args)), check=True, timeout=kwargs.pop('timeout', 900), **kwargs)


def get(url):
    with urllib.request.urlopen(url, timeout=60) as response:
        return response.read()


def fedora_image(records):
    selected = [r for r in records if r.get('version') == '44' and r.get('arch') == 'x86_64'
                and r.get('variant') == 'Cloud' and r.get('subvariant') == 'Cloud_Base'
                and re.fullmatch(r'https://download\.fedoraproject\.org/.*/Fedora-Cloud-Base-Generic-44-[\w.]+\.x86_64\.qcow2', r.get('link', ''))]
    if len(selected) != 1 or not re.fullmatch('[a-f0-9]{64}', selected[0].get('sha256', '')):
        raise ValueError('Expected one official Fedora 44 generic cloud image with SHA256')
    return selected[0]['link'], selected[0]['sha256']


def image_spec(target):
    if target == 'fedora44':
        return fedora_image(json.loads(get('https://fedoraproject.org/releases.json')))
    base = 'https://cloud-images.ubuntu.com/releases/26.04/release/'
    name = 'ubuntu-26.04-server-cloudimg-amd64.img'
    matches = re.findall(r'^([a-f0-9]{64})\s+\*?' + re.escape(name) + r'$', get(base + 'SHA256SUMS').decode(), re.M)
    if len(matches) != 1:
        raise ValueError('Ubuntu image checksum is missing or ambiguous')
    return base + name, matches[0]


def wait_for(probe, process, timeout=600, tpm=None):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError('QEMU exited before the guest became ready')
        if tpm is not None and tpm.poll() is not None:
            raise RuntimeError('swtpm exited before the guest became ready')
        try:
            if probe():
                return
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            pass
        time.sleep(3)
    raise RuntimeError('Timed out waiting for the VM')


def cloud_init_ready(remote):
    result = remote('sudo cloud-init status --wait --format json', timeout=600,
                    capture_output=True, text=True, check=False)
    print(result.stdout, flush=True)
    if result.returncode not in (0, 2):
        raise RuntimeError('cloud-init failed: ' + result.stderr)
    status = json.loads(result.stdout)
    if status.get('status') != 'done' or status.get('errors'):
        raise RuntimeError('cloud-init did not complete successfully')
    # Code 2 denotes recoverable errors. Still require usable systemd and SSH.
    state = remote('systemctl is-system-running --wait', capture_output=True,
                   text=True, check=False, timeout=300).stdout.strip()
    if state not in ('running', 'degraded'):
        raise RuntimeError('Guest systemd did not become ready: ' + state)


def main(target):
    logs = ROOT / 'vm-diagnostics'
    logs.mkdir(exist_ok=True)
    # Never let diagnostics from a previous successful invocation describe
    # this run, including a run that fails its first prerequisite.
    for marker in [logs / 'passed', *logs.glob('*-passed')]:
        marker.unlink(missing_ok=True)
    if not Path('/dev/kvm').exists():
        raise RuntimeError('VM checks require a KVM-enabled runner; refusing to silently skip')
    with tempfile.TemporaryDirectory(prefix='himmel-vm-', dir='/tmp') as temp:
        work = Path(temp)
        url, checksum = image_spec(target)
        (logs / 'image.json').write_text(json.dumps({'url': url, 'sha256': checksum}) + '\n')
        run('curl', '--fail', '--location', '--retry', '3', '--proto', '=https', url, '-o', work / 'base.qcow2')
        with (work / 'base.qcow2').open('rb') as disk:
            digest = hashlib.file_digest(disk, 'sha256').hexdigest()
        if digest != checksum:
            raise RuntimeError('Cloud image SHA256 mismatch')
        run('qemu-img', 'create', '-f', 'qcow2', '-F', 'qcow2', '-b', work / 'base.qcow2', work / 'disk.qcow2', '24G')
        run('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', work / 'key')
        userdata = {'users': ['default', {'name': 'ci', 'sudo': 'ALL=(ALL) NOPASSWD:ALL',
                    'shell': '/bin/bash', 'lock_passwd': True,
                    'ssh_authorized_keys': [(work / 'key.pub').read_text().strip()]}],
                    # Hostname changes can produce a recoverable cloud-init error in
                    # the Fedora image; these tests do not require a custom hostname.
                    'preserve_hostname': True, 'ssh_pwauth': False, 'disable_root': True}
        (work / 'user-data').write_text('#cloud-config\n' + json.dumps(userdata))
        (work / 'meta-data').write_text('instance-id: himmelblau-ci\n')
        run('cloud-localds', work / 'seed.img', work / 'user-data', work / 'meta-data')
        common = ['-i', str(work / 'key'), '-o', 'StrictHostKeyChecking=accept-new', '-o',
                  'UserKnownHostsFile=' + str(work / 'known_hosts'), '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10']
        def remote(command, **kwargs):
            if tpm is not None and tpm.poll() is not None:
                raise RuntimeError('swtpm exited during VM checks')
            return subprocess.run([*ssh, command], check=kwargs.pop('check', True),
                                  timeout=kwargs.pop('timeout', 120), **kwargs)
        def boot_id():
            return remote('cat /proc/sys/kernel/random/boot_id', capture_output=True, text=True).stdout.strip()
        tpm = vm = None
        with (logs / 'tpm.log').open('w') as tpm_log, (logs / 'console.log').open('w') as console:
            try:
                tpm = subprocess.Popen(['swtpm', 'socket', '--tpm2', '--tpmstate', 'dir=' + temp,
                     '--ctrl', 'type=unixio,path=' + temp + '/tpm.sock', '--flags', 'not-need-init,startup-clear'], stdout=tpm_log, stderr=subprocess.STDOUT)
                deadline = time.monotonic() + 30
                while not (work / 'tpm.sock').exists():
                    if tpm.poll() is not None or time.monotonic() > deadline:
                        raise RuntimeError('swtpm did not start')
                    time.sleep(.1)
                for attempt in range(3):
                    # The ephemeral port can be taken between bind and QEMU.
                    # Retry only that specific startup failure with a new port.
                    with socket.socket() as bound:
                        bound.bind(('127.0.0.1', 0))
                        port = bound.getsockname()[1]
                    ssh = ['ssh', *common, '-p', str(port), 'ci@127.0.0.1']
                    scp = ['scp', *common, '-P', str(port)]
                    console.flush()
                    console_start = console.tell()
                    vm = subprocess.Popen(['qemu-system-x86_64', '-enable-kvm', '-machine', 'q35', '-cpu', 'host', '-m', '3072', '-smp', '2',
                        '-drive', f'file={work}/disk.qcow2,if=virtio,format=qcow2',
                        '-drive', f'file={work}/seed.img,if=virtio,format=raw,readonly=on',
                        '-netdev', f'user,id=net0,hostfwd=tcp:127.0.0.1:{port}-:22', '-device', 'virtio-net-pci,netdev=net0',
                        '-chardev', f'socket,id=chrtpm,path={work}/tpm.sock', '-tpmdev', 'emulator,id=tpm0,chardev=chrtpm', '-device', 'tpm-tis,tpmdev=tpm0',
                        '-display', 'none', '-serial', 'file:' + str(logs / 'serial.log'), '-monitor', 'none'], stdout=console, stderr=subprocess.STDOUT)
                    try:
                        wait_for(lambda: bool(boot_id()), vm, tpm=tpm)
                        break
                    except RuntimeError:
                        console.flush()
                        detail = (logs / 'console.log').read_text()[console_start:]
                        if attempt == 2 or vm.poll() is None or 'host forwarding rule' not in detail:
                            raise
                cloud_init_ready(remote)
                run(*scp, '-r', ROOT / 'smoke-artifacts', 'ci@127.0.0.1:packages')
                run(*scp, '-r', ROOT / '.github/scripts', 'ci@127.0.0.1:smoke')
                run(*scp, '-r', ROOT / 'scripts', 'ci@127.0.0.1:regression')
                remote('sudo python3 smoke/package_vm_guest.py prepare ' + target, timeout=1800)
                before = boot_id()
                subprocess.run([*ssh, 'sudo systemctl reboot'], check=False, timeout=30)
                wait_for(lambda: boot_id() != before, vm, tpm=tpm)
                cloud_init_ready(remote)
                remote('sudo python3 smoke/package_vm_guest.py verify ' + target, timeout=900)
                (logs / 'tpm-passed').write_text('TPM state survived restart and reboot\n')
                failures = []
                for action in ('lifecycle', 'policy'):
                    try:
                        remote('sudo python3 smoke/package_vm_guest.py ' + action + ' ' + target, timeout=900)
                        (logs / (action + '-passed')).write_text(action + ' passed\n')
                    except (subprocess.SubprocessError, RuntimeError) as error:
                        print(f'{action} checks failed: {error}', flush=True)
                        failures.append(action)
                if failures:
                    raise RuntimeError('VM checks failed: ' + ', '.join(failures))
                (logs / 'passed').write_text('Policy, TPM persistence and VM reboot checks passed\n')
            finally:
                if vm is not None:
                    for label, command in [('journal', 'sudo journalctl -b --no-pager'), ('audit', 'sudo cat /var/log/audit/audit.log'),
                                           ('units', 'sudo systemctl status himmelblaud himmelblaud-tasks --no-pager'),
                                           ('cloud-init', 'sudo cloud-init status --long --format json')]:
                        try:
                            with (logs / (label + '.log')).open('w') as output:
                                subprocess.run([*ssh, command], stdout=output, stderr=subprocess.STDOUT, timeout=30, check=False)
                        except subprocess.TimeoutExpired:
                            pass
                for process in (vm, tpm):
                    if process is not None:
                        process.terminate()
                        try:
                            process.wait(timeout=15)
                        except subprocess.TimeoutExpired:
                            process.kill()
                            process.wait()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('target', choices=['ubuntu26.04', 'fedora44'])
    main(parser.parse_args().target)
