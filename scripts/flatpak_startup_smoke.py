#!/usr/bin/env python3
"""Exercise an installed test bundle against blaud on a disposable GitHub VM."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
import urllib.request
import ssl

APP_ID = 'org.himmelblau_idm.Workspace'
ROOT = Path(__file__).resolve().parents[1]


def inside():
    # Match the packaged launcher for the supervisor's fresh child interpreters.
    os.environ['PYTHONPATH'] = '/app/lib/himmelblau-workspace'
    sys.path.insert(0, '/app/lib/himmelblau-workspace')
    from himmelblau_workspace.config import Paths, Settings, load_settings, ConfigurationError
    from himmelblau_workspace.supervisor import Supervisor

    class DiagnosticSupervisor(Supervisor):
        def spawn(self, name, command, **kwargs):
            kwargs['stderr'] = sys.stderr
            return super().spawn(name, command, **kwargs)

    paths = Paths.from_environment()
    supervisor = DiagnosticSupervisor(paths)
    try:
        supervisor.start_daemon(Settings('TUX@EXAMPLE.TEST'))
        assert load_settings(paths).account == 'tux@example.test'
        assert paths.effective.stat().st_mode & 0o777 == 0o600
        text = paths.effective.read_text()
        for expected in ('domain = example.test', 'pam_allow_groups = tux@example.test',
                         'hsm_type = soft', 'apply_policy = false'):
            assert expected in text, expected
        try:
            Settings('tux@example.test', additional='socket_path=/run/host.sock').validate()
        except ConfigurationError:
            pass
        else:
            raise AssertionError('reserved configuration option accepted')
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(60)
            connection.connect(str(supervisor.runtime / 'resolver.sock'))
            connection.sendall(b'"Status"')
            assert json.loads(connection.recv(65536)) == 'Ok', 'daemon is offline'
        supervisor.start_broker()
        assert supervisor.child_failure() is None
        children = list(supervisor.children.values())
    finally:
        supervisor.close()
    assert all(child.poll() is not None for child in children)
    assert not supervisor.runtime.exists()
    print('PASS: installed Flatpak configuration, online daemon, private broker and cleanup')


def host():
    if os.environ.get('GITHUB_ACTIONS') != 'true':
        raise SystemExit('Host setup requires a disposable GitHub Actions VM')
    pki = ROOT / 'target/flatpak-startup-pki'
    binary = ROOT / 'target/blaud/release/blaud'
    subprocess.run([str(binary), 'pki', str(pki)], check=True)
    fixture = json.loads((pki / 'fixture.json').read_text())
    hosts = Path('/etc/hosts').read_bytes()
    server = None
    try:
        replacement = hosts + ('\n127.0.0.1 ' + ' '.join(fixture['hosts']) + '\n').encode()
        subprocess.run(['sudo', '-n', 'tee', '/etc/hosts'], input=replacement,
                       stdout=subprocess.DEVNULL, check=True)
        server = subprocess.Popen(['sudo', '-n', str(binary), 'serve', str(pki), '443', 'normal'],
                                  start_new_session=True)
        context = ssl.create_default_context(cafile=str(pki / 'ca.pem'))
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                             urllib.request.HTTPSHandler(context=context))
        for _ in range(100):
            try:
                with opener.open('https://login.microsoftonline.com/__events', timeout=1) as response:
                    assert response.status == 200
                break
            except OSError:
                if server.poll() is not None:
                    raise RuntimeError('blaud exited')
                time.sleep(.1)
        else:
            raise RuntimeError('blaud readiness timeout')
        subprocess.run(['flatpak', 'install', '--user', '--noninteractive',
                        str(ROOT / 'packaging/flatpak/x86_64' / (APP_ID + '.flatpak'))], check=True)
        # Test-only access to this script and CA; production permissions stay in the manifest.
        subprocess.run(['flatpak', 'run', '--branch=test', '--command=python3',
                        '--filesystem=' + str(ROOT) + ':ro',
                        '--env=SSL_CERT_FILE=' + str(pki / 'ca.pem'),
                        APP_ID, str(Path(__file__).resolve()), '--inside'], check=True, timeout=120)
        requests = [json.loads(line) for line in (pki / 'requests.jsonl').read_text().splitlines()]
        # The daemon's startup Status probe discovers the federation provider
        # and checks the authority root; OIDC discovery is deferred until auth.
        assert any(row['path'].lower() == '/odc/v2.1/federationprovider'
                   and row['status'] == 200 for row in requests), 'no successful tenant discovery request'
        assert any(row['path'] == '/' and row['status'] == 200
                   for row in requests), 'no successful authority probe'
    finally:
        if server is not None:
            subprocess.run(['sudo', '-n', 'kill', '-TERM', '--', '-' + str(server.pid)], check=False)
            server.wait(timeout=10)
        subprocess.run(['sudo', '-n', 'tee', '/etc/hosts'], input=hosts,
                       stdout=subprocess.DEVNULL, check=True)


if __name__ == '__main__':
    inside() if sys.argv[1:] == ['--inside'] else host()
