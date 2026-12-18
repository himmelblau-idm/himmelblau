#!/usr/bin/env python3
"""Exercise production RPM %pre/acquisition in a disposable container or QEMU VM.
Mount fixtures at /fixtures and write results to /results. Never run on a host.
"""
import itertools
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess as sp

if not Path('/.dockerenv').exists() and 'init=/lab/init' not in Path('/proc/cmdline').read_text():
    raise SystemExit('Disposable container or VM required')
os.environ.pop('PYTHONHOME', None)
os.environ.update(LC_ALL='C', PATH='/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin')
results = Path('/results')
results.mkdir(exist_ok=True)
is_suse = shutil.which('zypper') is not None
repos = Path('/etc/zypp/repos.d' if is_suse else '/etc/yum.repos.d')
repos.mkdir(exist_ok=True)
for path in repos.glob('*'): path.unlink()
if is_suse:
    for path in Path('/etc/zypp/services.d').glob('*'): path.unlink()
else:
    Path('/etc/dnf/dnf.conf').write_text('[main]\nreposdir=/etc/yum.repos.d\n')
Path('/usr/local/bin').mkdir(parents=True, exist_ok=True)
# RPM sets its own script PATH. Replace transport only inside this disposable
# container/VM; /usr/local/bin is not on every distro's scriptlet PATH.
shutil.copyfile('/fixtures/curl', '/usr/bin/curl')
Path('/usr/bin/curl').chmod(0o755)
paths = json.loads(Path('/fixtures/paths.json').read_text())


def run(command, timeout=60):
    p = sp.Popen(command, stdout=sp.PIPE, stderr=sp.STDOUT, universal_newlines=True, start_new_session=True)
    try:
        output = p.communicate(timeout=timeout)[0]
        rc = p.returncode
    except sp.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        output = p.communicate()[0]
        rc = 124
    return dict(command=command, rc=rc, output=output)


def repo(label, source, key='repository'):
    (repos / (label + '.repo')).write_text('[%s]\nname=Isolated packaging test\nbaseurl=file:///fixtures/repo-%s\nenabled=1\ngpgcheck=1\nrepo_gpgcheck=0\ngpgkey=file:///fixtures/%s.asc\n' % (label, source, key))


def manager(verb, name):
    if is_suse: return ['zypper', '--non-interactive', verb, '-y', name]
    return ['dnf', verb, '-y', name]


(results / 'environment.json').write_text(json.dumps({'os': run(['cat','/etc/os-release']), 'rpm': run(['rpm','--version']), 'manager': run(['zypper','--version'] if is_suse else ['dnf','--version'])}, indent=2))
assert run(['rpm', '--import', '/fixtures/repository.asc'])['rc'] == 0
rows = []
for case, entry in itertools.product(['native', 'bootstrap', 'offline', 'wrong-signature', 'missing-runtime'], ['fresh', 'upgrade']):
    installed = run(['rpm', '-qa', '--qf', '%{NAME}\n'])['output'].splitlines()
    targets = [p for p in installed if p.startswith(('himmelblau-qr-greeter', 'fixture-browser-runtime')) or p in ['chromium', 'google-chrome-stable']]
    if targets:
        cleanup = run(['rpm', '-e', '--nodeps', '--allmatches'] + list(dict.fromkeys(targets)))
        assert cleanup['rc'] == 0, cleanup
    for path in repos.glob('*'): path.unlink()
    for cache in ['/var/cache/dnf', '/var/cache/libdnf5', '/var/cache/zypp']:
        shutil.rmtree(cache, ignore_errors=True)
    Path('/tmp/fixture-browser-download').unlink(missing_ok=True)
    os.environ['FIXTURE_CASE'] = case
    os.environ['FIXTURE_BROWSER'] = paths[{'wrong-signature': 'wrong', 'missing-runtime': 'missing'}.get(case, 'chrome')]
    repo('outer', 'native' if case == 'native' else 'hidden')
    if entry == 'upgrade':
        old = run(['rpm', '-i', paths['old']]); assert old['rc'] == 0, old
    refresh = run(['zypper', '--non-interactive', 'refresh'] if is_suse else ['dnf', 'makecache', '-y'])
    assert refresh['rc'] == 0, refresh
    verb = ('update' if is_suse else 'upgrade') if entry == 'upgrade' else 'install'
    result = run(manager(verb, 'himmelblau-qr-greeter'))
    state = run(['rpm', '-q', '--qf', '%{NAME} %{VERSION}\n', 'himmelblau-qr-greeter', 'chromium', 'google-chrome-stable'])
    download = Path('/tmp/fixture-browser-download').read_text() if Path('/tmp/fixture-browser-download').exists() else ''
    configured_repo = (repos / 'himmelblau-google-chrome.repo')
    repo_text = configured_repo.read_text() if configured_repo.exists() else ''
    # The fixture Chrome intentionally has no scripts. Production acquisition
    # must therefore supply the update repo itself. Never contact it in tests.
    if configured_repo.exists(): configured_repo.unlink()
    future = None
    if case == 'bootstrap' and result['rc'] == 0:
        repo('vendor', 'future', 'browser')
        refresh = run(['zypper', '--non-interactive', 'refresh'] if is_suse else ['dnf', 'makecache', '-y'])
        future = run(manager('update' if is_suse else 'upgrade', 'google-chrome-stable'))
        future['state'] = run(['rpm', '-q', '--qf', '%{VERSION}\n', 'google-chrome-stable'])
    verifydb = run(['rpm', '--verifydb'])
    check = run(['zypper', '--non-interactive', '--no-refresh', 'verify', '--dry-run'] if is_suse else ['dnf', 'check'])
    should_install = case in ['native', 'bootstrap']
    lines = state['output'].splitlines()
    correct = (result['rc'] == 0 and lines.count('himmelblau-qr-greeter 2') == 1) if should_install else (result['rc'] != 0 and 'himmelblau-qr-greeter 2' not in lines and not any(line.startswith('google-chrome-stable ') for line in lines) and bool(download) and (entry == 'fresh' or lines.count('himmelblau-qr-greeter 1') == 1))
    if case == 'native': correct = correct and lines.count('chromium 2') == 1 and not download and 'google-chrome-stable 2' not in lines
    if case == 'bootstrap': correct = correct and lines.count('google-chrome-stable 2') == 1 and bool(download) and 'gpgcheck=1' in repo_text and future and future['rc'] == 0 and future['state']['output'] == '3\n'
    correct = bool(correct and verifydb['rc'] == 0 and check['rc'] == 0)
    row = dict(case=case, entry=entry, result=result, state=state, download=download, repo=repo_text, future=future, verifydb=verifydb, check=check, passed=correct)
    rows.append(row)
    (results / 'results.json').write_text(json.dumps(rows, indent=2))
    print(case, entry, 'passed=' + str(correct), flush=True)
(results / 'DONE').write_text(str(len(rows)))
raise SystemExit(0 if all(row['passed'] for row in rows) else 1)
