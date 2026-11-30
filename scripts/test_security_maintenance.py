#!/usr/bin/env python3
"""Offline workflow tests. Set SECURITY_CONTAINER_TEST_IMAGE for live isolation checks."""
import copy
import fcntl
import sys
import json
import os
from pathlib import Path
import subprocess
import tempfile
import types
import unittest
from unittest.mock import patch

import ai_review as ar
import security_maintenance as sm

KEY = 'GHSA-2345-6789-abcd'
FORK = {'private': True, 'full_name': 'private/fix', 'html_url': 'https://github.com/private/fix'}


def init(path, bare=False):
    subprocess.run(['git', 'init', '-q', *(['--bare'] if bare else []), str(path)], check=True)
    if not bare:
        ar.git(path, 'config', 'user.name', 'Test')
        ar.git(path, 'config', 'user.email', 'test@example.invalid')
        (path / 'file').write_text('base\n')
        ar.commit(path, 'base')


class Workflow(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.journal = self.root / 'batch.json'
        self.report = {'ghsa_id': KEY, 'summary': 'synthetic', 'description': 'test only',
                       'state': 'triage', 'temporary_private_fork': FORK, 'html_url': 'https://github.com/advisory'}
        self.current = {KEY: self.report}
        self.a = types.SimpleNamespace(ai_provider='codex', ai_cli=None,
            review_provider=None, review_cli=None, rounds=3, ci=['true'], host=KEY)
        for branch in sm.BRANCHES:
            init(self.root / branch)
        self.state = {}
        self.addCleanup(patch.stopall)
        patch.object(sm, 'reports', side_effect=lambda: copy.deepcopy(self.current)).start()
        patch.object(sm, 'remote_head', side_effect=lambda b: self.base[b]).start()
        self.base = {b: ar.git(self.root / b, 'rev-parse', 'HEAD') for b in sm.BRANCHES}
        patch.object(sm, 'advisory', side_effect=lambda k: copy.deepcopy(self.current[k])).start()
        self.calls = []
        patch.object(sm, 'api', side_effect=self.api).start()

    def api(self, endpoint, *args, payload=None):
        self.calls.append((endpoint, payload))
        if '/pulls?' in endpoint:
            return []
        if endpoint.endswith('/pulls'):
            return {'html_url': 'https://github.com/private/fix/pull/1'}
        if endpoint.endswith('/forks'):
            self.report['temporary_private_fork'] = FORK
            return None
        if payload and 'state' in payload:
            self.report['state'] = payload['state']
        return self.report

    def prepare(self, status='fixed'):
        def fix(path, *args):
            if status == 'fixed':
                (path / 'file').write_text('fixed\n')
            return {'status': status, 'explanation': 'synthetic'}
        with patch.object(sm, 'agent', side_effect=fix), patch.object(ar, 'agent', return_value={'remaining': []}):
            sm.prepare(self.a, self.root, self.state, self.journal)

    def release(self):
        with patch('builtins.input', return_value='RELEASE ALL'):
            sm.release(self.a, self.root, self.state, self.journal)

    def local_transport(self):
        remote = self.root / 'remote.git'
        init(remote, bare=True)
        original_run, original_output = subprocess.run, subprocess.check_output
        def rewrite(cmd):
            return [str(remote) if arg == FORK['html_url'] + '.git' else arg for arg in cmd]
        patch.object(sm.subprocess, 'run', side_effect=lambda cmd, **kw: original_run(rewrite(cmd), **kw)).start()
        patch.object(sm.subprocess, 'check_output', side_effect=lambda cmd, **kw: original_output(rewrite(cmd), **kw)).start()
        return remote

    def test_full_process_and_retries(self):
        self.prepare()
        self.prepare()  # No second remediation.
        remote = self.local_transport()
        self.release()
        self.assertEqual(self.report['state'], 'draft')
        self.release()  # Existing pushes are reconciled without force.
        self.assertEqual(len(ar.git(remote, 'for-each-ref', '--format=%(refname)').splitlines()), 2)
        with patch('builtins.input', return_value='PUBLISH ALL'):
            sm.publish(self.root, self.state, self.journal)
            sm.publish(self.root, self.state, self.journal)
        self.assertEqual(self.report['state'], 'published')
        self.assertEqual(sum(p == {'state': 'published'} for _, p in self.calls), 1)

    def test_manual_blocks_release(self):
        self.prepare('manual')
        with self.assertRaises(RuntimeError):
            sm.preflight(self.root, self.state)

    def test_unaffected_batch(self):
        self.prepare('unaffected')
        self.local_transport()
        self.release()
        self.assertTrue(self.state['release_complete'])
        self.assertEqual(self.state['release'], {})

    def test_content_change_blocks(self):
        self.prepare()
        self.report['description'] = 'changed'
        with self.assertRaises(RuntimeError):
            sm.preflight(self.root, self.state)
        with self.assertRaises(RuntimeError):
            self.prepare()

    def test_metadata_change_allowed(self):
        self.prepare()
        self.report.update(updated_at='later', state='draft')
        sm.preflight(self.root, self.state)

    def test_branch_movement_blocks(self):
        self.prepare()
        self.base['main'] = '0' * 40
        with self.assertRaises(RuntimeError):
            sm.preflight(self.root, self.state)

    def test_dirty_tree_blocks(self):
        self.prepare()
        (self.root / 'main' / 'file').write_text('dirty')
        with self.assertRaises(RuntimeError):
            sm.preflight(self.root, self.state)

    def test_fork_creation(self):
        self.prepare()
        self.report['temporary_private_fork'] = None
        self.local_transport()
        self.release()
        self.assertTrue(any(e.endswith('/forks') for e, _ in self.calls))

    def test_invalid_fork_rejected(self):
        for changed in ({'private': False}, {'full_name': 'x/../../evil'}, {'html_url': 'https://evil.invalid'}):
            with self.subTest(changed=changed), self.assertRaises(RuntimeError):
                sm.private_fork({'temporary_private_fork': FORK | changed})

    def test_cancel_has_no_mutations(self):
        self.prepare()
        with patch('builtins.input', return_value='no'), self.assertRaises(RuntimeError):
            sm.release(self.a, self.root, self.state, self.journal)
        self.assertFalse(self.calls)

    def test_partial_push_resumes(self):
        self.prepare()
        self.local_transport()
        original = subprocess.run
        count = 0
        def fail_second(cmd, **kw):
            nonlocal count
            if 'push' in cmd:
                count += 1
                if count == 2:
                    raise subprocess.CalledProcessError(1, cmd)
            return original(cmd, **kw)
        with patch.object(subprocess, 'run', side_effect=fail_second), self.assertRaises(subprocess.CalledProcessError):
            self.release()
        self.assertNotIn('release_complete', self.state)
        self.release()
        self.assertTrue(self.state['release_complete'])

    def test_publish_incomplete_blocked(self):
        with self.assertRaises(RuntimeError):
            sm.publish(self.root, {'release': {'main': {}}}, self.journal)

    def test_ci_change_retests(self):
        self.prepare()
        self.a.ci = ['false']
        with self.assertRaises(subprocess.CalledProcessError):
            self.prepare()
        self.assertNotIn('tested', self.state['branches']['main'])

    def test_review_requires_fresh_clean_round(self):
        path = self.root / 'main'
        calls = []
        def fix(*args):
            calls.append(1)
            if len(calls) == 1:
                (path / 'file').write_text('review fix')
            return {'remaining': []}
        with patch.object(ar, 'agent', side_effect=fix):
            ar.review(path, 'HEAD', tests=['true'])
        self.assertEqual(len(calls), 2)
        ar.clean(path)

    def test_review_exhaustion(self):
        with patch.object(ar, 'agent', return_value={'remaining': ['unfixed']}), self.assertRaises(RuntimeError):
            ar.review(self.root / 'main', 'HEAD', rounds=1)

    def test_provider_protocols(self):
        cli = self.root / 'fake-ai'
        cli.write_text('''#!/usr/bin/env python3
import json, pathlib, sys
if '--output-last-message' in sys.argv:
    pathlib.Path(sys.argv[sys.argv.index('--output-last-message')+1]).write_text('{"remaining": []}')
else:
    print(json.dumps({'type':'step_start'}))
    print(json.dumps({'type':'text','part':{'text':'{"remaining": []}'}}))
''')
        cli.chmod(0o700)
        for provider in ('codex', 'opencode'):
            self.assertEqual(ar.agent(self.root / 'main', 'test', provider, str(cli)), {'remaining': []})

    def test_container_command_boundaries(self):
        with patch.object(ar, 'CONTAINER_IMAGE', 'test-image'), patch.object(ar, 'PROVIDER_ENV', '/secret'), patch.object(subprocess, 'run') as run:
            ar.isolated(self.root / 'main', ['true'], check=True)
            cmd = next(c.args[0] for c in run.call_args_list if c.args[0][0] == ar.CONTAINER_RUNTIME)
            self.assertIn('--network=none', cmd)
            self.assertNotIn('--env-file', cmd)
            self.assertTrue(any('.git,readonly' in a for a in cmd))

    def test_tests_cannot_modify_source(self):
        with self.assertRaisesRegex(RuntimeError, 'modified source'):
            ar.run_tests(self.root / 'main', ["sh -c 'echo changed > file'"])

    def test_invalid_rounds(self):
        for rounds in (0, -1):
            with self.assertRaises(ValueError):
                ar.review(self.root / 'main', 'HEAD', rounds=rounds)

    def test_malformed_agent_response(self):
        cli = self.root / 'main' / 'fake'
        cli.write_text('#!/bin/sh\necho not-json\n')
        cli.chmod(0o700)
        with self.assertRaises(ValueError):
            ar.agent(self.root / 'main', 'test', 'opencode', str(cli))

    def test_remote_divergence_rejected(self):
        self.prepare()
        remote = self.local_transport()
        self.release()
        branch = 'main'
        ref = self.state['release'][branch]['ref']
        ar.git(remote, 'update-ref', 'refs/heads/' + ref, self.state['branches'][branch]['base'])
        with self.assertRaisesRegex(RuntimeError, 'refusing overwrite'):
            self.release()

    def test_pr_api_failure_prints_fallback(self):
        self.prepare()
        self.local_transport()
        original = self.api
        def fail_pr(endpoint, *args, **kw):
            if '/pulls' in endpoint:
                raise subprocess.CalledProcessError(1, ['gh'])
            return original(endpoint, *args, **kw)
        with patch.object(sm, 'api', side_effect=fail_pr), patch('builtins.print') as output:
            self.release()
        self.assertTrue(any('/compare/' in str(c) for c in output.call_args_list))
        self.assertTrue(self.state['release_complete'])

    def test_publication_lost_response_resumes(self):
        self.prepare()
        self.local_transport()
        self.release()
        original = self.api
        def lose_response(endpoint, *args, **kw):
            result = original(endpoint, *args, **kw)
            if kw.get('payload') == {'state': 'published'}:
                raise subprocess.CalledProcessError(1, ['gh'])
            return result
        with patch('builtins.input', return_value='PUBLISH ALL'):
            with patch.object(sm, 'api', side_effect=lose_response), self.assertRaises(subprocess.CalledProcessError):
                sm.publish(self.root, self.state, self.journal)
            sm.publish(self.root, self.state, self.journal)
        self.assertEqual(self.report['state'], 'published')

    def test_cli_exclusive_workspace_lock(self):
        lock = (self.root / '.lock').open('w')
        self.addCleanup(lock.close)
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        result = subprocess.run([sys.executable, str(Path(sm.__file__)), 'status',
                                 '--workspace', str(self.root)], capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Another process', result.stderr)

    def test_cli_requires_container_and_valid_plan(self):
        command = [sys.executable, str(Path(sm.__file__)), '--workspace', str(self.root)]
        result = subprocess.run(command, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('requires --agent-image', result.stderr)
        plan = self.root / 'plan.json'
        plan.write_text('{"main": []}')
        result = subprocess.run(command + ['--ci-plan', str(plan)], capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('both supported branches', result.stderr)

    def test_container_timeout_cleans_up(self):
        with patch.object(ar, 'CONTAINER_IMAGE', 'test-image'), patch.object(subprocess, 'run') as run:
            run.side_effect = [subprocess.TimeoutExpired('docker', 1), None]
            with self.assertRaises(subprocess.TimeoutExpired):
                ar.isolated(self.root / 'main', ['sleep', '10'], timeout=1)
            self.assertEqual(run.call_args.args[0][1:3], ['rm', '--force'])

    @unittest.skipUnless(os.environ.get('SECURITY_CONTAINER_TEST_IMAGE'), 'set SECURITY_CONTAINER_TEST_IMAGE')
    def test_live_container_isolation(self):
        path = self.root / 'main'
        secret = self.root / 'host-secret'
        secret.write_text('must not be visible')
        script = '''import os, pathlib, socket
assert len(pathlib.Path('/proc/net/route').read_text().splitlines()) == 1
assert not pathlib.Path(os.environ['HOST_SECRET']).exists()
assert 'GH_TOKEN' not in os.environ
try:
    pathlib.Path('.git/config').write_text('bad')
except OSError:
    pass
else:
    raise AssertionError('Git metadata writable')
pathlib.Path('container-result').write_text('ok')
'''
        # Pass only the path for the visibility assertion, never the secret.
        script = "import os; os.environ['HOST_SECRET'] = " + repr(str(secret)) + '\n' + script
        with patch.object(ar, 'CONTAINER_IMAGE', os.environ['SECURITY_CONTAINER_TEST_IMAGE']):
            ar.isolated(path, ['python3', '-c', script], check=True)
        self.assertEqual((path / 'container-result').read_text(), 'ok')
        cli = path / 'fake-ai'
        cli.write_text('''#!/usr/bin/python3
import json, pathlib, sys
assert sys.stdin.read() == 'synthetic prompt'
if '--output-last-message' in sys.argv:
    pathlib.Path(sys.argv[sys.argv.index('--output-last-message')+1]).write_text('{"remaining": []}')
else:
    print(json.dumps({'type':'text','part':{'text':'{"remaining": []}'}}))
''')
        cli.chmod(0o700)
        with patch.object(ar, 'CONTAINER_IMAGE', os.environ['SECURITY_CONTAINER_TEST_IMAGE']):
            for provider in ('codex', 'opencode'):
                self.assertEqual(ar.agent(path, 'synthetic prompt', provider, str(cli)), {'remaining': []})


if __name__ == '__main__':
    unittest.main()
