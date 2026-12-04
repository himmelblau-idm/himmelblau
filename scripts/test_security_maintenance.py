#!/usr/bin/env python3
"""Offline workflow tests. Set SECURITY_CONTAINER_TEST_IMAGE for live isolation checks."""
import copy
import fcntl
import hashlib
import io
import sys
import json
import os
from contextlib import redirect_stdout
from pathlib import Path
import subprocess
import tempfile
import types
import unittest
from unittest.mock import patch

import ai_review as ar
import security_maintenance as sm

KEY = 'GHSA-2345-6789-abcd'
OTHER = 'GHSA-1111-2222-3333'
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
            review_provider=None, review_cli=None, rounds=3, ci=['true'], host=KEY,
            advisory=[KEY], confirm_unaffected=(), status=None, note=None, branch=None)
        for branch in sm.BRANCHES:
            init(self.root / branch)
        self.state = {}
        self.addCleanup(patch.stopall)
        patch.object(sm, 'reports', side_effect=self.listed).start()
        patch.object(sm, 'remote_head', side_effect=lambda b: self.base[b]).start()
        self.base = {b: ar.git(self.root / b, 'rev-parse', 'HEAD') for b in sm.BRANCHES}
        patch.object(sm, 'advisory', side_effect=lambda k: copy.deepcopy(self.current[k])).start()
        self.calls = []
        patch.object(sm, 'api', side_effect=self.api).start()

    def listed(self, allow=None):
        data = copy.deepcopy(self.current)
        if allow is None:
            return data
        missing = [key for key in allow if key not in data]
        if missing:
            raise RuntimeError('Advisory not found: ' + ', '.join(missing))
        return {key: data[key] for key in allow}

    def add_report(self, key, **extra):
        report = {'ghsa_id': key, 'summary': 'other', 'description': 'other', 'state': 'triage',
                  'html_url': 'https://github.com/advisory/' + key}
        report.update(extra)
        self.current[key] = report
        return report

    def api(self, endpoint, *args, payload=None):
        self.calls.append((endpoint, payload))
        if '/pulls?' in endpoint:
            return []
        if endpoint.endswith('/pulls'):
            return {'html_url': 'https://github.com/private/fix/pull/1'}
        if endpoint.endswith('/forks'):
            self.current[self.a.host]['temporary_private_fork'] = copy.deepcopy(FORK)
            return None
        key = endpoint.rstrip('/').split('/')[-1]
        report = self.current.get(key, self.report)
        if payload and 'state' in payload:
            report['state'] = payload['state']
        return report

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
        self.assertEqual(self.report['state'], 'triage')
        with patch('builtins.input', return_value='PUBLISH ALL'):
            sm.publish(self.root, self.state, self.journal)
        self.assertEqual(self.report['state'], 'triage')
        self.assertNotIn(KEY, self.state.get('published', []))
        self.assertFalse(any(payload == {'state': 'published'} for _, payload in self.calls))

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

    def test_cli_prepares_all_advisories_in_current_environment(self):
        self.add_report(OTHER)
        cli = self.root / 'fake-ai'
        cli.write_text('''#!/usr/bin/env python3
import json, os, pathlib, sys
assert os.environ['HOME'] == os.environ['CODEX_HOME']
assert pathlib.Path(os.environ['CODEX_HOME'], 'auth.json').read_text() == 'existing login'
prompt = sys.stdin.read()
result = ({'status': 'unaffected', 'explanation': 'synthetic evidence'}
          if 'Report data:' in prompt else {'remaining': []})
pathlib.Path(sys.argv[sys.argv.index('--output-last-message')+1]).write_text(json.dumps(result))
''')
        cli.chmod(0o700)
        auth = self.root / 'existing-codex-home'
        auth.mkdir()
        (auth / 'auth.json').write_text('existing login')
        old_umask = os.umask(0o077)
        self.addCleanup(os.umask, old_umask)
        with patch.object(sys, 'argv', ['security_maintenance.py', 'prepare',
                '--workspace', str(self.root), '--ai-cli', str(cli),
                '--review-cli', str(cli), '--ci', 'true']), \
             patch.object(sys.stdin, 'isatty', return_value=True), \
             patch('builtins.input', return_value='PREPARE ' + ' '.join(sorted(self.current))), \
             patch.dict(os.environ, {'HOME': str(auth), 'CODEX_HOME': str(auth)}), \
             patch.object(sm, 'checkout', side_effect=lambda root, branch: root / branch):
            sm.main()
        state = json.loads(self.journal.read_text())
        self.assertEqual(set(state['reports']), {KEY, OTHER})
        for branch in sm.BRANCHES:
            job = state['branches'][branch]
            self.assertEqual(set(job['results']), {KEY, OTHER})
            self.assertTrue(all(r['status'] == 'unaffected' for r in job['results'].values()))
            self.assertEqual(job['tested'], ar.git(self.root / branch, 'rev-parse', 'HEAD'))

    def test_cli_requires_valid_plan(self):
        command = [sys.executable, str(Path(sm.__file__)), '--workspace', str(self.root)]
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

    def test_mixed_batch_publishes_only_fixes(self):
        other = self.add_report(OTHER, summary='not affected')
        self.report['reporter'] = {'login': 'private-user'}
        self.a.advisory = [KEY, OTHER]
        def fix(path, prompt, *args):
            self.assertNotIn('temporary_private_fork', prompt)
            self.assertNotIn('private-user', prompt)
            self.assertNotIn(FORK['html_url'], prompt)
            data = json.loads(prompt.split('Report data:\n', 1)[1])
            if data['ghsa_id'] == KEY:
                (path / 'file').write_text('fixed\n')
                return {'status': 'fixed', 'explanation': 'patched'}
            self.assertEqual(data['ghsa_id'], OTHER)
            return {'status': 'unaffected', 'explanation': 'not present'}
        with patch.object(sm, 'agent', side_effect=fix), patch.object(ar, 'agent', return_value={'remaining': []}):
            sm.prepare(self.a, self.root, self.state, self.journal)
        self.local_transport()
        self.release()
        self.assertEqual(self.report['state'], 'draft')
        self.assertEqual(other['state'], 'triage')
        with patch('builtins.input', return_value='PUBLISH ALL'):
            sm.publish(self.root, self.state, self.journal)
        self.assertEqual(self.report['state'], 'published')
        self.assertEqual(other['state'], 'triage')
        published = [endpoint for endpoint, payload in self.calls if payload == {'state': 'published'}]
        self.assertEqual(published, [f'repos/{sm.REPO}/security-advisories/{KEY}'])

    def test_fix_on_one_branch_publishes(self):
        def fix(path, *args):
            if path.name == 'main':
                (path / 'file').write_text('fixed\n')
                return {'status': 'fixed', 'explanation': 'present on main'}
            return {'status': 'unaffected', 'explanation': 'not in stable'}
        with patch.object(sm, 'agent', side_effect=fix), patch.object(ar, 'agent', return_value={'remaining': []}):
            sm.prepare(self.a, self.root, self.state, self.journal)
        self.local_transport()
        self.release()
        with patch('builtins.input', return_value='PUBLISH ALL'):
            sm.publish(self.root, self.state, self.journal)
        self.assertEqual(self.report['state'], 'published')

    def test_fork_is_ready_before_other_advisories_are_accepted(self):
        self.add_report(OTHER)
        self.a.advisory = [KEY, OTHER]
        self.report['temporary_private_fork'] = None
        def fix(path, prompt, *args):
            data = json.loads(prompt.split('Report data:\n', 1)[1])
            (path / 'file').write_text(data['ghsa_id'] + '\n')
            return {'status': 'fixed', 'explanation': 'patched ' + data['ghsa_id']}
        with patch.object(sm, 'agent', side_effect=fix), patch.object(ar, 'agent', return_value={'remaining': []}):
            sm.prepare(self.a, self.root, self.state, self.journal)
        self.local_transport()
        self.release()
        events = []
        for endpoint, payload in self.calls:
            if endpoint.endswith('/forks'):
                events.append('fork')
            elif payload and payload.get('state') == 'draft':
                events.append('draft:' + endpoint.rsplit('/', 1)[-1])
        self.assertEqual(events, ['draft:' + KEY, 'fork', 'draft:' + OTHER])

    def test_publish_never_ships_unresolved(self):
        self.prepare('manual')
        self.state['release_complete'] = True
        with patch('builtins.input', return_value='PUBLISH ALL'), self.assertRaises(RuntimeError):
            sm.publish(self.root, self.state, self.journal)
        self.assertNotEqual(self.report['state'], 'published')
        self.assertFalse(any(payload == {'state': 'published'} for _, payload in self.calls))

    def test_unaffected_opt_in_can_publish(self):
        self.prepare('unaffected')
        self.local_transport()
        self.a.confirm_unaffected = [KEY]
        self.release()
        self.assertEqual(self.report['state'], 'draft')
        with patch('builtins.input', return_value='PUBLISH ALL'):
            sm.publish(self.root, self.state, self.journal)
        self.assertEqual(self.report['state'], 'draft')
        with patch('builtins.input', return_value='PUBLISH ALL'):
            sm.publish(self.root, self.state, self.journal, confirm_unaffected=[KEY])
        self.assertEqual(self.report['state'], 'published')

    def test_publish_opt_in_still_requires_draft(self):
        self.prepare('unaffected')
        self.state['release_complete'] = True
        with patch('builtins.input', return_value='PUBLISH ALL'), self.assertRaises(RuntimeError):
            sm.publish(self.root, self.state, self.journal, confirm_unaffected=[KEY])
        self.assertEqual(self.report['state'], 'triage')
        self.assertFalse(self.calls)

    def test_publish_cancel_has_no_mutations(self):
        self.prepare()
        self.local_transport()
        self.release()
        with patch('builtins.input', return_value='no'), self.assertRaises(RuntimeError):
            sm.publish(self.root, self.state, self.journal)
        self.assertEqual(self.report['state'], 'draft')
        self.assertFalse(any(payload == {'state': 'published'} for _, payload in self.calls))

    def test_interactive_unaffected_confirmation(self):
        self.prepare('unaffected')
        self.local_transport()
        answers = iter(['RELEASE ALL', 'ACCEPT ' + KEY, 'PUBLISH ALL', 'PUBLISH ' + KEY])
        with patch.object(sys.stdin, 'isatty', return_value=True), \
             patch('builtins.input', side_effect=lambda prompt: next(answers)):
            sm.release(self.a, self.root, self.state, self.journal)
            sm.publish(self.root, self.state, self.journal)
        self.assertEqual(self.report['state'], 'published')

    def test_release_prompt_lists_explanations(self):
        self.prepare('unaffected')
        buf = io.StringIO()
        with redirect_stdout(buf), patch('builtins.input', return_value='no'), self.assertRaises(RuntimeError):
            sm.release(self.a, self.root, self.state, self.journal)
        text = buf.getvalue()
        self.assertIn(KEY, text)
        self.assertIn('unaffected', text)
        self.assertIn('synthetic', text)
        self.assertFalse(self.calls)

    def test_prepare_requires_explicit_advisory_selection(self):
        self.a.advisory = None
        with patch.object(sm, 'reports', side_effect=AssertionError('listed advisories')):
            with self.assertRaises(RuntimeError) as caught:
                sm.prepare(self.a, self.root, {}, self.journal)
        self.assertIn('advisory', str(caught.exception).lower())
        self.assertFalse(self.journal.exists())
        prompts = []
        def answer(prompt):
            prompts.append(prompt)
            return 'no'
        with patch.object(sys.stdin, 'isatty', return_value=True), \
             patch('builtins.input', side_effect=answer), self.assertRaises(RuntimeError):
            sm.prepare(self.a, self.root, {}, self.journal)
        self.assertTrue(any('PREPARE' in prompt and KEY in prompt for prompt in prompts))
        self.assertFalse(self.journal.exists())
        def fix(path, *args):
            (path / 'file').write_text('fixed\n')
            return {'status': 'fixed', 'explanation': 'ok'}
        state = {}
        with patch.object(sys.stdin, 'isatty', return_value=True), \
             patch('builtins.input', return_value='PREPARE ' + KEY), \
             patch.object(sm, 'agent', side_effect=fix), \
             patch.object(ar, 'agent', return_value={'remaining': []}):
            sm.prepare(self.a, self.root, state, self.journal)
        self.assertIn(KEY, state['reports'])

    def test_new_reports_are_skipped_not_discarded(self):
        self.prepare()
        heads = {branch: self.state['branches'][branch]['head'] for branch in sm.BRANCHES}
        extra = 'GHSA-9999-8888-7777'
        self.add_report(extra, summary='later')
        self.a.advisory = None
        self.prepare()
        self.assertEqual({branch: self.state['branches'][branch]['head'] for branch in sm.BRANCHES}, heads)
        self.assertIn(extra, self.state['skipped_reports'])
        self.assertNotIn(extra, self.state['reports'])
        self.report['description'] = 'changed'
        with self.assertRaises(RuntimeError):
            self.prepare()

    def test_allowlist_ignores_later_advisories(self):
        self.prepare()
        self.add_report('GHSA-9999-8888-7777')
        head = self.state['branches']['main']['head']
        self.prepare()
        self.assertEqual(self.state['branches']['main']['head'], head)
        self.assertEqual(list(self.state['reports']), [KEY])

    def test_removed_advisory_still_blocks(self):
        self.prepare()
        head = self.state['branches']['main']['head']
        del self.current[KEY]
        self.a.advisory = None
        with self.assertRaisesRegex(RuntimeError, 'backlog'):
            self.prepare()
        self.assertEqual(self.state['branches']['main']['head'], head)

    def test_provider_prompt_is_limited_to_evidence(self):
        self.report.update(reporter={'login': 'private-user'}, credits=[{'login': 'credited'}],
                           severity='high', vulnerabilities=[{'package': {'name': 'demo'}}],
                           cwe_ids=['CWE-79'])
        prompts = []
        def fix(path, prompt, *args):
            prompts.append(prompt)
            (path / 'file').write_text('fixed\n')
            return {'status': 'fixed', 'explanation': 'patched'}
        with patch.object(sm, 'agent', side_effect=fix), patch.object(ar, 'agent', return_value={'remaining': []}):
            sm.prepare(self.a, self.root, self.state, self.journal)
        data = json.loads(prompts[0].split('Report data:\n', 1)[1])
        self.assertEqual(set(data), {'cwe_ids', 'description', 'ghsa_id', 'summary', 'vulnerabilities'})
        self.assertEqual(data['ghsa_id'], KEY)
        self.assertEqual(data['cwe_ids'], ['CWE-79'])
        self.assertNotIn('private-user', prompts[0])
        self.assertNotIn('credited', prompts[0])
        self.assertNotIn('temporary_private_fork', prompts[0])
        self.assertNotIn(FORK['html_url'], prompts[0])

    def test_explanation_required_for_unaffected_and_manual(self):
        cases = (('unaffected', {'status': 'unaffected'}),
                 ('manual', {'status': 'manual', 'explanation': ' \n '}))
        for name, payload in cases:
            with self.subTest(status=name):
                state = {}
                journal = self.root / (name + '.json')
                def bad(path, prompt, *args, payload=payload):
                    return dict(payload)
                with patch.object(sm, 'agent', side_effect=bad), self.assertRaises(RuntimeError):
                    sm.prepare(self.a, self.root, state, journal)
                self.assertNotIn(KEY, state['branches']['main']['results'])
                self.assertEqual((self.root / 'main' / 'file').read_text(), 'base\n')
                self.assertFalse(ar.git(self.root / 'main', 'status', '--porcelain'))

    def test_fixed_explanation_is_optional(self):
        def fix(path, *args):
            (path / 'file').write_text('fixed\n')
            return {'status': 'fixed'}
        with patch.object(sm, 'agent', side_effect=fix), patch.object(ar, 'agent', return_value={'remaining': []}):
            sm.prepare(self.a, self.root, self.state, self.journal)
        sm.preflight(self.root, self.state)
        self.assertEqual(self.state['branches']['main']['results'][KEY]['status'], 'fixed')

    def test_provider_failure_retries_without_losing_later_commits(self):
        calls = {'n': 0}
        def flaky(path, *args):
            calls['n'] += 1
            if calls['n'] == 1:
                (path / 'file').write_text('partial\n')
                (path / 'scratch').write_text('x\n')
                raise RuntimeError('provider failed')
            (path / 'file').write_text('fixed\n')
            return {'status': 'fixed', 'explanation': 'done'}
        with patch.object(sm, 'agent', side_effect=flaky), patch.object(ar, 'agent', return_value={'remaining': []}):
            with self.assertRaisesRegex(RuntimeError, 'provider failed'):
                sm.prepare(self.a, self.root, self.state, self.journal)
            self.assertFalse((self.root / 'main' / 'scratch').exists())
            self.assertEqual((self.root / 'main' / 'file').read_text(), 'base\n')
            sm.prepare(self.a, self.root, self.state, self.journal)
        self.assertEqual((self.root / 'main' / 'file').read_text(), 'fixed\n')
        self.assertGreaterEqual(calls['n'], 2)
        self.assertEqual(self.state['branches']['main']['results'][KEY]['status'], 'fixed')

    def test_intent_is_persisted_before_commit(self):
        seen = []
        def fix(path, *args):
            seen.append(path.name)
            (path / 'file').write_text('fixed\n')
            return {'status': 'fixed', 'explanation': 'done'}
        def explode(path, message):
            raise RuntimeError('commit crashed')
        with patch.object(sm, 'agent', side_effect=fix), \
             patch.object(ar, 'agent', return_value={'remaining': []}), \
             patch.object(sm, 'commit', side_effect=explode):
            with self.assertRaisesRegex(RuntimeError, 'commit crashed'):
                sm.prepare(self.a, self.root, self.state, self.journal)
        self.assertEqual(self.state['branches']['main']['pending']['result']['explanation'], 'done')
        self.assertIn(KEY, self.state['branches']['main']['pending']['key'])
        self.assertTrue(ar.git(self.root / 'main', 'status', '--porcelain'))
        with patch.object(sm, 'agent', side_effect=fix), patch.object(ar, 'agent', return_value={'remaining': []}):
            sm.prepare(self.a, self.root, self.state, self.journal)
        self.assertEqual(seen, ['main', 'stable-4.x'])
        self.assertEqual(self.state['branches']['main']['results'][KEY]['explanation'], 'done')
        self.assertNotIn('pending', self.state['branches']['main'])
        self.assertIn('Status: fixed', ar.git(self.root / 'main', 'log', '-1', '--format=%B'))
        self.assertFalse(ar.git(self.root / 'main', 'status', '--porcelain'))

    def test_commit_checkpoint_can_be_rederived(self):
        self.prepare()
        for branch in sm.BRANCHES:
            job = self.state['branches'][branch]
            self.assertIn(KEY, ar.git(self.root / branch, 'log', '-1', '--format=%B'))
            self.assertIn('Status: fixed', ar.git(self.root / branch, 'log', '-1', '--format=%B'))
            job['head'] = job['base']
            job['results'] = {}
            job.pop('pending', None)
        sm.save(self.journal, self.state)
        with patch.object(sm, 'agent', side_effect=AssertionError('reran remediation')), \
             patch.object(ar, 'agent', return_value={'remaining': []}):
            sm.prepare(self.a, self.root, self.state, self.journal)
        for branch in sm.BRANCHES:
            result = self.state['branches'][branch]['results'][KEY]
            self.assertEqual(result['status'], 'fixed')
            self.assertEqual(result['explanation'], sm.RECOVERED_EXPLANATION)
            self.assertNotIn('pending', self.state['branches'][branch])
        sm.preflight(self.root, self.state)

    def test_pending_result_is_kept_when_commit_lands_first(self):
        self.prepare()
        for branch in sm.BRANCHES:
            job = self.state['branches'][branch]
            parent = ar.git(self.root / branch, 'rev-parse', 'HEAD^')
            result = job['results'][KEY]
            job['pending'] = {'key': KEY, 'parent': parent, 'result': result}
            job['head'] = parent
            job['results'] = {}
        sm.save(self.journal, self.state)
        with patch.object(sm, 'agent', side_effect=AssertionError('reran remediation')), \
             patch.object(ar, 'agent', return_value={'remaining': []}):
            sm.prepare(self.a, self.root, self.state, self.journal)
        self.assertEqual(self.state['branches']['main']['results'][KEY]['explanation'], 'synthetic')
        self.assertNotIn('pending', self.state['branches']['main'])
        self.assertEqual(ar.git(self.root / 'main', 'rev-parse', 'HEAD'), self.state['branches']['main']['head'])

    def test_uncommitted_retry_keeps_existing_commits(self):
        self.prepare()
        path = self.root / 'main'
        head = ar.git(path, 'rev-parse', 'HEAD')
        (path / 'file').write_text('dirty\n')
        (path / 'extra').write_text('temp\n')
        self.prepare()
        self.assertEqual(ar.git(path, 'rev-parse', 'HEAD'), head)
        self.assertEqual((path / 'file').read_text(), 'fixed\n')
        self.assertFalse((path / 'extra').exists())

    def test_checkout_initializes_submodules_on_existing_clone(self):
        sub = self.root / 'lib'
        parent = self.root / 'feature'
        init(sub)
        (sub / 'lib').write_text('lib\n')
        ar.commit(sub, 'lib')
        init(parent)
        ar.git(parent, 'config', 'protocol.file.allow', 'always')
        subprocess.run(['git', '-C', str(parent), '-c', 'protocol.file.allow=always',
                        'submodule', 'add', str(sub), 'vendor'], check=True)
        ar.commit(parent, 'add vendor')
        subprocess.run(['git', '-C', str(parent), 'submodule', 'deinit', '-f', '--all'], check=True)
        self.assertFalse((parent / 'vendor' / 'lib').exists())
        sm.checkout(self.root, 'feature')
        self.assertEqual((parent / 'vendor' / 'lib').read_text(), 'lib\n')
        self.assertEqual((parent / 'file').read_text(), 'base\n')

    def test_resolve_manual_result(self):
        self.prepare('manual')
        self.a.advisory = [KEY]
        self.a.status = 'fixed'
        self.a.note = '   '
        with self.assertRaises(RuntimeError):
            sm.resolve(self.a, self.root, self.state, self.journal)
        self.a.note = 'patched by hand'
        with self.assertRaises(RuntimeError):
            sm.resolve(self.a, self.root, self.state, self.journal)
        for branch in sm.BRANCHES:
            path = self.root / branch
            (path / 'file').write_text('manual ' + branch + '\n')
            ar.commit(path, 'manual ' + branch)
        sm.resolve(self.a, self.root, self.state, self.journal)
        self.assertEqual(self.state['branches']['main']['results'][KEY]['status'], 'fixed')
        self.assertEqual(self.state['branches']['main']['results'][KEY]['explanation'], 'patched by hand')
        self.assertNotIn('tested', self.state['branches']['main'])
        self.prepare()
        sm.preflight(self.root, self.state)

    def test_resolve_one_branch(self):
        self.prepare('manual')
        path = self.root / 'main'
        (path / 'file').write_text('manual\n')
        ar.commit(path, 'manual')
        self.a.advisory = [KEY]
        self.a.branch = 'main'
        self.a.status = 'unaffected'
        self.a.note = 'no'
        with self.assertRaises(RuntimeError):
            sm.resolve(self.a, self.root, self.state, self.journal)
        self.a.status = 'fixed'
        sm.resolve(self.a, self.root, self.state, self.journal)
        self.assertEqual(self.state['branches']['main']['results'][KEY]['status'], 'fixed')
        self.assertEqual(self.state['branches']['stable-4.x']['results'][KEY]['status'], 'manual')
        with self.assertRaises(RuntimeError):
            sm.preflight(self.root, self.state)

    def test_cli_resolve(self):
        self.prepare('manual')
        result = subprocess.run([sys.executable, str(Path(sm.__file__)), 'resolve',
                                 '--workspace', str(self.root), '--advisory', KEY,
                                 '--status', 'unaffected', '--note', 'checked upstream'],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        saved = json.loads(self.journal.read_text())
        self.assertEqual(saved['branches']['stable-4.x']['results'][KEY]['status'], 'unaffected')
        self.assertEqual(saved['branches']['stable-4.x']['results'][KEY]['explanation'], 'checked upstream')
        self.assertNotIn('tested', saved['branches']['main'])

    def test_resolve_refuses_after_disclosure_starts(self):
        self.prepare()
        self.local_transport()
        self.release()
        self.a.advisory = [KEY]
        self.a.status = 'unaffected'
        self.a.note = 'too late'
        with self.assertRaises(RuntimeError):
            sm.resolve(self.a, self.root, self.state, self.journal)
        self.assertEqual(self.state['branches']['main']['results'][KEY]['status'], 'fixed')

    def test_worktree_hashes_raw_diff_and_skips_directories(self):
        path = self.root / 'main'
        (path / 'file').write_text('base\n  \n')
        raw = subprocess.check_output(['git', '-C', str(path), 'diff', 'HEAD', '--binary'])
        self.assertNotEqual(raw, raw.decode().strip().encode())
        self.assertEqual(ar.worktree(path), hashlib.sha256(raw).hexdigest())
        nested = path / 'nested'
        subprocess.run(['git', 'init', '-q', str(nested)], check=True)
        (nested / 'a').write_text('a\n')
        listing = subprocess.check_output(
            ['git', '-C', str(path), 'ls-files', '--others', '--exclude-standard', '-z'])
        self.assertIn(b'nested', listing)
        self.assertNotEqual(ar.worktree(path), hashlib.sha256(raw).hexdigest())

    def test_mount_rejects_comma(self):
        weird = self.root / 'comma,dir'
        weird.mkdir()
        (weird / '.git').mkdir()
        with patch.object(ar, 'CONTAINER_IMAGE', 'test-image'), self.assertRaises(RuntimeError):
            ar.isolated(weird, ['true'])
        with patch.object(ar, 'CONTAINER_IMAGE', 'test-image'), self.assertRaises(RuntimeError):
            ar.isolated(self.root / 'main', ['true'], mounts=(self.root / 'a,b',))

    def test_container_tmpfs_can_execute_and_creates_home(self):
        with patch.object(ar, 'CONTAINER_IMAGE', 'test-image'), patch.object(subprocess, 'run') as run:
            ar.isolated(self.root / 'main', ['true'])
            cmd = next(c.args[0] for c in run.call_args_list if c.args[0][1] == 'run')
            self.assertIn('/tmp:rw,nosuid,nodev,exec,mode=1777', cmd)
            self.assertIn('mkdir -p "$HOME" && exec "$@"', cmd)
            self.assertIn('--cap-drop=ALL', cmd)
            self.assertIn('--security-opt=no-new-privileges', cmd)

    def test_codex_sandbox_bypass_is_container_only(self):
        def fake(cmd, **kwargs):
            if '--output-last-message' in cmd:
                Path(cmd[cmd.index('--output-last-message') + 1]).write_text('{"remaining": []}')
            return subprocess.CompletedProcess(cmd, 0, '', '')
        with patch.object(subprocess, 'run', side_effect=fake) as run:
            ar.agent(self.root / 'main', 'prompt', 'codex', 'codex')
            cmd = run.call_args.args[0]
            self.assertEqual(cmd[cmd.index('--sandbox') + 1], 'workspace-write')
            self.assertNotIn('--dangerously-bypass-approvals-and-sandbox', cmd)
        with patch.object(subprocess, 'run', side_effect=fake) as run:
            ar.agent(self.root / 'main', 'prompt', 'codex', 'codex', edit=False)
            cmd = run.call_args.args[0]
            self.assertEqual(cmd[cmd.index('--sandbox') + 1], 'read-only')
            self.assertNotIn('--dangerously-bypass-approvals-and-sandbox', cmd)
        with patch.object(ar, 'CONTAINER_IMAGE', 'test-image'), \
             patch.object(subprocess, 'run', side_effect=fake) as run:
            self.assertEqual(ar.agent(self.root / 'main', 'prompt', 'codex', 'codex'), {'remaining': []})
            docker = next(c for c in run.call_args_list if c.args[0][1] == 'run')
            cmd = docker.args[0]
            self.assertIn('--dangerously-bypass-approvals-and-sandbox', cmd)
            self.assertNotIn('--sandbox', cmd)
            self.assertIn('--cap-drop=ALL', cmd)
            self.assertIn('--security-opt=no-new-privileges', cmd)
            self.assertNotIn('env', docker.kwargs)

    def test_agent_environment_is_allowlisted(self):
        secret_env = {
            'PATH': '/usr/bin:/bin', 'HOME': '/tmp/home', 'LANG': 'C.UTF-8',
            'OPENAI_API_KEY': 'provider-key', 'CODEX_HOME': '/tmp/codex',
            'GH_TOKEN': 'gh', 'GITHUB_TOKEN': 'gh', 'AWS_SECRET_ACCESS_KEY': 'aws',
            'AWS_ACCESS_KEY_ID': 'aws', 'NPM_TOKEN': 'npm', 'CARGO_REGISTRY_TOKEN': 'cargo',
            'SSH_AUTH_SOCK': '/tmp/ssh', 'SSH_PRIVATE_KEY': 'key', 'UNRELATED_SECRET': 'nope',
        }
        def fake(cmd, **kwargs):
            if '--output-last-message' in cmd:
                Path(cmd[cmd.index('--output-last-message') + 1]).write_text('{"remaining": []}')
            return subprocess.CompletedProcess(cmd, 0, '', '')
        with patch.dict(os.environ, secret_env, clear=True), \
             patch.object(subprocess, 'run', side_effect=fake) as run:
            self.assertEqual(ar.agent(self.root / 'main', 'prompt', 'codex', 'codex'), {'remaining': []})
        env = run.call_args.kwargs['env']
        self.assertEqual(env['OPENAI_API_KEY'], 'provider-key')
        self.assertEqual(env['CODEX_HOME'], '/tmp/codex')
        self.assertEqual(env['PATH'], '/usr/bin:/bin')
        self.assertEqual(env['HOME'], '/tmp/home')
        self.assertEqual(env['LANG'], 'C.UTF-8')
        for banned in ('GH_TOKEN', 'GITHUB_TOKEN', 'AWS_SECRET_ACCESS_KEY', 'AWS_ACCESS_KEY_ID',
                       'NPM_TOKEN', 'CARGO_REGISTRY_TOKEN', 'SSH_AUTH_SOCK', 'SSH_PRIVATE_KEY',
                       'UNRELATED_SECRET'):
            self.assertNotIn(banned, env)


if __name__ == '__main__':
    unittest.main()
