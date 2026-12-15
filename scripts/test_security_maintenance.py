#!/usr/bin/env python3
"""Offline workflow tests. Set SECURITY_CONTAINER_TEST_IMAGE for live isolation checks."""
import copy
import fcntl
import hashlib
import io
import sys
import json
import os
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import subprocess
import tempfile
import tarfile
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
        def fix(path, *args, **kwargs):
            if args and args[0].startswith('Classify uncommitted work'):
                return {'stage': 'review', 'explanation': 'Interrupted regression tests',
                        'completed_advisories': []}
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

    def test_validation_probes_follow_branch_plans(self):
        paths = {b: self.root / b for b in sm.BRANCHES}
        plans = {'main': ['cargo fmt --all -- --check', 'cargo fmt --check',
                          "sh -c 'cargo deny check licenses'", 'cargo test'],
                 'stable-4.x': ['cargo deny --all-features check licenses',
                                'cargo vet --locked', 'cargo clippy --all-features']}
        with patch.object(sm.subprocess, 'run', return_value=subprocess.CompletedProcess(
                [], 0, '', '')) as run:
            sm.check_validation_tools(paths, plans)
        self.assertEqual([(c.args[0], c.kwargs['cwd']) for c in run.call_args_list], [
            (['cargo', 'fmt', '--version'], paths['main']),
            (['cargo', 'clippy', '--version'], paths['stable-4.x']),
            (['cargo', 'deny', '--version'], paths['stable-4.x']),
            (['cargo', 'vet', '--version'], paths['stable-4.x'])])

    def test_validation_probes_collect_failures(self):
        plans = {'main': ['cargo deny check licenses'], 'stable-4.x': ['cargo vet --locked']}
        paths = {b: self.root / b for b in sm.BRANCHES}
        with patch.object(sm.subprocess, 'run', side_effect=[
                subprocess.CompletedProcess([], 101, '', 'no such command: deny'),
                subprocess.CompletedProcess([], 1, '', 'installed tool failed to start')]), \
             self.assertRaises(RuntimeError) as error:
            sm.check_validation_tools(paths, plans)
        message = str(error.exception)
        for expected in ('main:', 'stable-4.x:', 'no such command: deny',
                         'installed tool failed to start', 'cargo install cargo-deny --locked',
                         'cargo install cargo-vet --locked'):
            self.assertIn(expected, message)

    def test_validation_probe_handles_launch_errors(self):
        for failure in (FileNotFoundError('cargo missing'),
                        subprocess.TimeoutExpired(['cargo', 'deny', '--version'], 30)):
            with self.subTest(failure=type(failure).__name__), \
                 patch.object(sm.subprocess, 'run', side_effect=failure), \
                 self.assertRaisesRegex(RuntimeError, 'main: cargo deny --version failed'):
                sm.check_validation_tools({'main': self.root / 'main'},
                                          {'main': ['cargo deny check licenses']})

    def test_prerequisite_failure_preserves_checkpoints_and_dirty_edits(self):
        self.prepare()
        before = self.journal.read_bytes()
        path = self.root / 'main'
        (path / 'file').write_text('interrupted review edit')
        self.a.ci_plan = {'main': ['true'], 'stable-4.x': ['cargo deny check licenses']}
        stderr = io.StringIO()
        with patch.object(sm, 'checkout', side_effect=lambda root, branch: root / branch), \
             patch.object(sm.subprocess, 'run', return_value=subprocess.CompletedProcess(
                 [], 101, '', 'no such command: deny')), \
             patch.object(sm, 'agent') as agent, patch.object(sm, 'review') as review, \
             patch.object(sm, 'validate_with_repairs') as tests, redirect_stderr(stderr), \
             self.assertRaisesRegex(RuntimeError, 'stable-4.x: cargo deny'):
            sm.prepare(self.a, self.root, self.state, self.journal)
        agent.assert_not_called()
        review.assert_not_called()
        tests.assert_not_called()
        self.assertEqual(self.journal.read_bytes(), before)
        self.assertEqual((path / 'file').read_text(), 'interrupted review edit')
        self.assertIn('validation prerequisite checks', stderr.getvalue())
        self.assertIn('AI recovery inspects uncommitted edits', stderr.getvalue())

    def test_missing_prerequisite_blocks_first_agent_then_retry_continues(self):
        self.a.ci_plan = {'main': ['true'], 'stable-4.x': ['cargo deny check licenses']}
        with patch.object(sm, 'checkout', side_effect=lambda root, branch: root / branch), \
             patch.object(sm.subprocess, 'run', return_value=subprocess.CompletedProcess(
                 [], 101, '', 'no such command: deny')), \
             patch.object(sm, 'agent') as agent, redirect_stderr(io.StringIO()), \
             self.assertRaisesRegex(RuntimeError, 'stable-4.x: cargo deny'):
            sm.prepare(self.a, self.root, self.state, self.journal)
        agent.assert_not_called()
        self.assertNotIn('branches', self.state)
        self.assertEqual(set(self.state['reports']), {KEY})
        self.a.ci_plan = None
        self.prepare()
        for branch in sm.BRANCHES:
            job = self.state['branches'][branch]
            self.assertEqual(job['tested'], job['head'])

    def test_cli_failure_prints_original_custom_resume_arguments(self):
        args = ['prepare', '--workspace', str(self.root), '--advisory', KEY,
                '--ci', 'cargo deny check licenses', '--ai-cli', '/private/cli with spaces']
        stderr = io.StringIO()
        with patch.object(sys, 'argv', ['security_maintenance.py', *args]), \
             patch.object(sm, 'checkout', side_effect=lambda root, branch: root / branch), \
             patch.object(sm, 'check_validation_tools', side_effect=RuntimeError('missing deny')), \
             redirect_stderr(stderr), self.assertRaisesRegex(RuntimeError, 'missing deny'):
            sm.main()
        resume = stderr.getvalue().split(
            'Resume with the same arguments and workspace:\n', 1)[1].splitlines()[0]
        self.assertEqual(sm.shlex.split(resume),
                         [sys.executable, str(Path(sm.__file__).resolve()), *args])

    def test_validation_failure_then_resume_keeps_remediation(self):
        self.a.ci = ["sh -c 'exit 101'"]
        stderr = io.StringIO()
        with redirect_stderr(stderr), self.assertRaises(subprocess.CalledProcessError):
            self.prepare()
        saved = json.loads(self.journal.read_text())
        job = saved['branches']['main']
        self.assertEqual(job['results'][KEY]['status'], 'fixed')
        self.assertEqual(job['head'], ar.git(self.root / 'main', 'rev-parse', 'HEAD'))
        self.assertNotIn('tested', job)
        self.assertNotIn('stable-4.x', saved['branches'])
        self.assertIn('main', stderr.getvalue())
        self.assertIn('Failed command:', stderr.getvalue())
        self.assertIn('Resume with the same arguments', stderr.getvalue())
        self.a.ci = ['true']
        with patch.object(sm, 'agent', return_value={
                'status': 'unaffected', 'explanation': 'synthetic'}) as agent, \
             patch.object(ar, 'agent', return_value={'remaining': []}):
            sm.prepare(self.a, self.root, self.state, self.journal)
        self.assertEqual(agent.call_count, 1)
        self.assertEqual(agent.call_args.args[0], self.root / 'stable-4.x')
        self.assertEqual(self.state['branches']['main']['head'], job['head'])
        for branch in sm.BRANCHES:
            self.assertEqual(self.state['branches'][branch]['tested'],
                             self.state['branches'][branch]['head'])

    def test_failed_review_edits_are_preserved_and_retested_on_resume(self):
        path = self.root / 'main'
        def review_edit(cwd, *args):
            (cwd / 'file').write_text('uncommitted review correction')
            (cwd / 'new_test.py').write_text('important regression test')
            raise subprocess.CalledProcessError(101, ['cargo', 'deny'])
        with patch.object(sm, 'review', side_effect=review_edit), \
             redirect_stderr(io.StringIO()), self.assertRaises(subprocess.CalledProcessError):
            self.prepare()
        head = ar.git(path, 'rev-parse', 'HEAD')
        self.assertEqual((path / 'file').read_text(), 'uncommitted review correction')
        self.assertEqual(self.state['branches']['main']['head'], head)
        self.prepare()
        self.assertEqual((path / 'file').read_text(), 'uncommitted review correction')
        self.assertEqual((path / 'new_test.py').read_text(), 'important regression test')
        self.assertEqual(ar.git(path, 'rev-parse', 'HEAD^'), head)
        self.assertEqual(self.state['branches']['main']['tested'],
                         ar.git(path, 'rev-parse', 'HEAD'))
        self.assertFalse(ar.git(path, 'status', '--porcelain'))

    def test_cleanup_archives_staged_unstaged_and_untracked_data(self):
        path = self.root / 'main'
        head = ar.git(path, 'rev-parse', 'HEAD')
        (path / 'file').write_bytes(b'staged\x00content')
        ar.git(path, 'add', 'file')
        (path / 'file').write_bytes(b'unstaged\x00content')
        (path / 'new_test.py').write_text('regression test')
        with redirect_stdout(io.StringIO()):
            sm.discard_uncommitted(path)
        archives = list((path / '.git' / 'security-recovery').glob('*.tar.gz'))
        self.assertEqual(len(archives), 1)
        self.assertEqual(archives[0].stat().st_mode & 0o777, 0o600)
        self.assertFalse(ar.git(path, 'status', '--porcelain'))
        with tarfile.open(archives[0]) as archive:
            self.assertEqual(archive.extractfile('HEAD').read().decode().strip(), head)
            self.assertEqual(archive.extractfile('untracked/new_test.py').read(), b'regression test')
            staged = archive.extractfile('staged.patch').read()
            unstaged = archive.extractfile('unstaged.patch').read()
        subprocess.run(['git', '-C', str(path), 'apply', '--index', '-'], input=staged, check=True)
        subprocess.run(['git', '-C', str(path), 'apply', '-'], input=unstaged, check=True)
        self.assertEqual((path / 'file').read_bytes(), b'unstaged\x00content')
        self.assertEqual(subprocess.check_output(['git', '-C', str(path), 'show', ':file']),
                         b'staged\x00content')

    def test_archive_failure_prevents_cleanup(self):
        path = self.root / 'main'
        (path / 'file').write_text('keep me')
        (path / 'new_test.py').write_text('keep this test')
        with patch.object(sm, 'archive_uncommitted', side_effect=OSError('disk full')), \
             self.assertRaisesRegex(OSError, 'disk full'):
            sm.discard_uncommitted(path)
        self.assertEqual((path / 'file').read_text(), 'keep me')
        self.assertEqual((path / 'new_test.py').read_text(), 'keep this test')

    def test_manual_recovery_retains_edits_and_checkpoint(self):
        self.prepare()
        path = self.root / 'main'
        (path / 'file').write_text('uncertain partial work')
        before = self.journal.read_bytes()
        with patch.object(sm, 'agent', return_value={
                'stage': 'manual', 'explanation': 'Cannot identify the interrupted stage',
                'completed_advisories': []}) as classifier, \
             redirect_stderr(io.StringIO()), \
             self.assertRaisesRegex(RuntimeError, 'manual investigation'):
            sm.prepare(self.a, self.root, self.state, self.journal)
        self.assertFalse(classifier.call_args.kwargs['edit'])
        self.assertEqual((path / 'file').read_text(), 'uncertain partial work')
        self.assertEqual(self.journal.read_bytes(), before)

    def test_ai_recovery_records_completed_remediation_and_reviews_it(self):
        self.state['reports'] = {KEY: sm.evidence(self.report)}
        path = self.root / 'main'
        (path / 'new_test.py').write_text('regression')
        def classify_or_fix(cwd, prompt, *args, **kwargs):
            if prompt.startswith('Classify uncommitted work'):
                return {'stage': 'remediation', 'explanation': 'Complete interrupted fix',
                        'completed_advisories': [{'id': KEY, 'explanation': 'Synthetic evidence'}]}
            self.assertEqual(cwd, self.root / 'stable-4.x')
            return {'status': 'unaffected', 'explanation': 'Synthetic evidence'}
        with patch.object(sm, 'checkout', side_effect=lambda root, branch: root / branch), \
             patch.object(sm, 'agent', side_effect=classify_or_fix), \
             patch.object(sm, 'review') as review:
            sm.prepare(self.a, self.root, self.state, self.journal)
        self.assertEqual(self.state['branches']['main']['results'][KEY]['status'], 'fixed')
        self.assertEqual((path / 'new_test.py').read_text(), 'regression')
        self.assertEqual(review.call_count, 2)
        self.assertEqual(self.state['branches']['main']['tested'],
                         ar.git(path, 'rev-parse', 'HEAD'))

    def test_recovery_commit_crash_resumes_without_reclassifying(self):
        self.prepare()
        path = self.root / 'main'
        (path / 'new_test.py').write_text('regression')
        original_commit = sm.commit
        def commit_then_crash(cwd, message):
            original_commit(cwd, message)
            raise RuntimeError('crash after recovery commit')
        with patch.object(sm, 'commit', side_effect=commit_then_crash), \
             redirect_stderr(io.StringIO()), \
             self.assertRaisesRegex(RuntimeError, 'crash after recovery commit'):
            self.prepare()
        self.assertIn('recovery_pending', json.loads(self.journal.read_text())['branches']['main'])
        self.state = json.loads(self.journal.read_text())
        with patch.object(sm, 'agent', side_effect=AssertionError('reclassified committed work')), \
             patch.object(ar, 'agent', return_value={'remaining': []}):
            sm.prepare(self.a, self.root, self.state, self.journal)
        self.assertNotIn('recovery_pending', self.state['branches']['main'])
        self.assertEqual((path / 'new_test.py').read_text(), 'regression')
        self.assertEqual(self.state['branches']['main']['tested'],
                         ar.git(path, 'rev-parse', 'HEAD'))

    def test_recovery_snapshot_failure_does_not_invoke_ai_or_remove_files(self):
        self.prepare()
        path = self.root / 'main'
        (path / 'new_test.py').write_text('regression')
        before = self.journal.read_bytes()
        with patch.object(sm, 'archive_uncommitted', side_effect=OSError('disk full')), \
             patch.object(sm, 'agent') as classifier, redirect_stderr(io.StringIO()), \
             self.assertRaisesRegex(OSError, 'disk full'):
            sm.prepare(self.a, self.root, self.state, self.journal)
        classifier.assert_not_called()
        self.assertEqual((path / 'new_test.py').read_text(), 'regression')
        self.assertEqual(self.journal.read_bytes(), before)

    def test_changed_interrupted_recovery_is_reclassified_before_commit(self):
        self.prepare()
        path = self.root / 'main'
        (path / 'new_test.py').write_text('initial regression')
        with patch.object(sm, 'commit', side_effect=RuntimeError('commit interrupted')), \
             redirect_stderr(io.StringIO()), \
             self.assertRaisesRegex(RuntimeError, 'commit interrupted'):
            self.prepare()
        self.assertIn('recovery_pending', self.state['branches']['main'])
        (path / 'new_test.py').write_text('improved regression')
        with patch.object(sm, 'agent', return_value={
                'stage': 'mixed', 'explanation': 'Updated tests and partial review',
                'completed_advisories': []}) as classifier, \
             patch.object(ar, 'agent', return_value={'remaining': []}):
            sm.prepare(self.a, self.root, self.state, self.journal)
        classifier.assert_called_once()
        self.assertEqual((path / 'new_test.py').read_text(), 'improved regression')
        self.assertNotIn('recovery_pending', self.state['branches']['main'])
        self.assertEqual(self.state['branches']['main']['tested'],
                         ar.git(path, 'rev-parse', 'HEAD'))

    def test_generated_output_is_removed_only_after_ai_classification_and_archive(self):
        self.prepare()
        path = self.root / 'main'
        head = ar.git(path, 'rev-parse', 'HEAD')
        (path / 'scratch').write_text('generated cache')
        with patch.object(sm, 'agent', return_value={
                'stage': 'generated', 'explanation': 'Only generated cache output',
                'completed_advisories': []}), \
             patch.object(ar, 'agent', return_value={'remaining': []}):
            sm.prepare(self.a, self.root, self.state, self.journal)
        self.assertFalse((path / 'scratch').exists())
        self.assertEqual(ar.git(path, 'rev-parse', 'HEAD'), head)
        archives = list((path / '.git' / 'security-recovery').glob('*.tar.gz'))
        self.assertTrue(archives)
        with tarfile.open(archives[0]) as archive:
            self.assertEqual(archive.extractfile('untracked/scratch').read(), b'generated cache')
        decisions = list((path / '.git' / 'security-recovery').glob('*.json'))
        self.assertEqual(len(decisions), 1)
        self.assertEqual(decisions[0].stat().st_mode & 0o777, 0o600)

    def test_invalid_recovery_cannot_change_existing_results_or_delete_tests(self):
        self.prepare()
        path = self.root / 'main'
        (path / 'new_test.py').write_text('regression')
        before = self.journal.read_bytes()
        with patch.object(sm, 'agent', return_value={
                'stage': 'review', 'explanation': 'Duplicate result',
                'completed_advisories': [{'id': KEY, 'explanation': 'overwrite result'}]}), \
             redirect_stderr(io.StringIO()), \
             self.assertRaisesRegex(RuntimeError, 'Invalid recovered advisory result'):
            sm.prepare(self.a, self.root, self.state, self.journal)
        self.assertEqual((path / 'new_test.py').read_text(), 'regression')
        self.assertEqual(self.journal.read_bytes(), before)

    def test_recovery_classifier_mutation_is_detected_with_original_in_archive(self):
        self.prepare()
        path = self.root / 'main'
        (path / 'new_test.py').write_text('regression')
        def bad_classifier(cwd, *args, **kwargs):
            (cwd / 'new_test.py').unlink()
            return {'stage': 'generated', 'explanation': 'bad decision', 'completed_advisories': []}
        with patch.object(sm, 'agent', side_effect=bad_classifier), \
             redirect_stderr(io.StringIO()), \
             self.assertRaisesRegex(RuntimeError, 'Recovery agent modified the checkout'):
            sm.prepare(self.a, self.root, self.state, self.journal)
        archive_path, = (path / '.git' / 'security-recovery').glob('*.tar.gz')
        with tarfile.open(archive_path) as archive:
            self.assertEqual(archive.extractfile('untracked/new_test.py').read(), b'regression')

    def test_validation_progress_keeps_command_stdout_and_errors_visible(self):
        command = "sh -c 'echo validation-output; echo validation-error >&2; exit 7'"
        script = ("import sys; sys.path.insert(0, sys.argv[1]); import ai_review; "
                  "ai_review.run_tests(sys.argv[2], [sys.argv[3]])")
        result = subprocess.run([sys.executable, '-c', script, str(Path(ar.__file__).parent),
                                 str(self.root / 'main'), command], capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('validation-output', result.stdout)
        for expected in ('validation-error', '[main validation]', '0/1', command, 'failed after'):
            self.assertIn(expected, result.stderr)

    def test_resumed_batch_progress_reports_cached_results_and_checkpoints(self):
        self.prepare()
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            self.prepare()
        for expected in ('[batch advisory results]', '2/2', '[batch branch 1/2: main]',
                         'reusing result', 'reusing completed review and validation checkpoint',
                         '[batch validated branches]'):
            self.assertIn(expected, stderr.getvalue())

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

    def test_failed_validation_is_repaired_then_independently_reviewed(self):
        path = self.root / 'main'
        calls, prompts, reviewed = [], [], []

        def check(cwd, command, **kwargs):
            calls.append(command[0])
            if command == ['clippy'] and (cwd / 'file').read_text() != 'repaired':
                os.write(kwargs['stderr'], b'error: use &Path instead of &PathBuf\n')
                raise subprocess.CalledProcessError(101, command)

        def agent(cwd, prompt, *args):
            prompts.append(prompt)
            if prompt.startswith('Repair the validation failure'):
                self.assertIn('use &Path instead of &PathBuf', prompt)
                self.assertIn('clippy', prompt)
                (cwd / 'file').write_text('repaired')
            else:
                reviewed.append((cwd / 'file').read_text())
            return {'remaining': []}

        with patch.object(ar, 'isolated', side_effect=check), \
             patch.object(ar, 'agent', side_effect=agent):
            ar.review(path, 'HEAD', tests=['build', 'clippy', 'tests'])
        self.assertEqual(reviewed, ['base\n', 'repaired'])
        self.assertEqual(len(prompts), 3)
        self.assertEqual(calls, ['build', 'clippy', 'build', 'clippy', 'tests',
                                 'build', 'clippy', 'tests'])
        ar.clean(path)

    def test_validation_repair_limit_preserves_edits(self):
        path = self.root / 'main'
        count = 0

        def repair(cwd, *args):
            nonlocal count
            count += 1
            (cwd / 'file').write_text(str(count))
            return {'remaining': []}

        with patch.object(ar, 'agent', side_effect=repair), \
             self.assertRaises(subprocess.CalledProcessError):
            ar.validate_with_repairs(path, ['false'], attempts=2)
        self.assertEqual(count, 2)
        self.assertEqual((path / 'file').read_text(), '2')
        self.assertEqual(ar.git(path, 'rev-parse', 'HEAD'), self.base['main'])

    def test_failed_checks_cannot_modify_source_or_trigger_repair(self):
        path = self.root / 'main'
        with patch.object(ar, 'agent') as repair, \
             self.assertRaisesRegex(RuntimeError, 'modified source'):
            ar.validate_with_repairs(path, ["sh -c 'echo changed > file; exit 1'"])
        repair.assert_not_called()

    def test_repair_agent_cannot_change_head(self):
        path = self.root / 'main'

        def repair(cwd, *args):
            (cwd / 'file').write_text('unexpected commit')
            ar.commit(cwd, 'unexpected')
            return {'remaining': []}

        with patch.object(ar, 'agent', side_effect=repair), \
             self.assertRaisesRegex(RuntimeError, 'changed HEAD'):
            ar.validate_with_repairs(path, ['false'])

    def test_final_validation_repairs_require_new_review_before_checkpoint(self):
        checks, reviewed = {}, []

        def check(cwd, command, **kwargs):
            checks[cwd.name] = checks.get(cwd.name, 0) + 1
            if checks[cwd.name] == 2:  # Fail only the first final validation.
                os.write(kwargs['stderr'], b'late validation failure')
                raise subprocess.CalledProcessError(1, command)

        def agent(cwd, prompt, *args):
            if prompt.startswith('Repair the validation failure'):
                (cwd / 'file').write_text('final repair')
            else:
                reviewed.append((cwd.name, (cwd / 'file').read_text()))
            return {'remaining': []}

        with patch.object(ar, 'isolated', side_effect=check), \
             patch.object(ar, 'agent', side_effect=agent), \
             patch.object(sm, 'agent', return_value={'status': 'unaffected',
                                                   'explanation': 'synthetic'}):
            sm.prepare(self.a, self.root, self.state, self.journal)
        for branch in sm.BRANCHES:
            self.assertEqual([content for name, content in reviewed if name == branch],
                             ['base\n', 'final repair'])
            self.assertEqual(checks[branch], 5)
            job = self.state['branches'][branch]
            self.assertEqual(job['tested'], ar.git(self.root / branch, 'rev-parse', 'HEAD'))
            ar.clean(self.root / branch)

    def test_persistent_final_validation_failure_never_saves_checkpoint(self):
        self.a.rounds = 2
        checks, repairs = [], []

        def check(cwd, command, **kwargs):
            checks.append(cwd.name)
            if len(checks) % 3 == 2:
                raise subprocess.CalledProcessError(1, command)

        def agent(cwd, prompt, *args):
            if prompt.startswith('Repair the validation failure'):
                repairs.append(1)
                (cwd / 'file').write_text('repair ' + str(len(repairs)))
            return {'remaining': []}

        with patch.object(ar, 'isolated', side_effect=check), \
             patch.object(ar, 'agent', side_effect=agent), \
             patch.object(sm, 'agent', return_value={'status': 'unaffected',
                                                   'explanation': 'synthetic'}), \
             self.assertRaises(subprocess.CalledProcessError):
            sm.prepare(self.a, self.root, self.state, self.journal)
        self.assertEqual(len(repairs), 2)
        self.assertEqual(checks, ['main'] * 8)
        self.assertNotIn('tested', self.state['branches']['main'])
        self.assertNotIn('stable-4.x', self.state['branches'])
        self.assertEqual((self.root / 'main' / 'file').read_text(), 'repair 2')
        self.assertEqual(self.state['branches']['main']['head'],
                         ar.git(self.root / 'main', 'rev-parse', 'HEAD'))

    def test_review_exhaustion(self):
        path = self.root / 'main'
        with patch.object(ar, 'agent', return_value={'remaining': ['unfixed']}) as reviewer, \
             self.assertRaisesRegex(RuntimeError, 'Final verification reported 1') as error:
            ar.review(path, 'HEAD', rounds=1)
        self.assertEqual(reviewer.call_count, 3)
        self.assertIn('Unresolved findings: ["unfixed"]', reviewer.call_args_list[1].args[1])
        self.assertFalse(reviewer.call_args.kwargs['edit'])
        log, = (path / '.git').glob('ai-review-findings-*.json')
        self.assertIn(str(log), str(error.exception))
        self.assertNotIn('unfixed', str(error.exception))
        self.assertEqual(log.stat().st_mode & 0o777, 0o600)
        self.assertEqual(json.loads(log.read_text())['response']['remaining'], ['unfixed'])

    def test_resume_repairs_findings_saved_for_the_current_commit(self):
        path = self.root / 'main'
        base = self.base['main']
        (path / 'file').write_text('review correction')
        ar.commit(path, 'previous correction')
        head = ar.git(path, 'rev-parse', 'HEAD')
        ar.save_diagnostics(path, 'ai-review-findings-', {
            'base': base, 'head': head, 'response': {'remaining': ['saved finding']},
        })
        ar.save_diagnostics(path, 'ai-review-findings-', {
            'base': base, 'head': base, 'response': {'remaining': ['stale finding']},
        })
        edits = []

        def reviewer(cwd, prompt, *args, edit=True):
            edits.append(edit)
            self.assertIn('saved finding', prompt)
            self.assertNotIn('stale finding', prompt)
            if edit:
                self.assertTrue(prompt.startswith('Fix the actionable findings'))
                (cwd / 'file').write_text('targeted fix')
            else:
                self.assertEqual(ar.git(cwd, 'show', 'HEAD:file'), 'targeted fix')
                ar.clean(cwd)
            return {'remaining': []}

        with patch.object(ar, 'agent', side_effect=reviewer):
            ar.review(path, base, rounds=1, tests=['true'])
        self.assertEqual(edits, [True, False])

    def test_prepare_verifies_a_correction_made_in_the_last_round(self):
        self.a.rounds = 1
        calls = []

        def reviewer(cwd, prompt, *args, edit=True):
            head = ar.git(cwd, 'rev-parse', 'HEAD')
            calls.append((cwd.name, edit, head))
            if edit:
                (cwd / 'file').write_text('last correction\n')
            else:
                self.assertIn(head, prompt)
                self.assertEqual(ar.git(cwd, 'show', 'HEAD:file'), 'last correction')
                ar.clean(cwd)
            return {'remaining': []}

        with patch.object(ar, 'agent', side_effect=reviewer), \
             patch.object(sm, 'agent', return_value={'status': 'unaffected',
                                                   'explanation': 'synthetic'}):
            sm.prepare(self.a, self.root, self.state, self.journal)

        saved = json.loads(self.journal.read_text())
        for branch in sm.BRANCHES:
            head = ar.git(self.root / branch, 'rev-parse', 'HEAD')
            self.assertNotEqual(head, self.base[branch])
            self.assertEqual([call for call in calls if call[0] == branch],
                             [(branch, True, self.base[branch]), (branch, False, head)])
            self.assertEqual(saved['branches'][branch]['tested'], head)

    def test_final_verification_findings_block_the_checkpoint(self):
        self.a.rounds = 1
        response = {'remaining': ['unresolved regression'], 'summary': 'needs changes'}

        def reviewer(cwd, prompt, *args, edit=True):
            if edit:
                (cwd / 'file').write_text('last correction\n')
                return {'remaining': []}
            return response

        with patch.object(ar, 'agent', side_effect=reviewer), \
             patch.object(sm, 'agent', return_value={'status': 'unaffected',
                                                   'explanation': 'synthetic'}), \
             self.assertRaisesRegex(RuntimeError, 'Final verification reported 1') as error:
            sm.prepare(self.a, self.root, self.state, self.journal)

        path = self.root / 'main'
        head = ar.git(path, 'rev-parse', 'HEAD')
        saved = json.loads(self.journal.read_text())['branches']['main']
        self.assertNotEqual(head, self.base['main'])
        self.assertEqual(saved['head'], head)
        self.assertNotIn('tested', saved)
        log, = (path / '.git').glob('ai-review-findings-*.json')
        self.assertIn(str(log), str(error.exception))
        self.assertEqual(json.loads(log.read_text()), {
            'base': self.base['main'], 'head': head, 'rounds': 1, 'follow_up_rounds': 1,
            'phase': 'final verification', 'response': response,
        })
        ar.clean(path)

    def test_final_verification_findings_are_repaired_before_checkpoint(self):
        self.a.rounds = 1
        passes = []

        def reviewer(cwd, prompt, *args, edit=True):
            passes.append((cwd.name, edit))
            contents = (cwd / 'file').read_text()
            if edit and contents == 'base\n':
                (cwd / 'file').write_text('initial correction')
            elif edit:
                self.assertIn('Unresolved findings: ["edge case"]', prompt)
                (cwd / 'file').write_text('follow-up correction')
            elif contents == 'initial correction':
                return {'remaining': ['edge case']}
            else:
                self.assertEqual(ar.git(cwd, 'show', 'HEAD:file'), 'follow-up correction')
            return {'remaining': []}

        with patch.object(ar, 'agent', side_effect=reviewer), \
             patch.object(sm, 'agent', return_value={'status': 'unaffected',
                                                   'explanation': 'synthetic'}):
            sm.prepare(self.a, self.root, self.state, self.journal)
        saved = json.loads(self.journal.read_text())
        for branch in sm.BRANCHES:
            head = ar.git(self.root / branch, 'rev-parse', 'HEAD')
            self.assertEqual([edit for name, edit in passes if name == branch],
                             [True, False, True, False])
            self.assertEqual(saved['branches'][branch]['tested'], head)

    def test_final_verification_cannot_edit_the_checkout(self):
        path = self.root / 'main'

        def reviewer(cwd, prompt, *args, edit=True):
            (cwd / 'file').write_text('last correction\n' if edit else 'unexpected edit\n')
            return {'remaining': []}

        with patch.object(ar, 'agent', side_effect=reviewer), \
             self.assertRaisesRegex(RuntimeError, 'Final verification modified the working tree'):
            ar.review(path, 'HEAD', rounds=1)
        self.assertEqual(ar.git(path, 'show', 'HEAD:file'), 'last correction')
        self.assertEqual((path / 'file').read_text(), 'unexpected edit\n')

    def test_prepare_formats_and_reviews_before_saving_validation_checkpoint(self):
        self.a.ci = ['cargo fmt --all -- --check', 'cargo test']
        calls = []
        reviewed = []

        def cargo(cwd, command, **kwargs):
            calls.append((cwd.name, command))
            self.assertTrue(kwargs['check'])
            if command == ['cargo', 'fmt', '--all']:
                (cwd / 'file').write_text('formatted\n')
            else:
                self.assertEqual((cwd / 'file').read_text(), 'formatted\n')

        def reviewer(cwd, *args):
            reviewed.append((cwd.name, (cwd / 'file').read_text()))
            return {'remaining': []}

        with patch.object(ar, 'isolated', side_effect=cargo), \
             patch.object(ar, 'agent', side_effect=reviewer), \
             patch.object(sm, 'agent', return_value={'status': 'unaffected',
                                                   'explanation': 'synthetic'}):
            sm.prepare(self.a, self.root, self.state, self.journal)
        for branch in sm.BRANCHES:
            self.assertEqual([content for name, content in reviewed if name == branch],
                             ['base\n', 'formatted\n'])
            self.assertEqual([command for name, command in calls if name == branch], [
                ['cargo', 'fmt', '--all'], ['cargo', 'fmt', '--all', '--', '--check'],
                ['cargo', 'test'],
                ['cargo', 'fmt', '--all'], ['cargo', 'fmt', '--all', '--', '--check'],
                ['cargo', 'test'],
                ['cargo', 'fmt', '--all', '--', '--check'], ['cargo', 'test']])
            job = self.state['branches'][branch]
            self.assertNotEqual(job['head'], self.base[branch])
            self.assertEqual(job['tested'], job['head'])
            ar.clean(self.root / branch)

    def test_formatting_is_limited_to_standard_cargo_checks(self):
        path = self.root / 'main'
        with patch.object(ar, 'isolated') as run:
            ar.format_sources(path, ['cargo fmt -- --check'])
            run.assert_called_once_with(path, ['cargo', 'fmt'], check=True)
            run.reset_mock()
            ar.format_sources(path, ['cargo test', 'custom-formatter --check',
                                     'sh -c "cargo fmt --all -- --check"'])
            run.assert_not_called()

    def test_formatter_failure_preserves_review_edits_without_checkpoint(self):
        self.a.ci = ['cargo fmt --all -- --check']

        def reviewer(cwd, *args):
            (cwd / 'file').write_text('review edits\n')
            return {'remaining': []}

        with patch.object(ar, 'agent', side_effect=reviewer), \
             patch.object(sm, 'agent', return_value={'status': 'unaffected',
                                                   'explanation': 'synthetic'}), \
             patch.object(ar, 'isolated', side_effect=subprocess.CalledProcessError(
                 1, ['cargo', 'fmt', '--all'])), \
             redirect_stderr(io.StringIO()), self.assertRaises(subprocess.CalledProcessError):
            sm.prepare(self.a, self.root, self.state, self.journal)
        self.assertEqual((self.root / 'main' / 'file').read_text(), 'review edits\n')
        self.assertNotIn('tested', self.state['branches']['main'])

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

    def test_provider_failure_preserves_private_diagnostics(self):
        cli = self.root / 'fake-ai'
        cli.write_text('#!/bin/sh\necho "partial output"\necho "provider error" >&2\nexit 42\n')
        cli.chmod(0o700)
        path = self.root / 'main'
        for provider in ('codex', 'opencode'):
            with self.subTest(provider=provider):
                before = set((path / '.git').glob('ai-failure-*.json'))
                with self.assertRaises(RuntimeError) as error:
                    ar.agent(path, 'confidential prompt', provider, str(cli))
                logs = set((path / '.git').glob('ai-failure-*.json')) - before
                self.assertEqual(len(logs), 1)
                log = logs.pop()
                self.assertIn(str(log), str(error.exception))
                self.assertIn('exit 42', str(error.exception))
                self.assertNotIn('provider error', str(error.exception))
                self.assertEqual(log.stat().st_mode & 0o777, 0o600)
                data = json.loads(log.read_text())
                self.assertEqual(data['provider'], provider)
                self.assertEqual(data['returncode'], 42)
                self.assertEqual(data['stdout'], 'partial output\n')
                self.assertEqual(data['stderr'], 'provider error\n')
                self.assertEqual(data['cwd'], str(path.resolve()))
                self.assertEqual(data['command'][0], str(cli))
                # Preparation removes edits from failed attempts. Logs must survive.
                (path / 'uncommitted').write_text('partial remediation')
                sm.discard_uncommitted(path)
                self.assertTrue(log.exists())
                ar.clean(path)

    def test_provider_failure_reports_diagnostic_write_failure(self):
        result = subprocess.CompletedProcess(['codex'], 42, 'partial', 'provider error')
        with patch.object(ar, 'isolated', return_value=result), \
             patch.object(ar.tempfile, 'mkstemp', side_effect=OSError('disk full')), \
             self.assertRaisesRegex(RuntimeError, 'exit 42.*could not save diagnostics: disk full'):
            ar.agent(self.root / 'main', 'test')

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
        def flaky(path, *args, **kwargs):
            if args and args[0].startswith('Classify uncommitted work'):
                return {'stage': 'remediation', 'explanation': 'Partial work needs completion',
                        'completed_advisories': []}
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
            self.assertEqual((self.root / 'main' / 'scratch').read_text(), 'x\n')
            self.assertEqual((self.root / 'main' / 'file').read_text(), 'partial\n')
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
        self.assertEqual(ar.git(path, 'rev-parse', 'HEAD^'), head)
        self.assertEqual((path / 'file').read_text(), 'dirty\n')
        self.assertEqual((path / 'extra').read_text(), 'temp\n')
        self.assertFalse(ar.git(path, 'status', '--porcelain'))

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
