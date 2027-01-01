"""Check the dispatcher's private mount targets without launching systemd."""

from pathlib import Path
import subprocess
import tempfile
import unittest


SYSTEM = Path(__file__).resolve().parents[1] / 'src/qr-greeter/system'
DISPATCH = SYSTEM / 'himmelblau-greeter-dispatch'
WORKER = SYSTEM / 'himmelblau-greeter-worker-.service.d/10-browser.conf'


class GreeterMountTests(unittest.TestCase):
    def test_private_runtime_directory(self):
        service = (SYSTEM / 'himmelblau-greeter-browser@.service').read_text()
        self.assertIn('RuntimeDirectory=himmelblau-greeter-mounts-%i\n', service)
        self.assertIn('RuntimeDirectoryMode=0700\n', service)
        self.assertNotIn('RuntimeDirectoryPreserve=yes', service)

    def test_targets_match_worker_binds(self):
        directories = {'alternatives', 'ssl/certs', 'pki', 'ca-certificates', 'fonts', 'chromium.d'}
        optional, required = set(), set()
        for line in WORKER.read_text().splitlines():
            if not line.startswith('BindReadOnlyPaths='):
                continue
            for bind in line.split('=', 1)[1].split():
                dest = bind.split(':')[-1].lstrip('-')
                if dest.startswith('/etc/'):
                    (optional if bind.startswith('-') else required).add(dest[5:])
        self.assertTrue(directories <= optional)
        self.assertEqual(len(required), 2)
        for present in (False, True):
            with self.subTest(present=present), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                host = root / 'host'
                host.mkdir()
                (host / 'shadow').write_text('not visible')
                if present:
                    for name in optional:
                        if name in directories:
                            (host / name).mkdir(parents=True)
                        else:
                            (host / name).write_text('not copied')
                # Use a synthetic host tree and stop at the systemd-run boundary.
                script = DISPATCH.read_text().replace('/usr/bin/systemd-id128 new', 'echo 1234')
                script = script.replace('"/etc/$', '"$HOST_ETC/$')
                script = script.replace('exec /usr/bin/systemd-run ', "printf '%s\\n' ")
                result = subprocess.run(['/bin/sh', '-s'], input=script, check=True,
                                        env={'RUNTIME_DIRECTORY': tmp, 'HOST_ETC': str(host),
                                             'PATH': '/usr/bin:/bin'}, capture_output=True, text=True)
                tree = root / 'etc'
                self.assertIn(f'--property=BindReadOnlyPaths={tree}:/etc', result.stdout.splitlines())
                names = required | (optional if present else set())
                expected = {parent for name in names for parent in (tree / name).parents
                            if tree in parent.parents} | {tree / name for name in names}
                self.assertEqual(set(tree.rglob('*')), expected)
                for name in names:
                    path = tree / name
                    self.assertFalse(path.is_symlink())
                    if name in directories:
                        self.assertTrue(path.is_dir())
                    else:
                        self.assertEqual(path.read_bytes(), b'')
