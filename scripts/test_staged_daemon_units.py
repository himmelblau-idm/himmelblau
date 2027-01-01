"""Regression tests for per-package systemd unit generation."""

from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


GENERATOR = Path(__file__).with_name('gen_servicefiles.py')
SOCKETS = {'himmelblaud.socket', 'himmelblaud-tasks.socket', 'himmelblaud-broker.socket'}


class StagedDaemonUnits(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / 'scripts').mkdir()
        self.generator = self.root / 'scripts' / GENERATOR.name
        shutil.copyfile(GENERATOR, self.generator)
        self.shared = self.root / 'platform/systemd'
        self.shared.mkdir(parents=True)
        for name in SOCKETS:
            (self.shared / name).write_text('unchanged')

    def generate(self, version, target):
        out = self.root / 'platform' / target
        subprocess.run([sys.executable, str(self.generator), '--stage-daemon-units',
                        '--out-dir', str(out), '--assume-version', str(version)],
                       capture_output=True, check=True)
        for name in SOCKETS:
            self.assertEqual((self.shared / name).read_text(), 'unchanged')
        return {p.name: p.read_text() for p in (out / 'daemon-units').iterdir()}

    def test_order_independent(self):
        seen = {}
        for version in (239, 240, 249, 250, 262, 239, 262, 249):
            with self.subTest(version=version):
                files = self.generate(version, 'opensuse')
                self.assertEqual(files, seen.setdefault(version, files.copy()))
                service = files.pop('himmelblaud.service')
                self.assertEqual(set(files), SOCKETS if version >= 240 else set())
                self.assertEqual('Sockets=' in service, version >= 240)
                self.assertEqual('RuntimeDirectory=himmelblaud' in service, version < 240)
                for socket in files.values():
                    self.assertEqual('himmelblau-hsm-pin-init.service' in socket, version >= 250)

    def test_package_directories_are_independent(self):
        deb = self.generate(249, 'debian')
        self.generate(262, 'opensuse')
        directory = self.root / 'platform/debian/daemon-units'
        self.assertEqual(deb, {f.name: f.read_text() for f in directory.iterdir()})

    def test_non_directory_is_preserved_with_a_useful_error(self):
        path = self.root / 'platform/debian/daemon-units'
        path.parent.mkdir()
        path.write_text('not a directory')
        with self.assertRaises(subprocess.CalledProcessError) as error:
            self.generate(262, 'debian')
        self.assertEqual(error.exception.returncode, 2)
        self.assertIn('Staging path is not a directory', error.exception.stderr.decode())
        self.assertNotIn('Traceback', error.exception.stderr.decode())
        self.assertEqual(path.read_text(), 'not a directory')

    def test_unexpected_unit_is_not_packaged_or_deleted(self):
        self.generate(249, 'debian')
        extra = self.root / 'platform/debian/daemon-units/himmelblaud-extra.service'
        extra.write_text('not a generated unit')
        with self.assertRaises(subprocess.CalledProcessError):
            self.generate(262, 'debian')
        self.assertEqual(extra.read_text(), 'not a generated unit')


if __name__ == '__main__':
    unittest.main()
