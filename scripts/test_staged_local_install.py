"""Check the local installer before it copies any generated package files."""

import contextlib
import importlib.util
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('install_local', Path(__file__).with_name('install_local.py'))
installer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(installer)
SOCKETS = ['himmelblaud.socket', 'himmelblaud-tasks.socket', 'himmelblaud-broker.socket']


class LocalInstallTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.stage = self.root / 'platform/opensuse/daemon-units'
        self.service = self.stage / 'himmelblaud.service'
        self.dest = self.root / 'image'
        self.assets = [{'source': 'platform/opensuse/daemon-units/himmelblaud*',
                        'dest': '/usr/lib/systemd/system/', 'mode': '644'}]

    def install(self, fallback):
        with contextlib.redirect_stdout(io.StringIO()):
            if fallback:
                installer.install_fallback(self.root, self.dest)
            else:
                with patch.object(installer, 'collect_all_assets', return_value=self.assets):
                    installer.install_assets(self.root, self.dest)

    def reject(self):
        for fallback in (False, True):
            with self.subTest(fallback=fallback):
                with self.assertRaisesRegex(SystemExit, '--stage-daemon-units'):
                    self.install(fallback)
                self.assertFalse(self.dest.exists())

    def test_missing_staging_or_service(self):
        self.stage.parent.mkdir(parents=True)
        (self.stage.parent / self.service.name).write_text('[Service]\n')
        self.reject()
        self.stage.mkdir()
        self.reject()
        (self.stage / SOCKETS[0]).touch()
        self.reject()

    def test_missing_or_stale_sockets(self):
        self.stage.mkdir(parents=True)
        self.service.write_text('[Service]\nSockets=' + ' '.join(SOCKETS) + '\n')
        (self.stage / SOCKETS[0]).touch()
        self.reject()
        self.service.write_text('[Service]\nRuntimeDirectory=himmelblaud\n')
        self.reject()

    def test_service_only_and_socket_activated(self):
        self.stage.mkdir(parents=True)
        for sockets in ([], SOCKETS):
            self.service.write_text('[Service]\n' + ('Sockets=' + ' '.join(sockets) + '\n'
                                                     if sockets else 'RuntimeDirectory=himmelblaud\n'))
            for name in sockets:
                (self.stage / name).write_text('[Socket]\n')
            for fallback in (False, True):
                with self.subTest(sockets=sockets, fallback=fallback):
                    self.dest = self.root / f'image-{len(sockets)}-{fallback}'
                    self.install(fallback)
                    path = self.dest / 'usr/lib/systemd/system'
                    self.assertEqual({p.name for p in path.iterdir()}, {self.service.name, *sockets})
                    for file in path.iterdir():
                        self.assertEqual(file.read_bytes(), (self.stage / file.name).read_bytes())
