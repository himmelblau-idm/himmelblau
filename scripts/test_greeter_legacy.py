"""Check the actual generated GNOME 40–44 browser helper."""

from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


class LegacyBrowserTests(unittest.TestCase):
    def test_shell_imports(self):
        greeter = Path(__file__).resolve().parents[1] / 'src/qr-greeter'
        extension = 'qr-greeter@himmelblau-idm.org'
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scripts = root / 'src/qr-greeter/scripts'
            scripts.mkdir(parents=True)
            shutil.copy(greeter / 'scripts/transpile-legacy.py', scripts)
            (scripts.parent / 'src').symlink_to(greeter / 'src', target_is_directory=True)
            subprocess.run([sys.executable, scripts / 'transpile-legacy.py'],
                           check=True, stdout=subprocess.DEVNULL)
            browser = (root / 'target/release/qr-greeter-legacy' / extension / 'browser.js').read_text()
            self.assertIn('const Config = imports.misc.config;', browser)
            self.assertIn('const Main = imports.ui.main;', browser)
            self.assertIn('const ModalDialog = imports.ui.modalDialog;', browser)
            self.assertNotRegex(browser, r'(?m)^\s*(?:import|export)\s')
