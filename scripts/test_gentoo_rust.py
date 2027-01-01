"""Verify Rust provider selection for generated Gentoo ebuilds."""

import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('gen_ebuild', ROOT / 'scripts/gen_ebuild.py')
gen_ebuild = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gen_ebuild)


class GentooRustTests(unittest.TestCase):
    def check_version(self, root, minimum):
        text = gen_ebuild.generate_ebuild(root)
        declaration = f'RUST_MIN_VER="{minimum}"'
        self.assertEqual(text.count(declaration), 1)
        self.assertLess(text.index(declaration), text.index('inherit cargo'))
        self.assertNotIn('virtual/rust', text)

    def test_minimum_tracks_workspace(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'Cargo.toml').write_text('[workspace.package]\nrust-version = "1.98.1"\n')
            self.check_version(root, '1.98.1')

    def test_parser_free_fallback_matches_workspace(self):
        minimum = gen_ebuild.load_toml(ROOT / 'Cargo.toml')['workspace']['package']['rust-version']
        self.check_version(ROOT, minimum)
        with patch.object(gen_ebuild, 'tomllib', None):
            self.check_version(ROOT, minimum)


if __name__ == '__main__':
    unittest.main()
