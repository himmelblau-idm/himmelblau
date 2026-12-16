#!/usr/bin/env python3
"""Exercise stable's NSS maintainer script with the fixtures from update-nss.

Adapted from upstream src/nss/tests/test-update-nss.sh (9f511c66 and
follow-ups). Stable has an inline installer rather than an update-nss helper;
rewrite paths in a temporary copy so no host NSS configuration is touched.
"""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class NssScriptsTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="stable-nss-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.conf = self.root / "etc/nsswitch.conf"
        self.conf.parent.mkdir()
        self.bin = self.root / "bin"
        self.bin.mkdir()
        tool = self.bin / "systemd-tmpfiles"
        tool.write_text("#!/bin/sh\nexit 0\n")
        tool.chmod(0o755)

    def fixture(self, *lines):
        self.conf.write_text("\n".join(lines) + "\n")

    def run_script(self, name="postinst"):
        source = ROOT / "src/nss/scripts" / name
        text = source.read_text()
        text = text.replace("/usr/etc/nsswitch.conf", str(self.root / "usr/etc/nsswitch.conf"))
        text = text.replace('"/etc/nsswitch.conf"', '"' + str(self.conf) + '"')
        script = self.root / name
        script.write_text(text)
        result = subprocess.run(
            ["/bin/sh", str(script), "configure"], capture_output=True, text=True,
            timeout=30,
            env={**os.environ, "PATH": str(self.bin) + os.pathsep + os.defpath,
                 "DPKG_ROOT": str(self.root)},
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_adds_only_the_four_identity_databases_and_is_idempotent(self):
        lines = ["passwd: files systemd", "group: files systemd", "shadow: files",
                 "initgroups: files", "hosts: files dns", "gshadow: files"]
        self.fixture(*lines)
        expected = [line + " himmelblau" if i < 4 else line for i, line in enumerate(lines)]
        for _ in range(2):
            self.run_script()
            self.assertEqual(self.conf.read_text().splitlines(), expected)

    def test_add_ignores_a_lookalike_service(self):
        self.fixture("passwd: files himmelblau_extra")
        self.run_script()
        self.assertEqual(self.conf.read_text(), "passwd: files himmelblau_extra himmelblau\n")

    def test_preserves_leading_indentation_and_tabs(self):
        self.fixture("  passwd:\tfiles systemd")
        self.run_script()
        self.assertEqual(self.conf.read_text(), "  passwd:\tfiles systemd himmelblau\n")

    def test_inserts_before_an_inline_comment(self):
        self.fixture("passwd: files systemd # local note")
        self.run_script()
        self.assertEqual(self.conf.read_text(), "passwd: files systemd himmelblau # local note\n")

    def test_does_not_treat_a_commented_service_as_configured(self):
        self.fixture("passwd: files systemd # himmelblau")
        self.run_script()
        self.assertEqual(self.conf.read_text(), "passwd: files systemd himmelblau # himmelblau\n")

    def test_seeds_etc_from_vendor_nsswitch(self):
        vendor = self.root / "usr/etc/nsswitch.conf"
        vendor.parent.mkdir(parents=True)
        vendor.write_text("passwd: files\n")
        self.run_script()
        self.assertEqual(self.conf.read_text(), "passwd: files himmelblau\n")

    def test_no_configuration_is_a_noop(self):
        self.run_script()
        self.assertFalse(self.conf.exists())

    @unittest.skip("stable has no NSS removal script; update-nss uninstall support is not backported")
    def test_remove_restores_databases_and_preserves_other_services(self):
        self.fixture("passwd: files himmelblau systemd himmelblau_extra")
        self.run_script("prerm")
        self.assertEqual(self.conf.read_text(), "passwd: files systemd himmelblau_extra\n")


if __name__ == "__main__":
    unittest.main()
