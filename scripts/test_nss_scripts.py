#!/usr/bin/env python3
"""Exercise the packaged NSS maintainer scripts under a temporary DPKG_ROOT."""

import os
from pathlib import Path
import shutil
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
        helper = self.root / "usr/share/nss-himmelblau/update-nss"
        helper.parent.mkdir(parents=True)
        shutil.copy(ROOT / "src/nss/src/update-nss", helper)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        tool = self.bin / "systemd-tmpfiles"
        tool.write_text("#!/bin/sh\nexit 0\n")
        tool.chmod(0o755)

    def fixture(self, *lines):
        self.conf.write_text("\n".join(lines) + "\n")

    def run_script(self, name="postinst", action="configure"):
        script = ROOT / "src/nss/scripts" / name
        result = subprocess.run(
            ["/bin/sh", str(script), action], capture_output=True, text=True,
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

    def test_upgrades_leave_nss_configured(self):
        self.fixture("passwd: files himmelblau")
        for action in ("upgrade", "failed-upgrade", "1", "2"):
            self.run_script("prerm", action)
            self.assertEqual(self.conf.read_text(), "passwd: files himmelblau\n")

    def test_preserves_file_metadata(self):
        self.fixture("passwd: files")
        self.conf.chmod(0o640)
        before = self.conf.stat()
        for script, action in (("postinst", "configure"), ("prerm", "remove")):
            self.run_script(script, action)
            after = self.conf.stat()
            self.assertEqual((before.st_mode, before.st_uid, before.st_gid),
                             (after.st_mode, after.st_uid, after.st_gid))

    def test_remove_restores_databases_and_preserves_other_services(self):
        for action in ("remove", "0"):
            self.fixture("passwd: files himmelblau systemd himmelblau_extra")
            self.run_script("prerm", action)
            self.assertEqual(self.conf.read_text(), "passwd: files systemd himmelblau_extra\n")

if __name__ == "__main__":
    unittest.main()
