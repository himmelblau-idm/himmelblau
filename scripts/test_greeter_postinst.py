"""Exercise greeter group provisioning without changing the host."""

from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "src/qr-greeter/scripts/postinst"
SYSUSERS = "systemd-sysusers --root=/ himmelblau-greeter.conf"
ENABLE = "enable himmelblau-greeter-browser.socket"


class GreeterPostinstTests(unittest.TestCase):
    def run_postinst(self, action, sysusers_status=0, group_status=0):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            calls = root / "calls"
            calls.touch()

            def helper(name, body):
                path = root / name
                path.write_text(f"#!/bin/sh\n{body}\n")
                path.chmod(0o755)

            if sysusers_status is not None:
                helper("systemd-sysusers", f'echo "systemd-sysusers $*" >> calls\nexit {sysusers_status}')
            helper("grep", f'exit {group_status}')
            helper("deb-systemd-helper", 'echo "$*" >> calls')
            helper("systemctl", 'echo "$*" >> calls')

            result = subprocess.run(
                ["/bin/sh", str(SCRIPT), action],
                cwd=root, env={"PATH": tmp}, capture_output=True, text=True,
            )
            return result, calls.read_text().splitlines()

    def test_sysusers_runs_before_socket_enable(self):
        result, calls = self.run_postinst("configure")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertLess(calls.index(SYSUSERS), calls.index(ENABLE))

    @unittest.skipUnless(shutil.which("systemd-sysusers"), "requires systemd-sysusers")
    def test_definition_only_in_dpkg_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "etc").mkdir()
            definitions = root / "usr/lib/sysusers.d"
            definitions.mkdir(parents=True)
            shutil.copy(SCRIPT.parent.parent / "system/himmelblau-greeter.conf", definitions)

            # Keep host service management and desktop tools out of PATH.
            for tool in ("systemd-sysusers", "grep"):
                (root / tool).symlink_to(shutil.which(tool))
            (root / "systemctl").symlink_to("/bin/false")
            result = subprocess.run(
                ["/bin/sh", str(SCRIPT), "configure"],
                env={"PATH": tmp, "DPKG_ROOT": tmp}, capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertRegex((root / "etc/group").read_text(), r"(?m)^himmelblau-greeter:")

    def test_missing_or_failed_sysusers_stops_setup(self):
        for action in ("configure", "1", "2"):
            for status in (None, 1):
                with self.subTest(action=action, status=status):
                    result, calls = self.run_postinst(action, status)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(calls, [] if status is None else [SYSUSERS])

    def test_success_without_group_stops_setup(self):
        for action in ("configure", "1", "2"):
            with self.subTest(action=action):
                result, calls = self.run_postinst(action, group_status=1)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(calls, [SYSUSERS])
                self.assertIn("Failed to provision", result.stderr)

    def test_dpkg_recovery_skips_setup(self):
        for action in ("abort-upgrade", "abort-remove", "abort-deconfigure"):
            with self.subTest(action=action):
                result, calls = self.run_postinst(action, 1)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
