"""Exercise greeter group provisioning without changing the host."""

from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "src/qr-greeter/scripts/postinst"
ENABLE = "enable himmelblau-greeter-browser.socket"
GROUPADD = "groupadd --system himmelblau-greeter"


class GreeterPostinstTests(unittest.TestCase):
    def run_postinst(self, sysusers=None, *, existing=False, groupadd=": > group", success=True):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def helper(name, body):
                path = root / name
                path.write_text(f"#!/bin/sh\n{body}\n")
                path.chmod(0o755)

            if existing:
                (root / "group").touch()
            if sysusers is not None:
                helper("systemd-sysusers", sysusers)
            helper("getent", '[ "$*" = "-s files group himmelblau-greeter" ] && test -f group')
            helper("groupadd", 'echo "groupadd $*" >> calls\n' + groupadd)
            helper("deb-systemd-helper", 'echo "$*" >> calls')
            helper("systemctl", "exit 0")

            result = subprocess.run(
                ["/bin/sh", str(SCRIPT), "configure"],
                cwd=root, env={"PATH": tmp}, capture_output=True, text=True,
            )
            self.assertEqual(result.returncode == 0, success, result.stderr)
            self.assertEqual((root / "group").exists(), success)
            calls = (root / "calls").read_text().splitlines()
            self.assertEqual(ENABLE in calls, success)
            return calls

    def test_sysusers_creates_group(self):
        calls = self.run_postinst('test "$*" = /usr/lib/sysusers.d/himmelblau-greeter.conf && : > group')
        self.assertNotIn(GROUPADD, calls)

    def test_fallback_before_socket_enable(self):
        for sysusers in (None, "exit 1", "exit 0"):
            with self.subTest(sysusers=sysusers):
                calls = self.run_postinst(sysusers)
                self.assertLess(calls.index(GROUPADD), calls.index(ENABLE))

    def test_existing_group_is_preserved(self):
        self.assertNotIn(GROUPADD, self.run_postinst("exit 1", existing=True))

    def test_missing_group_stops_install(self):
        for groupadd in ("exit 1", "exit 0"):
            with self.subTest(groupadd=groupadd):
                self.run_postinst("exit 1", groupadd=groupadd, success=False)


if __name__ == "__main__":
    unittest.main()
