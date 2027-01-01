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



class GreeterRpmDeploymentTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.calls = self.root / 'calls'
        self.calls.touch()
        (self.root / 'run').mkdir()
        (self.root / 'run/ostree-booted').touch()
        units = self.root / 'usr/lib/systemd/system'
        units.mkdir(parents=True)
        (units / 'himmelblau-greeter-browser.socket').touch()
        for command in ('systemd-sysusers', 'grep', 'systemctl', 'install', 'touch', 'rm', 'rmdir'):
            helper = self.root / command
            helper.write_text('''#!/bin/sh
echo "${0##*/} $*" >> calls
case "$*" in
    */var/lib/*) exit 1 ;;
    *is-enabled*) echo "${STATE:-disabled}"; exit 1 ;;
esac
''')
            helper.chmod(0o755)

    def script(self, name, action, state='disabled'):
        # Redirect absolute file tests into the fixture. Only stub utilities
        # are in PATH; none can modify the host's services or configuration.
        text = (SCRIPT.parent / name).read_text()
        for path in ('/run/', '/usr/', '/var/', '/etc/'):
            text = text.replace(path, str(self.root) + path)
        result = subprocess.run(
            ['/bin/sh', '-c', text, name, action], cwd=self.root,
            env={'PATH': str(self.root), 'SYSTEMD_OFFLINE': '1', 'STATE': state},
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('/var/lib/', self.calls.read_text())

    def test_offline_install_and_upgrade(self):
        for action in ('1', '2'):
            self.calls.write_text('')
            self.script('rpm-preinst', action)
            self.script('postinst', action)
            self.assertIn('systemctl --root=/ ' + ENABLE, self.calls.read_text().splitlines())

    def test_offline_mask(self):
        self.script('postinst', '1', 'masked')
        self.assertNotIn(ENABLE, self.calls.read_text())

    def test_mutable_rpm_respects_existing_marker(self):
        (self.root / 'run/ostree-booted').unlink()
        marker = self.root / 'var/lib/himmelblau-qr-greeter/browser-socket-initialized'
        marker.parent.mkdir(parents=True)
        marker.touch()
        self.script('postinst', '2')
        self.assertNotIn(ENABLE, self.calls.read_text())

    def test_offline_removal(self):
        self.script('postrm', '0')


if __name__ == "__main__":
    unittest.main()
