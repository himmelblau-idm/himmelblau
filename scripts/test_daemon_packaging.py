#!/usr/bin/env python3
"""Exercise daemon RPM maintainer-script upgrade ordering in isolation."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPTS = Path(__file__).resolve().parents[1] / "src/daemon/scripts"
MOCK = r'''
import json
import os
from pathlib import Path
import sys

command = Path(sys.argv[0]).name
args = sys.argv[1:]
root = Path(os.environ["FIXTURE"])
with (root / "calls").open("a") as output:
    output.write(json.dumps([command, *args]) + "\n")
if command == "systemd-detect-virt":
    sys.exit(int(os.environ.get("CONTAINER", "1")))
if command == "systemctl" and args[:2] == ["is-active", "--quiet"]:
    if args[2] == "himmelblaud-tasks.service" and os.environ.get("TASKS_STOPPED") == "1":
        sys.exit(1)
    sys.exit(int(os.environ.get("SERVICES_STOPPED", "0")))
if command == "systemctl" and args[:2] == ["is-enabled", "--quiet"]:
    if args[2] == "himmelblaud-tasks.service" and os.environ.get("TASKS_DISABLED") == "1":
        sys.exit(1)
    sys.exit(int(os.environ.get("SERVICE_DISABLED", "0")))
'''


class DaemonPackagingTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="daemon-packaging-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.systemd = self.root / "run/systemd/system"
        self.systemd.mkdir(parents=True)
        self.marker = self.root / "run/himmelblau-rpm-upgrade-restart"
        self.cmdline = self.root / "proc/cmdline"
        self.cmdline.parent.mkdir()
        self.cmdline.write_text("root=/dev/test ro\n")
        self.live_dir = self.root / "run/live"
        self.live_installer = self.root / ".live-installer"
        self.config = self.root / "etc/himmelblau/himmelblau.conf"
        self.config.parent.mkdir(parents=True)
        self.unit = self.root / "usr/lib/systemd/system/himmelblaud.service"
        self.unit.parent.mkdir(parents=True)
        self.unit.write_text("[Service]\n")
        for command in ("systemctl", "systemd-detect-virt", "systemd-tmpfiles"):
            path = self.bin / command
            path.write_text("#!/usr/bin/python3\n" + MOCK)
            path.chmod(0o755)
        for command in ("awk", "grep", "md5sum", "mv", "rm"):
            (self.bin / command).symlink_to(Path("/usr/bin") / command)
        self.env = dict(
            os.environ,
            PATH=str(self.bin),
            FIXTURE=str(self.root),
        )

    def run_script(self, name, argument, **environment):
        source = SCRIPTS / name if name != "selinux-postinst" else SCRIPTS.parents[1] / "selinux/scripts/postinst"
        text = source.read_text()
        text = text.replace("/usr/share/selinux/packages/himmelblaud", str(self.root / "selinux"))
        text = text.replace("/usr/share/selinux/devel/Makefile", str(self.root / "Makefile"))
        text = text.replace("/etc/selinux/config", str(self.root / "selinux-config"))
        text = text.replace("/run/systemd/system", str(self.systemd))
        text = text.replace("/etc/systemd/system/", str(self.root / "etc/systemd/system") + "/")
        text = text.replace("/usr/lib/systemd/system/", str(self.unit.parent) + "/")
        text = text.replace("/run/himmelblau-rpm-upgrade-restart", str(self.marker))
        text = text.replace("/proc/cmdline", str(self.cmdline))
        text = text.replace("/run/live", str(self.live_dir))
        text = text.replace("/.live-installer", str(self.live_installer))
        text = text.replace("/etc/himmelblau/himmelblau.conf", str(self.config))
        script = self.root / name
        script.write_text(text)
        env = dict(self.env, **environment)
        return subprocess.run(
            ["/bin/sh", str(script), argument],
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
        )

    def calls(self):
        path = self.root / "calls"
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text().splitlines()]

    def test_rpm_preun_stops_only_on_final_erase(self):
        result = self.run_script("prerm", "1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("stop", [arg for call in self.calls() for arg in call])

        result = self.run_script("prerm", "0")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(
            [
                "systemctl",
                "stop",
                "himmelblaud.service",
                "himmelblaud-tasks.service",
                "himmelblau-hsm-pin-init.service",
            ],
            self.calls(),
        )

    def test_rpm_post_marks_only_live_upgrades_for_recovery(self):
        result = self.run_script("postinst", "1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.marker.exists())

        result = self.run_script("postinst", "2")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.marker.exists())

    def test_live_system_indicators_skip_upgrade_recovery(self):
        for indicator in ("boot=live", "rd.live", "live_dir", "live_installer"):
            with self.subTest(indicator=indicator):
                self.cmdline.write_text("root=/dev/test ro\n")
                if self.live_dir.exists():
                    self.live_dir.rmdir()
                self.live_installer.unlink(missing_ok=True)
                (self.root / "calls").unlink(missing_ok=True)
                if indicator == "live_dir":
                    self.live_dir.mkdir()
                elif indicator == "live_installer":
                    self.live_installer.touch()
                else:
                    self.cmdline.write_text(f"root=/dev/test {indicator}\n")
                result = self.run_script("postinst", "2")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertFalse(self.marker.exists())
                self.assertFalse(
                    any(call[:2] == ["systemctl", "restart"] for call in self.calls())
                )

    def test_upgrade_recovery_preserves_socket_activation_gate(self):
        sockets = [
            "himmelblaud.socket",
            "himmelblaud-tasks.socket",
            "himmelblaud-broker.socket",
        ]
        restart = ["systemctl", "restart", "himmelblaud.service", "himmelblaud-tasks.service"]
        for activated in (False, True):
            with self.subTest(socket_activated=activated):
                (self.root / "calls").unlink(missing_ok=True)
                self.marker.unlink(missing_ok=True)
                self.unit.write_text(
                    "[Service]\n" + ("Sockets=himmelblaud.socket\n" if activated else "")
                )
                result = self.run_script("postinst", "2")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(self.marker.exists())
                calls = self.calls()
                self.assertIn(restart, calls)
                stop = ["systemctl", "stop", *sockets]
                reset = ["systemctl", "reset-failed", *sockets]
                if activated:
                    self.assertNotIn(stop, calls)
                    self.assertNotIn(reset, calls)
                else:
                    self.assertLess(calls.index(stop), calls.index(reset))
                    self.assertLess(calls.index(reset), calls.index(restart))

    def test_posttrans_recovers_enabled_upgrade_once(self):
        self.marker.write_text("himmelblaud.service\nhimmelblaud-tasks.service\n")
        result = self.run_script("posttrans", "1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.marker.exists())
        self.assertIn(
            [
                "systemctl",
                "start",
                "himmelblaud.service",
                "himmelblaud-tasks.service",
            ],
            self.calls(),
        )

    def test_posttrans_does_not_start_disabled_service(self):
        result = self.run_script("postinst", "2", SERVICES_STOPPED="1", SERVICE_DISABLED="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.marker.exists())
        self.assertFalse(any(call[0] == "systemctl" and call[1] in ("enable", "restart")
                             and "himmelblaud.service" in call for call in self.calls()))
        result = self.run_script("posttrans", "1", SERVICE_DISABLED="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.marker.exists())
        self.assertNotIn("start", [arg for call in self.calls() for arg in call])

    def test_posttrans_recovers_main_without_starting_disabled_tasks(self):
        result = self.run_script("postinst", "2", TASKS_STOPPED="1", TASKS_DISABLED="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.marker.read_text(), "himmelblaud.service\n")
        result = self.run_script("posttrans", "1", TASKS_DISABLED="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        starts = [call for call in self.calls() if call[:2] == ["systemctl", "start"]]
        self.assertEqual(starts, [["systemctl", "start", "himmelblaud.service"]])

    def test_upgrade_with_restored_config_restarts_enabled_service(self):
        self.marker.write_text("himmelblaud.service\nhimmelblaud-tasks.service\n")
        saved = Path(str(self.config) + ".rpmsave")
        saved.write_text("[global]\n")
        result = self.run_script("posttrans", "1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.marker.exists())
        self.assertEqual(self.config.read_text(), "[global]\n")
        self.assertIn(
            [
                "systemctl",
                "restart",
                "himmelblaud.service",
                "himmelblaud-tasks.service",
            ],
            self.calls(),
        )

    def test_failed_config_restore_consumes_upgrade_marker(self):
        self.marker.write_text("himmelblaud.service\nhimmelblaud-tasks.service\n")
        saved = Path(str(self.config) + ".rpmsave")
        saved.write_text("[global]\n")
        mv = self.bin / "mv"
        mv.unlink()
        mv.write_text("#!/bin/sh\nexit 1\n")
        mv.chmod(0o755)

        result = self.run_script("posttrans", "1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Failed to restore Himmelblau configuration", result.stderr)
        self.assertFalse(self.marker.exists())
        self.assertTrue(saved.exists())
        self.assertFalse(self.config.exists())
        self.assertEqual(self.calls(), [])

        # A later transaction may restore the file, but must not inherit the
        # earlier transaction's permission to start stopped services.
        mv.unlink()
        mv.symlink_to("/usr/bin/mv")
        result = self.run_script("posttrans", "1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.config.read_text(), "[global]\n")
        self.assertEqual(
            self.calls(),
            [["systemctl", "try-restart", "himmelblaud.service", "himmelblaud-tasks.service"]],
        )

    def test_booted_container_upgrade_recovers_running_services(self):
        result = self.run_script("postinst", "2", CONTAINER="0")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.marker.read_text(), "himmelblaud.service\nhimmelblaud-tasks.service\n")
        result = self.run_script("posttrans", "1", CONTAINER="0")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(["systemctl", "start", "himmelblaud.service", "himmelblaud-tasks.service"], self.calls())

    def test_container_image_install_does_not_start_or_mark_services(self):
        result = self.run_script("postinst", "1", CONTAINER="0")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.marker.exists())
        self.assertFalse(any(call[:2] == ["systemctl", "restart"] for call in self.calls()))

    def test_upgrade_preserves_stopped_enabled_services(self):
        result = self.run_script("postinst", "2", SERVICES_STOPPED="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.marker.exists())
        self.assertFalse(any(call[:2] == ["systemctl", "restart"] for call in self.calls()))

    def test_recovery_preserves_running_but_disabled_service(self):
        result = self.run_script("postinst", "2", SERVICE_DISABLED="1", TASKS_STOPPED="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.marker.read_text(), "himmelblaud.service\n")
        result = self.run_script("posttrans", "1", SERVICE_DISABLED="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(["systemctl", "start", "himmelblaud.service"], self.calls())
        self.assertFalse(any(call[:2] == ["systemctl", "enable"] and "himmelblaud.service" in call for call in self.calls()))

    def test_policy_install_clears_start_limits_before_restarting_enabled_units(self):
        (self.root / "selinux").mkdir()
        (self.root / "Makefile").touch()
        for tool in ("make", "semodule", "restorecon", "selinuxenabled", "rmdir"):
            path = self.bin / tool
            path.write_text("#!/bin/sh\nexit 0\n")
            path.chmod(0o755)
        result = self.run_script("selinux-postinst", "1", TASKS_DISABLED="1", TASKS_STOPPED="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.calls()
        restart = ["systemctl", "restart", "himmelblaud.service"]
        self.assertIn(restart, calls)
        resets = [call for call in calls if call[:2] == ["systemctl", "reset-failed"]
                  and "himmelblau-hsm-pin-init.service" in call]
        self.assertEqual(len(resets), 1)
        self.assertIn("himmelblaud.socket", resets[0])
        self.assertLess(calls.index(resets[0]), calls.index(restart))

    def test_config_recovery_keeps_existing_try_restart(self):
        saved = Path(str(self.config) + ".rpmsave")
        saved.write_text("[global]\n")
        result = self.run_script("posttrans", "1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.config.read_text(), "[global]\n")
        self.assertIn(
            [
                "systemctl",
                "try-restart",
                "himmelblaud.service",
                "himmelblaud-tasks.service",
            ],
            self.calls(),
        )


if __name__ == "__main__":
    unittest.main()

