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

def active_state():
    path = root / "active-state.json"
    if path.exists():
        return json.loads(path.read_text())
    services_stopped = os.environ.get("SERVICES_STOPPED", "0") == "1"
    return {
        "himmelblaud.service": not services_stopped and os.environ.get("DAEMON_STOPPED", "0") != "1",
        "himmelblaud-tasks.service": not services_stopped and os.environ.get("TASKS_STOPPED", "0") != "1",
    }

def save_state(state):
    (root / "active-state.json").write_text(json.dumps(state))

def disk_upholds_tasks():
    # /etc wins over a runtime override, which wins over the packaged unit.
    for candidate in (
        root / "etc/systemd/system/himmelblaud.service",
        root / "run/systemd/system/himmelblaud.service",
        root / "usr/lib/systemd/system/himmelblaud.service",
    ):
        if candidate.is_file():
            return any(line.startswith("Upholds=") for line in candidate.read_text().splitlines())
    return False

def upholds_tasks():
    loaded = root / "loaded-upholds.json"
    if not loaded.exists():
        vendor = root / "usr/lib/systemd/system/himmelblaud.service"
        loaded.write_text(json.dumps(any(line.startswith("Upholds=") for line in vendor.read_text().splitlines())))
    return json.loads(loaded.read_text())

if command == "systemctl" and args and args[0] == "daemon-reload":
    (root / "loaded-upholds.json").write_text(json.dumps(disk_upholds_tasks()))

def apply_dependency_effects(action, args):
    ignore = any(
        arg.startswith("--job-mode=ignore-dependencies") or arg.startswith("--job-mode=ignore-requirements")
        for arg in args
    )
    units = [arg for arg in args if not arg.startswith("-")]
    relevant = [unit for unit in units if unit in ("himmelblaud.service", "himmelblaud-tasks.service")]
    # Socket stop/reset does not pull the tasks unit in. Upholds= is applied
    # when one of the two service units is started, restarted, or stopped.
    if not relevant:
        return
    state = active_state()
    for unit in relevant:
        if action == "try-restart" and not state.get(unit):
            continue
        if action == "stop":
            state[unit] = False
            # Requires= stops the tasks unit when the daemon is stopped, unless
            # the stop job ignores dependencies.
            if unit == "himmelblaud.service" and not ignore:
                state["himmelblaud-tasks.service"] = False
        else:
            state[unit] = True
            # Requires=himmelblaud.service starts the daemon with the tasks unit.
            if unit == "himmelblaud-tasks.service" and not ignore:
                state["himmelblaud.service"] = True
            # Upholds= starts tasks as part of the daemon transaction.
            if unit == "himmelblaud.service" and upholds_tasks():
                state["himmelblaud-tasks.service"] = True
    # Upholds= is continuous: stopping the tasks unit does not stick while the
    # daemon is active. Stopping an unrelated unit must not invent that start.
    if state.get("himmelblaud.service") and upholds_tasks():
        state["himmelblaud-tasks.service"] = True
    save_state(state)

if command == "systemctl" and args[:2] == ["is-active", "--quiet"]:
    state = active_state()
    save_state(state)
    sys.exit(0 if state.get(args[2]) else 1)
if command == "systemctl" and args[:2] == ["is-enabled", "--quiet"]:
    if args[2] == "himmelblaud-tasks.service" and os.environ.get("TASKS_DISABLED") == "1":
        sys.exit(1)
    sys.exit(int(os.environ.get("SERVICE_DISABLED", "0")))
if command == "systemctl" and args[:2] == ["is-failed", "--quiet"]:
    state = root / "failed-state.json"
    failed = json.loads(state.read_text()) if state.exists() else os.environ.get("FAILED_UNITS", "").split(",")
    sys.exit(0 if args[2] in failed else 1)
if command == "systemctl" and args and args[0] == "reset-failed":
    state = root / "failed-state.json"
    failed = json.loads(state.read_text()) if state.exists() else os.environ.get("FAILED_UNITS", "").split(",")
    state.write_text(json.dumps([unit for unit in failed if unit not in args[1:]]))
if command == "systemctl" and args and args[0] in ("start", "restart", "stop", "try-restart"):
    apply_dependency_effects(args[0], args[1:])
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
        self.deferred = self.root / "run/himmelblau-selinux-deferred-start"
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

    def run_script(self, name, *arguments, **environment):
        source = SCRIPTS / name if name != "selinux-postinst" else SCRIPTS.parents[1] / "selinux/scripts/postinst"
        text = source.read_text().replace('. /usr/lib/himmelblau/service-state.sh',
                                          (SCRIPTS.parent / 'service-state.sh').read_text())
        text = text.replace("/usr/share/selinux/packages/himmelblaud", str(self.root / "selinux"))
        text = text.replace("/usr/share/selinux/devel/Makefile", str(self.root / "Makefile"))
        text = text.replace("/etc/selinux/config", str(self.root / "selinux-config"))
        text = text.replace("/run/systemd/system", str(self.systemd))
        text = text.replace("/etc/systemd/system/", str(self.root / "etc/systemd/system") + "/")
        text = text.replace("/usr/lib/systemd/system/", str(self.unit.parent) + "/")
        text = text.replace("/run/himmelblau-rpm-upgrade-restart", str(self.marker))
        text = text.replace("/run/himmelblau-selinux-deferred-start", str(self.deferred))
        text = text.replace('/var/cache/', str(self.root / 'var/cache') + '/')
        text = text.replace('/var/lib/', str(self.root / 'var/lib') + '/')
        text = text.replace("/proc/cmdline", str(self.cmdline))
        text = text.replace("/run/live", str(self.live_dir))
        text = text.replace("/.live-installer", str(self.live_installer))
        text = text.replace("/etc/himmelblau/himmelblau.conf", str(self.config))
        # The host policy helper vetoes every action. Tests supply their own.
        text = text.replace("/usr/sbin/policy-rc.d", str(self.root / "policy-rc.d"))
        script = self.root / name
        script.write_text(text)
        env = dict(self.env, **environment)
        return subprocess.run(
            ["/bin/sh", str(script), *arguments],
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

    def active(self):
        return json.loads((self.root / "active-state.json").read_text())

    def assert_enablement_unchanged(self):
        changed = [
            call for call in self.calls()
            if call[0] == "systemctl" and call[1] in ("enable", "disable", "mask", "unmask")
            and any(unit in call for unit in ("himmelblaud.service", "himmelblaud-tasks.service"))
        ]
        self.assertEqual(changed, [])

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

    def install_unloaded_policy_tools(self):
        (self.root / "selinux").mkdir()
        for tool, body in (
            ("selinuxenabled", "#!/bin/sh\nexit 0\n"),
            ("semodule", "#!/bin/sh\nexit 0\n"),
        ):
            path = self.bin / tool
            path.write_text(body)
            path.chmod(0o755)

    def test_fresh_install_defers_first_start_until_policy_load(self):
        self.install_unloaded_policy_tools()
        result = self.run_script("postinst", "1", SERVICES_STOPPED="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(any(call[:2] == ["systemctl", "restart"] for call in self.calls()))
        self.assertEqual(
            self.deferred.read_text().splitlines(),
            ["himmelblaud.service", "himmelblaud-tasks.service"],
        )

    def test_upgrade_without_policy_does_not_defer_a_stopped_unit(self):
        self.install_unloaded_policy_tools()
        result = self.run_script("postinst", "2", SERVICES_STOPPED="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.deferred.exists())
        self.assertFalse(any(call[:2] == ["systemctl", "restart"] for call in self.calls()))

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

    def prepare_policy_package(self):
        (self.root / "selinux").mkdir()
        (self.root / "Makefile").touch()
        for tool in ("make", "semodule", "restorecon", "selinuxenabled", "rmdir"):
            path = self.bin / tool
            path.write_text("#!/bin/sh\nexit 0\n")
            path.chmod(0o755)

    def test_policy_upgrade_does_not_start_enabled_stopped_units(self):
        self.prepare_policy_package()
        result = self.run_script("selinux-postinst", "2", SERVICES_STOPPED="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(any(call[:2] == ["systemctl", "restart"] for call in self.calls()))
        self.assertFalse(self.deferred.exists())

    def test_policy_install_restarts_failed_unit_after_reset(self):
        self.prepare_policy_package()
        result = self.run_script(
            "selinux-postinst",
            "1",
            SERVICES_STOPPED="1",
            FAILED_UNITS="himmelblaud.service",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.calls()
        restart = ["systemctl", "restart", "himmelblaud.service"]
        self.assertIn(restart, calls)
        resets = [call for call in calls if call[:2] == ["systemctl", "reset-failed"]]
        self.assertLess(calls.index(resets[0]), calls.index(restart))

    def test_policy_install_starts_units_deferred_by_the_daemon_package(self):
        self.prepare_policy_package()
        self.deferred.write_text("himmelblaud.service\nhimmelblaud-tasks.service\n")
        result = self.run_script("selinux-postinst", "1", SERVICES_STOPPED="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(
            ["systemctl", "restart", "himmelblaud.service", "himmelblaud-tasks.service"],
            self.calls(),
        )
        self.assertFalse(self.deferred.exists())

    def write_upholding_daemon_unit(self):
        self.unit.write_text(
            "[Unit]\n"
            "Description=Himmelblau Authentication Daemon\n"
            "# `Upholds` keeps himmelblaud-tasks running.\n"
            "Upholds=himmelblaud-tasks.service\n"
            "[Service]\n"
            "ExecStart=/usr/sbin/himmelblaud\n"
        )

    def test_upgrade_restart_does_not_start_stopped_tasks_unit(self):
        self.write_upholding_daemon_unit()
        result = self.run_script("postinst", "2", TASKS_STOPPED="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.marker.read_text(), "himmelblaud.service\n")
        self.assertIn(["systemctl", "restart", "himmelblaud.service"], self.calls())
        self.assertNotIn(
            ["systemctl", "restart", "himmelblaud.service", "himmelblaud-tasks.service"],
            self.calls(),
        )
        self.assert_enablement_unchanged()
        self.assertTrue(self.active()["himmelblaud.service"])
        self.assertFalse(self.active()["himmelblaud-tasks.service"])
        override = self.systemd / "himmelblaud.service"
        override_text = override.read_text()
        self.assertIn("himmelblau-upgrade-runtime-override", override_text)
        self.assertIn("ExecStart=/usr/sbin/himmelblaud", override_text)
        self.assertIn("`Upholds` keeps", override_text)
        self.assertFalse(any(line.startswith("Upholds=") for line in override_text.splitlines()))
        self.assertIn("Upholds=himmelblaud-tasks.service", self.unit.read_text())

        # The old package can still stop the daemon after %post. Recovery must
        # start only the daemon, even if the runtime override was removed.
        override.unlink()
        (self.root / "calls").unlink()
        (self.root / "active-state.json").write_text(json.dumps({
            "himmelblaud.service": False,
            "himmelblaud-tasks.service": False,
        }))
        result = self.run_script("posttrans", "1", SERVICES_STOPPED="1", TASKS_STOPPED="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(["systemctl", "start", "himmelblaud.service"], self.calls())
        self.assertFalse(any(
            call[0] == "systemctl" and call[1] in ("start", "restart")
            and "himmelblaud-tasks.service" in call
            for call in self.calls()
        ))
        self.assert_enablement_unchanged()
        self.assertTrue(self.active()["himmelblaud.service"])
        self.assertFalse(self.active()["himmelblaud-tasks.service"])
        self.assertFalse(any(line.startswith("Upholds=") for line in override.read_text().splitlines()))

    def test_upgrade_restart_of_tasks_does_not_start_stopped_daemon(self):
        self.write_upholding_daemon_unit()
        result = self.run_script("postinst", "2", DAEMON_STOPPED="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.marker.read_text(), "himmelblaud-tasks.service\n")
        self.assertIn(
            ["systemctl", "restart", "--job-mode=ignore-dependencies", "himmelblaud-tasks.service"],
            self.calls(),
        )
        self.assert_enablement_unchanged()
        self.assertFalse(self.active()["himmelblaud.service"])
        self.assertTrue(self.active()["himmelblaud-tasks.service"])

        (self.root / "calls").unlink()
        (self.root / "active-state.json").write_text(json.dumps({
            "himmelblaud.service": False,
            "himmelblaud-tasks.service": False,
        }))
        result = self.run_script("posttrans", "1", SERVICES_STOPPED="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(
            ["systemctl", "start", "--job-mode=ignore-dependencies", "himmelblaud-tasks.service"],
            self.calls(),
        )
        self.assert_enablement_unchanged()
        self.assertFalse(self.active()["himmelblaud.service"])
        self.assertTrue(self.active()["himmelblaud-tasks.service"])

    def test_upgrade_of_both_active_units_keeps_restart_and_upholds(self):
        self.write_upholding_daemon_unit()
        override = self.systemd / "himmelblaud.service"
        override.write_text("# himmelblau-upgrade-runtime-override\n[Unit]\n[Service]\n")
        result = self.run_script("postinst", "2")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(
            ["systemctl", "restart", "himmelblaud.service", "himmelblaud-tasks.service"],
            self.calls(),
        )
        self.assertFalse(override.exists())
        self.assert_enablement_unchanged()
        self.assertTrue(self.active()["himmelblaud.service"])
        self.assertTrue(self.active()["himmelblaud-tasks.service"])

    def test_stopped_upgrade_does_not_keep_stale_upholds_override(self):
        override = self.systemd / "himmelblaud.service"
        override.write_text("# himmelblau-upgrade-runtime-override\n[Service]\n")
        result = self.run_script("postinst", "2", SERVICES_STOPPED="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.marker.exists())
        self.assertFalse(override.exists())
        self.assertFalse(any(call[:2] == ["systemctl", "restart"] for call in self.calls()))
        self.assert_enablement_unchanged()
        self.assertFalse(self.active()["himmelblaud.service"])
        self.assertFalse(self.active()["himmelblaud-tasks.service"])

    def test_policy_rc_d_veto_does_not_restart_or_stop_units(self):
        policy = self.root / "policy-rc.d"
        policy.write_text("#!/bin/sh\nexit 101\n")
        policy.chmod(0o755)
        self.write_upholding_daemon_unit()
        result = self.run_script("postinst", "2")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("policy-rc.d forbids restart", result.stderr)
        self.assertFalse(self.marker.exists())
        self.assertFalse(any(
            call[0] == "systemctl" and call[1] in ("start", "restart", "stop")
            for call in self.calls()
        ))
        self.assert_enablement_unchanged()
        self.assertTrue(self.active()["himmelblaud.service"])
        self.assertTrue(self.active()["himmelblaud-tasks.service"])

        # %posttrans must honor the same veto. Otherwise it would start a unit
        # the old package stopped after the vetoed %post.
        self.marker.write_text("himmelblaud.service\nhimmelblaud-tasks.service\n")
        (self.root / "calls").unlink()
        (self.root / "active-state.json").write_text(json.dumps({
            "himmelblaud.service": False,
            "himmelblaud-tasks.service": False,
        }))
        result = self.run_script("posttrans", "1", SERVICES_STOPPED="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("policy-rc.d forbids", result.stderr)
        self.assertFalse(any(
            call[0] == "systemctl" and call[1] in ("start", "restart")
            for call in self.calls()
        ))
        self.assertFalse(self.active()["himmelblaud.service"])
        self.assertFalse(self.active()["himmelblaud-tasks.service"])

    def test_debian_upgrade_preserves_inactive_units(self):
        helper = self.bin / "deb-systemd-helper"
        helper.write_text("#!/bin/sh\nexit 0\n")
        helper.chmod(0o755)
        invoke = self.bin / "deb-systemd-invoke"
        invoke.write_text("#!/bin/sh\nexec \"${0%/*}/systemctl\" \"$@\"\n")
        invoke.chmod(0o755)
        self.write_upholding_daemon_unit()

        result = self.run_script("postinst", "configure", "1.0.0-1", TASKS_STOPPED="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(["systemctl", "restart", "himmelblaud.service"], self.calls())
        self.assertNotIn(
            ["systemctl", "restart", "himmelblaud.service", "himmelblaud-tasks.service"],
            self.calls(),
        )
        self.assert_enablement_unchanged()
        self.assertTrue(self.active()["himmelblaud.service"])
        self.assertFalse(self.active()["himmelblaud-tasks.service"])

        (self.root / "calls").unlink()
        (self.root / "active-state.json").unlink()
        result = self.run_script("postinst", "configure", SERVICES_STOPPED="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(
            ["systemctl", "restart", "himmelblaud.service", "himmelblaud-tasks.service"],
            self.calls(),
        )
        self.assertTrue(self.active()["himmelblaud.service"])
        self.assertTrue(self.active()["himmelblaud-tasks.service"])

    def test_upgrade_does_not_replace_admin_runtime_unit(self):
        self.write_upholding_daemon_unit()
        override = self.systemd / "himmelblaud.service"
        override.write_text("[Unit]\n# admin\n[Service]\n")
        result = self.run_script("postinst", "2", TASKS_STOPPED="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("not an upgrade override", result.stderr)
        self.assertEqual(override.read_text(), "[Unit]\n# admin\n[Service]\n")
        self.assertFalse(self.active()["himmelblaud-tasks.service"])
        self.assertTrue(self.active()["himmelblaud.service"])

    def test_debian_booted_container_upgrade_restarts_but_image_install_does_not(self):
        for tool in ("deb-systemd-helper", "deb-systemd-invoke"):
            path = self.bin / tool
            path.write_text('#!/bin/sh\nexec "${0%/*}/systemctl" "$@"\n')
            path.chmod(0o755)
        result = self.run_script("postinst", "configure", "4.0.9-1", CONTAINER="0")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(["systemctl", "restart", "himmelblaud.service", "himmelblaud-tasks.service"], self.calls())
        (self.root / "calls").unlink()
        result = self.run_script("postinst", "configure", CONTAINER="0", SERVICES_STOPPED="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(any(call[:2] == ["systemctl", "restart"] for call in self.calls()))

    def test_loaded_policy_discards_stale_deferred_starts(self):
        self.deferred.write_text("himmelblaud.service\nhimmelblaud-tasks.service\n")
        result = self.run_script("postinst", "2", SERVICES_STOPPED="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.deferred.exists())
        self.prepare_policy_package()
        result = self.run_script("selinux-postinst", "2", SERVICES_STOPPED="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(any(call[:2] == ["systemctl", "restart"] for call in self.calls()))

    def test_alternate_root_keeps_host_deferred_start(self):
        helper = self.bin / 'deb-systemd-helper'
        helper.write_text('#!/bin/sh\nexit 0\n')
        helper.chmod(0o755)
        self.deferred.write_text('himmelblaud.service\n')
        result = self.run_script('postinst', 'configure', '4.0.9', DPKG_ROOT='/alternate')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.deferred.read_text(), 'himmelblaud.service\n')
        self.assertFalse(any(call[:2] == ['systemctl', 'restart'] for call in self.calls()))

    def test_final_uninstall_removes_only_our_runtime_unit(self):
        override = self.systemd / 'himmelblaud.service'
        for action in ('remove', 'purge', '0', '1', 'upgrade'):
            for marked in (False, True):
                with self.subTest(action=action, marked=marked):
                    text = ('# himmelblau-upgrade-runtime-override\n' if marked else '# administrator\n') + '[Service]\n'
                    override.write_text(text)
                    result = self.run_script('postrm', action)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    removed = marked and action in ('remove', 'purge', '0')
                    self.assertEqual(override.exists(), not removed)
                    if not removed:
                        self.assertEqual(override.read_text(), text)
        override.write_text('# himmelblau-upgrade-runtime-override\n')
        result = self.run_script('postrm', '0', DPKG_ROOT='/alternate')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(override.exists())

    def test_both_hooks_source_the_packaged_service_helpers(self):
        import tomllib
        metadata = tomllib.loads((SCRIPTS.parent / 'Cargo.toml').read_text())['package']['metadata']
        asset = ['service-state.sh', 'usr/lib/himmelblau/service-state.sh', '644']
        self.assertIn(asset, metadata['deb']['assets'])
        self.assertIn({'source': 'service-state.sh', 'dest': '/usr/lib/himmelblau/service-state.sh',
                       'mode': '644'}, metadata['generate-rpm']['assets'])
        for hook in ('postinst', 'posttrans'):
            text = (SCRIPTS / hook).read_text()
            self.assertIn('. /usr/lib/himmelblau/service-state.sh', text)
            self.assertNotIn('restart_preserving_inactive_units() {', text)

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
