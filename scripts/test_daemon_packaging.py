#!/usr/bin/env python3
"""Exercise daemon maintainer-script configuration and upgrade ordering in isolation."""

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import shutil
import sys
import tempfile
import unittest

MODULE_PATH = Path(__file__).with_name("gen_rpm_spec.py")
SPEC = importlib.util.spec_from_file_location("gen_rpm_spec", MODULE_PATH)
gen_rpm_spec = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gen_rpm_spec)
try:
    import tomllib
except ImportError:
    import tomli as tomllib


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
    sys.exit(1)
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
        for command in ("awk", "grep", "md5sum", "mv", "rm", "install"):
            (self.bin / command).symlink_to(Path("/usr/bin") / command)
        self.env = dict(
            os.environ,
            PATH=str(self.bin),
            FIXTURE=str(self.root),
            # configure_kerberos uses ${DPKG_ROOT:-}. Set it for every script
            # so an RPM-style invocation cannot write the host /etc/krb5.conf.
            DPKG_ROOT=str(self.root),
        )

    def run_script(self, name, argument, **environment):
        text = (SCRIPTS / name).read_text()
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

    def enable_debian(self):
        for command in ("deb-systemd-helper", "deb-systemd-invoke"):
            path = self.bin / command
            path.write_text("#!/usr/bin/python3\n" + MOCK)
            path.chmod(0o755)
        # Isolate all Debian configuration writes and skip live service actions.
        self.env["DPKG_ROOT"] = str(self.root)
        return self.root / "etc/krb5.conf"

    def test_debian_repairs_existing_profile_once(self):
        profile = self.enable_debian()
        before = "[libdefaults]\n    default_realm = EXAMPLE.COM\n# includedir /etc/krb5.conf.d\n"
        profile.write_text(before)
        for _ in range(2):
            result = self.run_script("postinst", "configure")
            self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(profile.read_text(), before + "\nincludedir /etc/krb5.conf.d\n")
        self.assertTrue((self.root / "etc/krb5.conf.d").is_dir())

    def test_debian_preserves_active_include_variants(self):
        profile = self.enable_debian()
        for directive in (
            "includedir /etc/krb5.conf.d",
            "includedir\t/etc/krb5.conf.d/",
        ):
            with self.subTest(directive=directive):
                before = directive + "\n[libdefaults]\n    default_realm = EXAMPLE.COM\n"
                profile.write_text(before)
                result = self.run_script("postinst", "configure")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(profile.read_text(), before)

    def test_debian_repairs_indented_include(self):
        profile = self.enable_debian()
        before = "  includedir /etc/krb5.conf.d\n"
        profile.write_text(before)
        result = self.run_script("postinst", "configure")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(profile.read_text(), before + "\nincludedir /etc/krb5.conf.d\n")

    def test_debian_does_not_accept_invalid_include_suffixes(self):
        profile = self.enable_debian()
        for suffix in ("   ", "\t", "  # local settings", " ; local settings"):
            with self.subTest(suffix=suffix):
                before = "includedir /etc/krb5.conf.d/" + suffix + "\n"
                profile.write_text(before)
                for _ in range(2):
                    result = self.run_script("postinst", "configure")
                    self.assertEqual(result.returncode, 0, result.stderr)
                # Preserve administrator content, even when malformed; adding
                # an include does not repair the pre-existing invalid line.
                self.assertEqual(profile.read_text(), before + "\nincludedir /etc/krb5.conf.d\n")

    def test_keyring_default_is_packaged_for_debian_and_rpm(self):
        manifest = SCRIPTS.parent / "Cargo.toml"
        metadata = tomllib.loads(manifest.read_text())["package"]["metadata"]
        snippet = "etc/krb5.conf.d/00-himmelblau-cache.conf"
        assets = [asset for asset in metadata["deb"]["assets"] if asset[1] == snippet]
        self.assertEqual(len(assets), 1)
        self.assertTrue((manifest.parent / assets[0][0]).is_file())
        self.assertIn("krb5-config", metadata["deb"]["depends"])
        rpm_asset = next(asset for asset in metadata["generate-rpm"]["assets"]
                         if asset["dest"].lstrip("/") == snippet)
        self.assertEqual((manifest.parent / rpm_asset["source"]).resolve(),
                         (manifest.parent / assets[0][0]).resolve())
        self.assertEqual(rpm_asset["config"], "noreplace")
        self.assertIn("%config(noreplace)", gen_rpm_spec.file_line(rpm_asset, {}))
        self.assertIn("00-himmelblau-cache.conf", gen_rpm_spec.install_line(rpm_asset, {}))

    def test_kerberos_include_is_not_removed_on_purge(self):
        postinst = (SCRIPTS / "postinst").read_text()
        self.assertIn("Do not delete it on purge", postinst)
        postrm = (SCRIPTS / "postrm").read_text()
        self.assertNotIn("krb5.conf", postrm)

    def test_configure_kerberos_failures_do_not_abort_postinst(self):
        profile = self.root / "etc/krb5.conf"
        install = self.bin / "install"
        install.unlink()
        install.write_text("#!/bin/sh\nexit 1\n")
        install.chmod(0o755)
        result = self.run_script("postinst", "2")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("could not create", result.stderr)
        self.assertFalse(profile.exists())
        self.assertTrue(any(call[:2] == ["systemctl", "restart"] for call in self.calls()))

        install.unlink()
        install.symlink_to("/usr/bin/install")
        (self.root / "calls").unlink(missing_ok=True)
        profile.mkdir()
        result = self.run_script("postinst", "configure")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("could not update", result.stderr)
        self.assertTrue(profile.is_dir())
        # Appending to a directory fails. The script still reaches service setup.
        self.assertTrue(any(call[:2] == ["systemctl", "daemon-reload"] for call in self.calls()))

    def test_debian_creates_missing_profile(self):
        profile = self.enable_debian()
        result = self.run_script("postinst", "configure")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(profile.read_text(), "\nincludedir /etc/krb5.conf.d\n")
        self.assertEqual(profile.stat().st_mode & 0o777, 0o644)

    def test_debian_preserves_symlinked_profile(self):
        profile = self.enable_debian()
        target = self.root / "custom-krb5.conf"
        target.write_text("[libdefaults]\n    default_realm = EXAMPLE.COM\n")
        resolver = shutil.which("dpkg-realpath")
        if resolver is None:
            self.skipTest("dpkg-realpath is unavailable")
        (self.bin / "dpkg-realpath").symlink_to(resolver)
        profile.symlink_to("/custom-krb5.conf")
        result = self.run_script("postinst", "configure")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(profile.is_symlink())
        self.assertIn("includedir /etc/krb5.conf.d\n", target.read_text())

    def test_debian_configure_continues_when_kerberos_setup_fails(self):
        profile = self.enable_debian()
        install = self.bin / "install"
        install.unlink()
        install.write_text("#!/bin/sh\nexit 1\n")
        install.chmod(0o755)
        result = self.run_script("postinst", "configure")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("could not create", result.stderr)
        self.assertFalse(profile.exists())
        self.assertIn(
            ["deb-systemd-helper", "unmask", "himmelblaud.service", "himmelblaud-tasks.service", "himmelblau-hsm-pin-init.service"],
            self.calls(),
        )

    def test_debian_abort_does_not_change_kerberos_configuration(self):
        profile = self.enable_debian()
        result = self.run_script("postinst", "abort-upgrade")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(profile.exists())
        self.assertFalse((self.root / "etc/krb5.conf.d").exists())

    def test_rpm_creates_missing_kerberos_profile_once(self):
        profile = self.root / "etc/krb5.conf"
        for argument in ("1", "2"):
            result = self.run_script("postinst", argument)
            self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(profile.read_text(), "\nincludedir /etc/krb5.conf.d\n")
        self.assertEqual(profile.stat().st_mode & 0o777, 0o644)

    def test_rpm_preserves_existing_kerberos_settings(self):
        profile = self.root / "etc/krb5.conf"
        before = "[libdefaults]\n    default_realm = EXAMPLE.COM\n"
        profile.write_text(before)
        for _ in range(2):
            result = self.run_script("postinst", "2")
            self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(profile.read_text(), before + "\nincludedir /etc/krb5.conf.d\n")
        before = "includedir /etc/krb5.conf.d/\n" + before
        profile.write_text(before)
        result = self.run_script("postinst", "2")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(profile.read_text(), before)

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
        self.marker.touch()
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
        self.marker.touch()
        result = self.run_script("posttrans", "1", SERVICE_DISABLED="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.marker.exists())
        self.assertNotIn("start", [arg for call in self.calls() for arg in call])

    def test_posttrans_recovers_main_without_starting_disabled_tasks(self):
        self.marker.touch()
        result = self.run_script("posttrans", "1", TASKS_DISABLED="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        starts = [call for call in self.calls() if call[:2] == ["systemctl", "start"]]
        self.assertEqual(starts, [["systemctl", "start", "himmelblaud.service"]])

    def test_upgrade_with_restored_config_restarts_enabled_service(self):
        self.marker.touch()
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
        self.marker.touch()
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
