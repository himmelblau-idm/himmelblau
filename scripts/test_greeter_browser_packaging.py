#!/usr/bin/env python3
"""Check greeter browser payloads and socket lifecycle without host changes."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[1]
GREETER = ROOT / "src/qr-greeter"


class BrowserPackagingTests(unittest.TestCase):
    def test_deb_and_rpm_ship_browser_runtime(self):
        metadata = tomllib.loads((GREETER / "Cargo.toml").read_text())["package"]["metadata"]
        required = {
            "usr/libexec/himmelblau-greeter-browser",
            "usr/libexec/himmelblau-greeter-dispatch",
            "usr/lib/systemd/system/himmelblau-greeter-browser.socket",
            "usr/lib/systemd/system/himmelblau-greeter-browser@.service",
            "usr/lib/systemd/system/himmelblau-greeter-worker-.service.d/10-browser.conf",
            "usr/lib/sysusers.d/himmelblau-greeter.conf",
            "usr/lib/udev/rules.d/73-himmelblau-greeter-fido.rules",
            "usr/share/himmelblau/greeter-browser/policy.json",
        }
        for kind in ("deb", "generate-rpm"):
            assets = metadata[kind]["assets"]
            destinations = {a[1] if isinstance(a, list) else a["dest"].lstrip("/") for a in assets}
            self.assertTrue(required <= destinations, (kind, required - destinations))
            for asset in assets:
                source = asset[0] if isinstance(asset, list) else asset["source"]
                if not source.startswith("target/"):
                    self.assertTrue((GREETER / source).exists(), source)
        deb_browser = "chromium (>= 1) | google-chrome-stable"
        rpm_browser = "(chromium or chromium-freeworld or google-chrome-stable)"
        self.assertIn(deb_browser, metadata["deb"]["recommends"])
        self.assertNotIn(deb_browser, metadata["deb"]["depends"])
        self.assertIn(rpm_browser, metadata["generate-rpm"]["recommends"])
        self.assertNotIn(rpm_browser, metadata["generate-rpm"]["requires"])

    def test_legacy_browser_payload_is_complete_and_parses(self):
        subprocess.run(["python3", str(GREETER / "scripts/transpile-legacy.py")],
                       cwd=ROOT, check=True, stdout=subprocess.DEVNULL)
        legacy = ROOT / "target/release/qr-greeter-legacy/qr-greeter@himmelblau-idm.org"
        source = GREETER / "src/qr-greeter@himmelblau-idm.org"
        for name in ("browser.js", "extension.js"):
            subprocess.run(["node", "--check", str(legacy / name)], check=True)
            self.assertNotIn("import ", (legacy / name).read_text())
            self.assertNotIn("export ", (legacy / name).read_text())
        self.assertEqual((source / "browser-graphite.png").read_bytes(),
                         (legacy / "browser-graphite.png").read_bytes())
        self.assertIn("Me.imports.browser.showBrowser", (legacy / "extension.js").read_text())

    def run_script(self, name, argument, debian=False, enabled=True):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory)
            commands = fixture / "bin"
            commands.mkdir()
            log = fixture / "calls"
            mock = commands / "mock"
            mock.write_text("#!/usr/bin/python3\nimport json,os,sys\nfrom pathlib import Path\nn=Path(sys.argv[0]).name\nwith open(os.environ['CALL_LOG'],'a') as f: f.write(json.dumps([n,*sys.argv[1:]])+'\\n')\nif n=='getent':sys.exit(1)\nif n=='systemctl' and sys.argv[1:3]==['is-enabled','--quiet']:sys.exit(int(os.environ['DISABLED']))\n")
            mock.chmod(0o755)
            names = ["systemctl", "systemd-sysusers", "udevadm", "getent", "dconf"]
            if debian:
                names += ["deb-systemd-helper", "deb-systemd-invoke"]
            for command in names:
                (commands / command).symlink_to(mock)
            # Model an RPM host without leaking Debian helpers from the runner.
            for command in ("cat", "install", "mkdir", "touch"):
                (commands / command).symlink_to(Path("/usr/bin") / command)
            script = (GREETER / "scripts" / name).read_text()
            for path in ("/run/systemd/system", "/var/lib/himmelblau-qr-greeter", "/usr/share/gdm", "/etc/dconf", "/usr/lib/systemd/system", "/usr/lib/sysusers.d"):
                script = script.replace(path, str(fixture / path.lstrip("/")))
            (fixture / "run/systemd/system").mkdir(parents=True)
            tested = fixture / "script"
            tested.write_text(script)
            subprocess.run(["/bin/sh", str(tested), argument], check=True, stdout=subprocess.DEVNULL,
                           env={**os.environ, "PATH": str(commands), "CALL_LOG": str(log), "DISABLED": str(int(not enabled))})
            return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []

    def test_debian_install_and_remove_honor_package_helpers(self):
        calls = self.run_script("postinst", "configure", debian=True)
        self.assertIn(["deb-systemd-invoke", "start", "himmelblau-greeter-browser.socket"], calls)
        calls = self.run_script("prerm", "remove", debian=True)
        self.assertIn(["deb-systemd-invoke", "stop", "himmelblau-greeter-browser.socket"], calls)
        calls = self.run_script("prerm", "upgrade", debian=True)
        self.assertEqual(calls, [])

    def test_disabled_socket_is_not_started(self):
        for debian in (True, False):
            calls = self.run_script("postinst", "configure" if debian else "2", debian=debian, enabled=False)
            self.assertFalse(any(c[1:2] == ["start"] for c in calls), calls)

    def test_rpm_upgrade_keeps_socket_running_and_removal_stops_it(self):
        self.assertEqual(self.run_script("prerm", "1"), [])
        calls = self.run_script("prerm", "0")
        self.assertIn(["systemctl", "disable", "--now", "himmelblau-greeter-browser.socket"], calls)


if __name__ == "__main__":
    unittest.main()
