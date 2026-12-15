#!/usr/bin/env python3
"""Offline checks of packaging boundaries and source resolution."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock
import zipfile


SCRIPT = Path(__file__).with_name("flatpak.py")
SPEC = importlib.util.spec_from_file_location("workspace_flatpak", SCRIPT)
flatpak = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(flatpak)


class SourceResolutionTests(unittest.TestCase):
    def test_build_toolchain_inputs_are_pinned_for_each_native_architecture(self):
        for arch in ("x86_64", "aarch64"):
            with self.subTest(arch=arch):
                source = flatpak.rust_toolchain_source(arch)
                self.assertEqual(source["version"], "1.99.0")
                self.assertEqual(source["target"], f"{arch}-unknown-linux-gnu")
                self.assertEqual(source["url"],
                                 f"https://static.rust-lang.org/dist/rust-1.99.0-{arch}-unknown-linux-gnu.tar.xz")
                self.assertRegex(source["sha256"], r"^[a-f0-9]{64}$")
        self.assertNotEqual(flatpak.rust_toolchain_source("x86_64")["sha256"],
                            flatpak.rust_toolchain_source("aarch64")["sha256"])

    def test_selects_exact_stable_version_and_architecture(self):
        sums = (
            "a" * 64 + "  linux-x86_64/en-US/firefox-162.0.1.tar.xz\n"
            + "b" * 64 + "  linux-aarch64/en-US/firefox-162.0.1.tar.xz\n"
            + "c" * 64 + "  linux-x86_64/de/firefox-162.0.1.tar.xz\n"
        )
        self.assertEqual(flatpak.firefox_checksum(sums, "162.0.1", "aarch64"),
                         ("linux-aarch64/en-US/firefox-162.0.1.tar.xz", "b" * 64))
        for version in ("latest", "162.0b2", "../162.0", "162.0\n--other"):
            with self.subTest(version=version), self.assertRaises(ValueError):
                flatpak.firefox_checksum(sums, version, "x86_64")
        with self.assertRaises(ValueError):
            flatpak.firefox_checksum(sums, "161.0", "x86_64")

    def test_failed_download_does_not_replace_verified_cache(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "download"
            path.write_bytes(b"previous")
            response = io.BytesIO(b"incorrect")
            response.url = "https://example.org/archive"
            with mock.patch.object(flatpak.urllib.request, "urlopen", return_value=response):
                with self.assertRaisesRegex(ValueError, "Checksum mismatch"):
                    flatpak.download(response.url, path, hashlib.sha256(b"expected").hexdigest())
            self.assertEqual(path.read_bytes(), b"previous")
            self.assertFalse(path.with_suffix(".part").exists())

    def test_verified_download_cache_does_not_access_network(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "download"
            path.write_bytes(b"cached")
            expected = flatpak.sha256(path)
            with mock.patch.object(flatpak.urllib.request, "urlopen") as request:
                self.assertEqual(flatpak.download("https://example.org/archive", path, expected), expected)
                request.assert_not_called()

    def test_source_lock_cannot_override_the_pinned_sso_hash(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary)
            flatpak.write_json(state / "sources.lock.json", {
                "arch": "x86_64", "firefox": {"version": "162.0.1"},
                "sso": {"url": flatpak.SSO_URL, "sha256": "0" * 64},
                "rust_toolchain": flatpak.rust_toolchain_source("x86_64"),
            })

            def download(url, destination, expected=None):
                destination.parent.mkdir(parents=True, exist_ok=True)
                if url.endswith("SHA256SUMS"):
                    destination.write_text("a" * 64 + "  linux-x86_64/en-US/firefox-162.0.1.tar.xz\n")
                    return "unused"
                self.assertEqual(url, flatpak.SSO_URL)
                self.assertEqual(expected, flatpak.SSO_SHA256)
                return expected

            with mock.patch.object(flatpak, "download", side_effect=download), \
                    mock.patch.object(flatpak, "validate_xpi"):
                lock = flatpak.resolve_sources(state, "x86_64", "162.0.1", False)
            self.assertEqual(lock["sso"]["sha256"], flatpak.SSO_SHA256)
            self.assertEqual(lock["rust_toolchain"], flatpak.rust_toolchain_source("x86_64"))

    def test_signed_extension_input_checks_id_and_signature_container(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "extension.xpi"
            for addon_id, signed in (("other@example.com", True), (flatpak.CALLBACK_ID, False),
                                     (flatpak.CALLBACK_ID, True)):
                with zipfile.ZipFile(path, "w") as archive:
                    archive.writestr("manifest.json", json.dumps({
                        "browser_specific_settings": {"gecko": {"id": addon_id}}}))
                    if signed:
                        archive.writestr("META-INF/mozilla.rsa", "placeholder for format test only")
                        archive.writestr("META-INF/mozilla.sf", "placeholder for format test only")
                if addon_id != flatpak.CALLBACK_ID or not signed:
                    with self.assertRaises(ValueError):
                        flatpak.validate_xpi(path, flatpak.CALLBACK_ID)
                else:
                    # This validates packaging shape, not a cryptographic signature.
                    # Signature acceptance remains a real Firefox integration gate.
                    flatpak.validate_xpi(path, flatpak.CALLBACK_ID)


class WorkingTreeTests(unittest.TestCase):
    def test_snapshot_includes_edits_and_new_files_but_not_deleted_or_ignored(self):
        with tempfile.TemporaryDirectory() as temporary:
            source, snapshot = Path(temporary) / "source", Path(temporary) / "snapshot"
            source.mkdir()
            snapshot.mkdir()
            subprocess.run(["git", "init", "-q", source], check=True)
            (source / ".gitignore").write_text("ignored\n")
            (source / "tracked").write_text("original")
            (source / "deleted").write_text("original")
            subprocess.run(["git", "add", "."], cwd=source, check=True)
            (source / "tracked").write_text("edited")
            (source / "deleted").unlink()
            (source / "new").write_text("new file")
            (source / "ignored").write_text("secret")
            (source / "target").mkdir()
            (source / "target" / "output").write_text("generated")
            first = flatpak.snapshot_worktree(source, snapshot)
            self.assertEqual((snapshot / "tracked").read_text(), "edited")
            self.assertEqual((snapshot / "new").read_text(), "new file")
            for path in ("deleted", "ignored", "target", ".git"):
                self.assertFalse((snapshot / path).exists())
            shutil.rmtree(snapshot)
            snapshot.mkdir()
            (source / "tracked").write_text("changed again")
            self.assertNotEqual(first, flatpak.snapshot_worktree(source, snapshot))

    def test_snapshot_rejects_symlink_outside_repository(self):
        with tempfile.TemporaryDirectory() as temporary:
            source, snapshot = Path(temporary) / "source", Path(temporary) / "snapshot"
            source.mkdir()
            snapshot.mkdir()
            subprocess.run(["git", "init", "-q", source], check=True)
            (source / "external").symlink_to("/etc/passwd")
            with self.assertRaisesRegex(ValueError, "escapes"):
                flatpak.snapshot_worktree(source, snapshot)

    def test_writable_sdk_gets_dereferenced_host_dns_without_changing_host_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            host_etc, sdk = root / "host-etc", root / "prefetch-sdk"
            host_etc.mkdir()
            (sdk / "usr/etc").mkdir(parents=True)
            resolver = root / "systemd-resolved.conf"
            resolver.write_text("nameserver 127.0.0.53\n")
            (host_etc / "resolv.conf").symlink_to(resolver)
            (host_etc / "hosts").write_text("127.0.0.1 localhost\n")
            untouched = root / "untouched-host-file"
            untouched.write_text("preserve me")
            (sdk / "usr/etc/resolv.conf").symlink_to(untouched)
            flatpak.prepare_sdk_network(sdk, host_etc)
            copied = sdk / "usr/etc/resolv.conf"
            self.assertFalse(copied.is_symlink())
            self.assertEqual(copied.read_bytes(), resolver.read_bytes())
            self.assertEqual((sdk / "usr/etc/hosts").read_bytes(), (host_etc / "hosts").read_bytes())
            self.assertEqual(untouched.read_text(), "preserve me")
            resolver.write_text("nameserver 192.0.2.53\n")
            flatpak.prepare_sdk_network(sdk, host_etc)
            self.assertEqual(copied.read_bytes(), resolver.read_bytes())

    def test_writable_sdk_missing_host_resolver_fails_without_inventing_dns_servers(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with self.assertRaisesRegex(RuntimeError, "resolv.conf"):
                flatpak.prepare_sdk_network(root / "sdk", root / "missing-etc")

    def test_sdk_vendor_preserves_git_source_mapping_and_runs_offline_build_config(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary)
            source = state / "source"
            source.mkdir()
            (source / "Cargo.lock").write_text("lock for test")
            vendor_config = '''[source.crates-io]
replace-with = "vendored-sources"
[source."git+https://example.org/RSA.git?tag=v1"]
git = "https://example.org/RSA.git"
tag = "v1"
replace-with = "vendored-sources"
[source.vendored-sources]
directory = "/absolute/host/path"
'''
            with mock.patch.object(flatpak, "run", side_effect=["", "", vendor_config]) as run, \
                    mock.patch.object(flatpak, "prepare_sdk_network") as network:
                flatpak.vendor_dependencies(source, state, "x86_64")
            network.assert_called_once_with(state / "prefetch-sdk")
            calls = [list(call.args) for call in run.call_args_list]
            self.assertIn("--writable-sdk", calls[0])
            self.assertIn("--share=network", calls[1])
            self.assertIn("python3", calls[1])
            self.assertIn("--share=network", calls[2])
            self.assertIn("--locked", calls[2])
            self.assertIn("/usr/lib/sdk/rust-stable/bin/cargo", calls[2])
            config = (source / ".cargo/config.toml").read_text()
            self.assertIn('git = "https://example.org/RSA.git"', config)
            self.assertIn('directory = "vendor"', config)
            self.assertNotIn("/absolute/host/path", config)


class ManifestBoundaryTests(unittest.TestCase):
    def manifest(self, callback=None, arch="x86_64"):
        lock = {"firefox": {"url": "https://example.org/firefox.tar.xz", "sha256": "a" * 64},
                "sso": {"url": "https://example.org/sso.xpi", "sha256": "b" * 64},
                "rust_toolchain": flatpak.rust_toolchain_source(arch)}
        return flatpak.render_manifest(flatpak.ROOT, Path("/vendor"), Path("/state"),
                                       lock, "test", callback)

    def test_permissions_allow_wayland_network_but_no_host_integration(self):
        manifest = self.manifest()
        permissions = manifest["finish-args"]
        self.assertIn("--socket=wayland", permissions)
        self.assertIn("--nosocket=x11", permissions)
        self.assertIn("--nosocket=session-bus", permissions)
        self.assertIn("--nosocket=system-bus", permissions)
        for permission in permissions:
            self.assertFalse(permission.startswith(("--filesystem=", "--talk-name=", "--system-talk-name=")))
        self.assertEqual(manifest["build-options"]["env"]["CARGO_NET_OFFLINE"], "true")

    def test_build_installs_selected_binaries_without_tasks_pam_nss_or_systemd(self):
        module = next(module for module in self.manifest()["modules"] if module["name"] == "himmelblau")
        commands = "\n".join(module["build-commands"])
        self.assertIn("cargo build --offline --locked", commands)
        self.assertIn("--features workspace-auth", commands)
        self.assertIn("target/release/broker /app/bin/himmelblau_broker", commands)
        self.assertNotIn("himmelblaud_tasks", commands)
        self.assertNotIn("--all-features", commands)
        self.assertNotIn("--features tpm", commands)
        self.assertNotIn("/pam", commands)
        self.assertNotIn("/nss", commands)
        self.assertNotIn("/systemd", commands)

    def test_build_prioritizes_the_pinned_compiler_over_the_sdk(self):
        options = self.manifest()["build-options"]
        self.assertEqual(options["prepend-path"],
                         flatpak.RUST_TOOLCHAIN_PREFIX + "/bin:/usr/lib/sdk/rust-stable/bin")
        self.assertNotIn("append-path", options)

    def test_toolchain_installs_only_build_components_and_is_removed_at_cleanup(self):
        for arch in ("x86_64", "aarch64"):
            with self.subTest(arch=arch):
                manifest = self.manifest(arch=arch)
                toolchain = manifest["modules"][0]
                source = flatpak.rust_toolchain_source(arch)
                self.assertEqual(toolchain["name"], "rust-toolchain")
                self.assertEqual(toolchain["sources"], [{
                    "type": "archive", "url": source["url"], "sha256": source["sha256"]}])
                self.assertEqual(toolchain["build-commands"], [
                    f"./install.sh --prefix={flatpak.RUST_TOOLCHAIN_PREFIX} "
                    f"--components=rustc,cargo,rust-std-{source['target']} --disable-ldconfig"])
                self.assertEqual(toolchain["cleanup"], ["/lib/himmelblau-build-rust"])
                self.assertTrue(toolchain["build-options"]["no-debuginfo"])

    def test_signed_callback_is_optional_and_not_installed_into_work_profile_by_policy(self):
        ordinary = self.manifest()
        callback = self.manifest(Path("/signed/callback.xpi"))
        self.assertEqual(len(callback["modules"]), len(ordinary["modules"]) + 1)
        self.assertEqual(callback["modules"][-1]["sources"][0]["path"], "/signed/callback.xpi")
        policies = json.loads((flatpak.ROOT / "platform/flatpak/policies.json").read_text())["policies"]
        self.assertNotIn(flatpak.CALLBACK_ID, policies["ExtensionSettings"])
        self.assertTrue(policies["DisableAppUpdate"])
        for key in ("widget.use-xdg-desktop-portal.native-messaging",
                    "widget.use-xdg-desktop-portal.native-messaging-proxy"):
            self.assertEqual(policies["Preferences"][key], {"Value": 0, "Status": "locked"})

    def test_dbus_activation_is_private_and_does_not_delegate_to_systemd(self):
        root = flatpak.ROOT / "platform/flatpak/dbus"
        service = (root / "services/com.microsoft.identity.broker1.service").read_text()
        self.assertIn("Exec=/app/bin/himmelblau_broker", service)
        self.assertIn("--interactive-helper /app/bin/himmelblau-workspace", service)
        self.assertNotIn("SystemdService", service)
        configuration = (root / "session.conf").read_text()
        self.assertNotIn("standard_session_servicedirs", configuration)
        self.assertIn("/app/share/himmelblau-workspace/dbus/services", configuration)


class PublishingTests(unittest.TestCase):
    def test_validates_ssh_destination_and_public_url_without_shell_metacharacters(self):
        settings = {
            "FLATPAK_PUBLISH_SSH_TARGET": "flatpak@updates.example.org",
            "FLATPAK_PUBLISH_PATH": "/srv/www/himmelblau-flatpak",
            "FLATPAK_REPOSITORY_URL": "https://updates.example.org/workspace/",
            "FLATPAK_GPG_KEY_ID": "a" * 40,
        }
        self.assertEqual(flatpak.publishing_destination(settings)[2],
                         "https://updates.example.org/workspace")
        for name, value in (
            ("FLATPAK_PUBLISH_SSH_TARGET", "--option=command"),
            ("FLATPAK_PUBLISH_SSH_TARGET", "flatpak@host;command"),
            ("FLATPAK_PUBLISH_PATH", "/srv/www/../../etc"),
            ("FLATPAK_PUBLISH_PATH", "/srv/$(command)"),
            ("FLATPAK_PUBLISH_PATH", "/"),
            ("FLATPAK_REPOSITORY_URL", "http://updates.example.org"),
            ("FLATPAK_REPOSITORY_URL", "https://user:password@updates.example.org"),
            ("FLATPAK_REPOSITORY_URL", "https://updates.example.org\nOther=1"),
            ("FLATPAK_GPG_KEY_ID", "12345678"),
        ):
            with self.subTest(name=name, value=value), self.assertRaises(ValueError):
                flatpak.publishing_destination({**settings, name: value})


if __name__ == "__main__":
    unittest.main()
