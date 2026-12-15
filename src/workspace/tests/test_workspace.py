"""Hermetic checks for the workspace boundary and process ownership contract."""

from __future__ import annotations

import configparser
import json
import os
from pathlib import Path
import signal
import tempfile
import unittest
from unittest.mock import Mock, patch

from himmelblau_workspace.config import (
    ConfigurationError, ENFORCED_OPTIONS, Paths, Settings, load_settings,
    normalize_upn, parse_additional, render_configuration, save_configuration,
)
from himmelblau_workspace import child
from himmelblau_workspace.ipc import ControlServer, request
from himmelblau_workspace.profile import prepare_profile
from himmelblau_workspace.supervisor import (
    SessionLock, Supervisor, authentication_accepted, callback_matches,
)


class WorkspaceTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="workspace-test-")
        self.root = Path(self.temporary.name)
        self.paths = Paths(self.root / "config", self.root / "data", self.root / "cache", self.root / "run")
        self.paths.prepare()
        self.runtime = self.root / "private"
        self.runtime.mkdir(mode=0o700)

    def tearDown(self):
        self.temporary.cleanup()


class ConfigurationTests(WorkspaceTest):
    def test_upn_derives_only_normalized_selected_domain_and_user(self):
        settings = Settings(" David@Example.com ")
        parser = configparser.ConfigParser(interpolation=None)
        parser.read_string(render_configuration(settings, self.paths, self.runtime))
        self.assertEqual(parser["global"]["domain"], "example.com")
        self.assertEqual(parser["global"]["pam_allow_groups"], "david@example.com")
        self.assertEqual(parser.sections(), ["global"])

    def test_invalid_account_never_becomes_ini_or_user_map_text(self):
        for value in ("", "user", "@example.com", "user@", "a@b@c", "a@b..com",
                      "a:b@example.com", "a@example.com\n[other]", "a @example.com"):
            with self.subTest(value=value):
                with self.assertRaises(ConfigurationError):
                    normalize_upn(value)

    def test_raw_configuration_cannot_widen_allowlist_in_any_section(self):
        for text in ("pam_allow_groups = other@example.com", "[example.com]\npam_allow_groups = other@example.com",
                     "[DEFAULT]\npam_allow_groups = other@example.com", "[GLOBAL]\ndebug = true"):
            with self.subTest(text=text):
                with self.assertRaises(ConfigurationError):
                    parse_additional(text)

    def test_reserved_paths_provider_and_tasks_are_rejected(self):
        for key, value in {"socket_path": "/tmp/other", "db_path": "/tmp/other",
                           "apply_policy": "true", "domain": "other.example", "hsm_type": "tpm",
                           "enable_hello": "false", "logon_script": "/app/run-me",
                           "name_mapping_script": "/app/run-me", "oidc_issuer_url": "https://example.com"}.items():
            with self.subTest(key=key):
                with self.assertRaises(ConfigurationError):
                    parse_additional(f"{key} = {value}")

    def test_duplicate_and_multiline_keys_fail_before_daemon_start(self):
        for text in ("debug=true\ndebug=false", "request_timeout=10\n 20", "[global]\ndebug=true\n[global]\ndebug=false"):
            with self.subTest(text=text):
                with self.assertRaises(ConfigurationError):
                    parse_additional(text)

    def test_additional_supported_options_override_form_values(self):
        parser = configparser.ConfigParser(interpolation=None)
        settings = Settings("david@example.com", request_timeout=30, additional="request_timeout=45\ndebug=true")
        parser.read_string(render_configuration(settings, self.paths, self.runtime))
        self.assertEqual(parser["global"]["request_timeout"], "45")
        self.assertEqual(parser["global"]["debug"], "true")
        for key, value in ENFORCED_OPTIONS.items():
            self.assertEqual(parser["global"][key], value)

    def test_authentication_audience_does_not_enable_intune_management(self):
        parser = configparser.ConfigParser(interpolation=None)
        settings = Settings("david@example.com", additional="intune_auth_resource=true")
        parser.read_string(render_configuration(settings, self.paths, self.runtime))
        self.assertEqual(parser["global"]["intune_auth_resource"], "true")
        self.assertEqual(parser["global"]["apply_policy"], "false")

    def test_settings_and_mapping_persist_privately(self):
        settings = Settings("david@example.com")
        with patch("himmelblau_workspace.config.pwd.getpwuid", return_value=Mock(pw_name="local-user")):
            save_configuration(settings, self.paths, self.runtime)
        self.assertEqual(self.paths.user_map.read_text(), "local-user:david@example.com\n")
        self.assertEqual(load_settings(self.paths), settings)
        for path in (self.paths.user_map, self.paths.effective, self.paths.settings):
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.paths.data.stat().st_mode & 0o777, 0o700)


class AuthenticationGateTests(unittest.TestCase):
    def test_only_explicit_auth_account_and_pin_success_unlock(self):
        success = {"authenticated": True, "authorized": True, "pin_verified": True}
        self.assertTrue(authentication_accepted(success))
        for key in success:
            for value in (False, None, 1, "true"):
                with self.subTest(key=key, value=value):
                    self.assertFalse(authentication_accepted({**success, key: value}))
        self.assertFalse(authentication_accepted(success, "helper failed"))
        self.assertFalse(authentication_accepted(None))

    def test_callback_is_bound_to_active_exact_https_endpoint(self):
        endpoint = "https://login.microsoftonline.com/applebroker/msauth"
        self.assertTrue(callback_matches(endpoint + "?code=example&state=example", endpoint))
        for value in (
            "http://login.microsoftonline.com/applebroker/msauth?code=example",
            "https://other.example/applebroker/msauth?code=example",
            "https://login.microsoftonline.com/other?code=example",
            endpoint + "?code=example#fragment",
            "https://user@login.microsoftonline.com/applebroker/msauth?code=example",
            "https://login.microsoftonline.com:444/applebroker/msauth?code=example",
            endpoint, None, 42,
        ):
            with self.subTest(value=value):
                self.assertFalse(callback_matches(value, endpoint))


class ProcessTests(WorkspaceTest):
    def test_child_does_not_execute_after_parent_disappears(self):
        libc = Mock()
        libc.prctl.return_value = 0
        with patch("sys.argv", ["child", "123", "/app/bin/himmelblaud"]), \
                patch.object(child.os, "getppid", side_effect=[123, 1]), \
                patch.object(child.ctypes, "CDLL", return_value=libc), \
                patch.object(child.os, "execvpe") as execute:
            self.assertEqual(child.main(), 1)
            execute.assert_not_called()

    def test_child_requires_parent_death_signal_support(self):
        libc = Mock()
        libc.prctl.return_value = -1
        with patch("sys.argv", ["child", "123", "/app/bin/himmelblaud"]), \
                patch.object(child.os, "getppid", return_value=123), \
                patch.object(child.ctypes, "CDLL", return_value=libc), \
                patch.object(child.os, "execvpe") as execute:
            self.assertEqual(child.main(), 1)
            execute.assert_not_called()

    def test_session_lock_prevents_second_database_owner(self):
        first = SessionLock(self.paths.data / "session.lock")
        try:
            with self.assertRaises(BlockingIOError):
                SessionLock(self.paths.data / "session.lock")
        finally:
            first.close()
        second = SessionLock(self.paths.data / "session.lock")
        second.close()

    def test_private_children_do_not_inherit_host_bus_or_systemd_credentials(self):
        supervisor = Supervisor(self.paths)
        try:
            with patch.dict(os.environ, {"DBUS_SESSION_BUS_ADDRESS": "unix:path=/host/bus",
                                         "NOTIFY_SOCKET": "/host/notify", "LISTEN_FDS": "3",
                                         "CREDENTIALS_DIRECTORY": "/host/credentials"}):
                environment = supervisor.environment()
            self.assertNotIn("/host/", "\n".join(environment.get(key, "") for key in (
                "DBUS_SESSION_BUS_ADDRESS", "NOTIFY_SOCKET", "CREDENTIALS_DIRECTORY")))
            self.assertNotIn("LISTEN_FDS", environment)
            self.assertEqual(environment["HIMMELBLAU_WORKSPACE_MODE"], "1")
            supervisor.bus_address = "unix:path=/tmp/private-workspace/bus"
            self.assertEqual(supervisor.environment(broker=True)["DBUS_SESSION_BUS_ADDRESS"], supervisor.bus_address)
        finally:
            supervisor.close()

    def test_shutdown_targets_owned_process_groups_and_preserves_data(self):
        supervisor = Supervisor(self.paths)
        persistent = self.paths.data / "identity.db"
        persistent.write_text("persistent test state")
        child = Mock(pid=43210, stdin=None, stdout=None, stderr=None)
        child.poll.return_value = None
        child.wait.return_value = 0
        supervisor.children["daemon"] = child
        runtime = supervisor.runtime
        with patch("himmelblau_workspace.supervisor.os.killpg") as kill:
            supervisor.close()
        kill.assert_called_once_with(43210, signal.SIGTERM)
        self.assertFalse(runtime.exists())
        self.assertTrue(persistent.exists())
        self.assertFalse(supervisor.children)

    def test_private_control_round_trip(self):
        server = ControlServer(self.paths.control_socket, lambda message: {"ok": message.get("operation") == "activate"})
        try:
            server.start()
        except PermissionError:
            self.skipTest("This build environment does not permit AF_UNIX sockets.")
        try:
            self.assertEqual(request(self.paths.control_socket, {"operation": "activate"}, timeout=2), {"ok": True})
            self.assertEqual(self.paths.control_socket.stat().st_mode & 0o777, 0o600)
        finally:
            server.close()
        self.assertFalse(self.paths.control_socket.exists())


class ProfileTests(WorkspaceTest):
    def test_theme_is_seeded_once_and_user_profile_changes_survive(self):
        profile = self.paths.profile
        prepare_profile(profile)
        self.assertIn("firefox-alpenglow@mozilla.org", (profile / "prefs.js").read_text())
        self.assertFalse((profile / "user.js").exists())
        (profile / "prefs.js").write_text("user-selected theme")
        prepare_profile(profile)
        self.assertEqual((profile / "prefs.js").read_text(), "user-selected theme")


if __name__ == "__main__":
    unittest.main()
