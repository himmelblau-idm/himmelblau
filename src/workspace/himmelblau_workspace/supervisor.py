"""Own only this Flatpak session's children, profiles and runtime directory."""

from __future__ import annotations

import fcntl
import json
import os
from pathlib import Path
import selectors
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlsplit

from .config import Paths, Settings, private_directory, save_configuration
from .profile import install_native_hosts, prepare_profile


class SessionError(RuntimeError):
    pass


def authentication_accepted(result: dict | None, error: str | None = None) -> bool:
    return bool(not error and isinstance(result, dict)
                and result.get("authenticated") is True
                and result.get("authorized") is True
                and result.get("pin_verified") is True)


class SessionLock:
    def __init__(self, path: Path):
        self.file = path.open("a+")
        os.fchmod(self.file.fileno(), 0o600)
        try:
            fcntl.flock(self.file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            self.file.close()
            raise

    def close(self) -> None:
        if not self.file.closed:
            self.file.close()


def valid_browser_url(url: str) -> bool:
    if not isinstance(url, str) or len(url) > 16384 or any(c.isspace() or ord(c) < 32 for c in url):
        return False
    try:
        parsed = urlsplit(url)
        return (parsed.scheme == "https" and bool(parsed.hostname)
                and not parsed.username and not parsed.password
                and (parsed.port is None or 1 <= parsed.port <= 65535))
    except ValueError:
        return False


def callback_matches(uri: str, redirect_uri: str) -> bool:
    if not valid_browser_url(uri) or not valid_browser_url(redirect_uri):
        return False
    try:
        actual, expected = urlsplit(uri), urlsplit(redirect_uri)
        def endpoint(parsed):
            return parsed.scheme, parsed.hostname, parsed.port or 443, parsed.path
        return not actual.fragment and endpoint(actual) == endpoint(expected) and bool(actual.query)
    except ValueError:
        return False


class Supervisor:
    def __init__(self, paths: Paths):
        self.paths = paths
        self.runtime = Path(tempfile.mkdtemp(prefix="himmelblau-workspace-"))
        private_directory(self.runtime)
        self.children: dict[str, subprocess.Popen] = {}
        self.guard = threading.RLock()
        self.stopping = False
        self.bus_address: str | None = None
        self.settings: Settings | None = None
        self.auth_profile = self.runtime / "authentication"
        self.browser_home = self.paths.data / "browser-home"
        self.auth_browser_count = 0

    def environment(self, *, broker: bool = False) -> dict[str, str]:
        environment = dict(os.environ)
        for name in ("DBUS_SESSION_BUS_ADDRESS", "DBUS_STARTER_ADDRESS", "DBUS_STARTER_BUS_TYPE",
                     "NOTIFY_SOCKET", "LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES",
                     "WATCHDOG_PID", "WATCHDOG_USEC", "CREDENTIALS_DIRECTORY",
                     "HIMMELBLAU_HSM_PIN_PATH", "HIMMELBLAU_SKIP_ROOT_CHECK"):
            environment.pop(name, None)
        environment.update({
            "HIMMELBLAU_CONFIG": str(self.paths.effective),
            "HIMMELBLAU_WORKSPACE_MODE": "1",
            "HIMMELBLAU_WORKSPACE_SOCKET": str(self.paths.control_socket),
            "HIMMELBLAU_INTERACTIVE_HELPER": "/app/bin/himmelblau-workspace",
            "DBUS_SYSTEM_BUS_ADDRESS": "unix:path=/nonexistent/himmelblau-workspace-system-bus",
            "MOZ_ENABLE_WAYLAND": "1",
        })
        # An explicit unavailable address prevents libdbus autolaunch from
        # discovering a desktop bus during the initial browser-auth session.
        environment["DBUS_SESSION_BUS_ADDRESS"] = (
            self.bus_address if broker and self.bus_address
            else "unix:path=/nonexistent/himmelblau-workspace-session-bus"
        )
        return environment

    def spawn(self, name: str, command: list[str], *, broker: bool = False, **kwargs) -> subprocess.Popen:
        with self.guard:
            if self.stopping:
                raise SessionError("The workspace is closing.")
            existing = self.children.get(name)
            if existing is not None and existing.poll() is None:
                raise SessionError(f"The workspace already owns a running {name} process.")
            environment = self.environment(broker=broker)
            environment.update(kwargs.pop("environment_extra", {}))
            wrapped = [sys.executable, "-m", "himmelblau_workspace.child", str(os.getpid()), *command]
            process = subprocess.Popen(
                wrapped, env=environment, start_new_session=True,
                stdin=kwargs.pop("stdin", subprocess.DEVNULL),
                stdout=kwargs.pop("stdout", subprocess.DEVNULL),
                stderr=kwargs.pop("stderr", subprocess.DEVNULL), **kwargs,
            )
            self.children[name] = process
            return process

    def start_daemon(self, settings: Settings) -> None:
        self.settings = settings
        save_configuration(settings, self.paths, self.runtime)
        process = self.spawn("daemon", ["/app/bin/himmelblaud", "--config", str(self.paths.effective)])
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if self.stopping:
                raise SessionError("The workspace is closing.")
            if process.poll() is not None:
                raise SessionError("The private Himmelblau daemon stopped during startup.")
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                    connection.settimeout(0.5)
                    connection.connect(str(self.runtime / "resolver.sock"))
                    # A local excluded UID provides a functional protocol probe
                    # without requiring initial Microsoft network discovery.
                    connection.sendall(b'{"NssAccountByUid":0}')
                    reply = connection.recv(4096)
                    if reply and isinstance(json.loads(reply), (dict, str)):
                        return
            except (OSError, ValueError):
                pass
            time.sleep(0.1)
        raise SessionError("The private Himmelblau daemon did not become ready.")

    def start_broker(self) -> None:
        if self.bus_address:
            return
        bus = self.spawn("bus", [
            "/usr/bin/dbus-daemon", "--nofork", "--print-address=1",
            "--config-file=/app/share/himmelblau-workspace/dbus/session.conf",
            f"--address=unix:path={self.runtime / 'bus'}",
        ], stdout=subprocess.PIPE, text=True)
        with selectors.DefaultSelector() as selector:
            selector.register(bus.stdout, selectors.EVENT_READ)
            if not selector.select(timeout=10):
                raise SessionError("The private message bus did not become ready.")
            address = bus.stdout.readline().strip()
        if bus.poll() is not None or not address.startswith("unix:path="):
            raise SessionError("The private message bus could not start.")
        self.bus_address = address
        self.spawn("broker", [
            "/app/bin/himmelblau_broker", "--config", str(self.paths.effective),
            "--interactive-helper", "/app/bin/himmelblau-workspace",
        ], broker=True)
        self.wait_for_broker()

    def wait_for_broker(self) -> None:
        # NameHasOwner does not activate the service. Wait for our explicitly
        # supervised instance before Firefox can trigger D-Bus autoactivation.
        from gi.repository import Gio, GLib
        connection = None
        try:
            connection = Gio.DBusConnection.new_for_address_sync(
                self.bus_address,
                Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION,
                None, None,
            )
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                failure = self.child_failure()
                if failure:
                    raise SessionError(failure)
                result = connection.call_sync(
                    "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                    "NameHasOwner", GLib.Variant("(s)", ("com.microsoft.identity.broker1",)),
                    GLib.VariantType.new("(b)"), Gio.DBusCallFlags.NONE, 1000, None,
                )
                if result.unpack()[0]:
                    return
                time.sleep(0.1)
            raise SessionError("The private identity broker did not become ready.")
        except GLib.Error as error:
            raise SessionError("The private identity broker could not be reached.") from error
        finally:
            if connection is not None:
                try:
                    connection.close_sync(None)
                except GLib.Error:
                    pass

    def start_auth_helper(self, *, force_reauth: bool = False) -> subprocess.Popen:
        if self.settings is None:
            raise SessionError("The workspace account is not configured.")
        arguments = ["/app/bin/himmelblau-workspace-auth", "--config", str(self.paths.effective),
                     "--account", self.settings.account]
        if force_reauth:
            arguments.append("--force-reauth")
        return self.spawn("authentication", arguments, broker=True, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, text=True, bufsize=1)

    def open_auth_browser(self, url: str) -> None:
        if not valid_browser_url(url):
            raise SessionError("Himmelblau supplied an invalid browser sign-in address.")
        self.close_auth_browser()
        install_native_hosts(self.browser_home)
        prepare_profile(self.auth_profile, authentication=True)
        self.auth_browser_count += 1
        self.spawn("authentication-browser", [
            "/app/bin/firefox", "--no-remote", "--new-instance", "--profile", str(self.auth_profile), url,
        ], environment_extra={"HOME": str(self.browser_home)})

    def close_auth_browser(self) -> None:
        self.stop_child("authentication-browser")

    def finish_authentication(self) -> None:
        self.close_auth_browser()
        # The helper reader waits for its process before calling this method.
        shutil.rmtree(self.auth_profile, ignore_errors=True)

    def open_workspace(self) -> None:
        with self.guard:
            existing = self.children.get("firefox")
            if existing is not None and existing.poll() is None:
                return
        prepare_profile(self.paths.profile)
        install_native_hosts(self.browser_home)
        self.start_broker()
        self.spawn("firefox", [
            "/app/bin/firefox", "--no-remote", "--new-instance", "--profile", str(self.paths.profile),
            "about:blank",
        ], broker=True, environment_extra={"HOME": str(self.browser_home)})

    def child_failure(self) -> str | None:
        with self.guard:
            for name in ("daemon", "bus", "broker"):
                child = self.children.get(name)
                if child is not None and child.poll() is not None and not self.stopping:
                    return f"The private {name} service stopped. Close and restart the workspace."
        return None

    def browser_finished(self) -> bool:
        with self.guard:
            browser = self.children.get("firefox")
            return browser is not None and browser.poll() is not None

    def stop_child(self, name: str) -> None:
        with self.guard:
            child = self.children.pop(name, None)
        if child is None:
            return
        if child.poll() is None:
            try:
                os.killpg(child.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                child.wait(timeout=3)
        for stream in (child.stdin, child.stdout, child.stderr):
            if stream is not None:
                stream.close()

    def close(self) -> None:
        with self.guard:
            self.stopping = True
            children = list(reversed(self.children))
        for name in children:
            self.stop_child(name)
        shutil.rmtree(self.runtime, ignore_errors=True)
