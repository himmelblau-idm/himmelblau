"""GTK presentation for the existing Rust authentication conversation."""

from __future__ import annotations

import json
import threading
from typing import Callable

import gi
gi.require_version("Gtk", "4.0")
from gi.repository import Gio, GLib, Gtk

from . import APP_ID
from .config import ADDITIONAL_OPTIONS, ConfigurationError, Paths, Settings, load_settings, normalize_upn
from .ipc import ControlServer
from .profile import CALLBACK_EXTENSION
from .supervisor import SessionError, Supervisor, authentication_accepted, callback_matches, valid_browser_url


class WorkspaceApplication(Gtk.Application):
    def __init__(self, paths: Paths, supervisor: Supervisor):
        super().__init__(application_id=APP_ID, flags=Gio.ApplicationFlags.NON_UNIQUE)
        self.paths = paths
        self.supervisor = supervisor
        self.window: Gtk.ApplicationWindow | None = None
        self.settings: Settings | None = None
        self.helper = None
        self.auth_lock = threading.RLock()
        self.challenge: dict | None = None
        self.auth_active = False
        self.auth_purpose = "launch"
        self.pending_request: tuple[threading.Event, dict] | None = None
        self.opened_urls: set[str] = set()
        self.message_history: list[str] = []
        self.closing = False
        self.control = ControlServer(paths.control_socket, self.dispatch)
        self.connect("activate", self.on_activate)

    def on_activate(self, _application) -> None:
        if self.window is not None:
            self.window.present()
            return
        self.window = Gtk.ApplicationWindow(application=self, title="Himmelblau Workspace")
        self.window.set_default_size(620, 530)
        self.window.connect("close-request", self.on_close)
        self.layout = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        for side in ("top", "bottom", "start", "end"):
            getattr(self.layout, f"set_margin_{side}")(24)
        self.window.set_child(self.layout)
        self.heading = Gtk.Label(label="Himmelblau Workspace", xalign=0)
        self.heading.add_css_class("title-1")
        self.layout.append(self.heading)
        self.status = Gtk.Label(label="A separate work browser with your Entra account.", xalign=0, wrap=True)
        self.layout.append(self.status)
        self.body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        self.layout.append(self.body)
        self.messages = Gtk.Label(xalign=0, wrap=True, selectable=True)
        message_scroll = Gtk.ScrolledWindow()
        message_scroll.set_min_content_height(90)
        message_scroll.set_max_content_height(180)
        message_scroll.set_propagate_natural_height(True)
        message_scroll.set_child(self.messages)
        self.layout.append(message_scroll)
        self.actions = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.layout.append(self.actions)
        self.control.start()
        try:
            self.settings = load_settings(self.paths)
        except ConfigurationError as error:
            self.status.set_text(str(error))
            self.show_setup()
        else:
            if self.settings is None:
                self.show_setup()
            else:
                self.status.set_text(f"Unlock {self.settings.account}")
                GLib.idle_add(self.begin_session)
        self.window.present()
        GLib.timeout_add(500, self.monitor)

    @staticmethod
    def clear(box: Gtk.Box) -> None:
        child = box.get_first_child()
        while child is not None:
            following = child.get_next_sibling()
            box.remove(child)
            child = following

    def button(self, text: str, action: Callable) -> Gtk.Button:
        button = Gtk.Button(label=text)
        button.connect("clicked", action)
        return button

    def show_setup(self) -> None:
        self.clear(self.body)
        self.clear(self.actions)
        self.body.append(Gtk.Label(label="Work account", xalign=0))
        account = Gtk.Entry(placeholder_text="name@example.com")
        if self.settings:
            account.set_text(self.settings.account)
            account.set_editable(False)
        self.body.append(account)
        advanced = Gtk.Expander(label="Advanced")
        options = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        advanced.set_child(options)
        options.append(Gtk.Label(label="Entra device identity", xalign=0))
        join = Gtk.DropDown.new_from_strings(["Register this work browser", "Join this work browser"])
        join.set_selected(1 if self.settings and self.settings.join_type == "join" else 0)
        options.append(join)
        options.append(Gtk.Label(label="Request timeout (seconds)", xalign=0))
        timeout = Gtk.SpinButton.new_with_range(1, 600, 1)
        timeout.set_value(self.settings.request_timeout if self.settings else 30)
        options.append(timeout)
        options.append(Gtk.Label(label="Minimum Hello PIN length", xalign=0))
        pin_length = Gtk.SpinButton.new_with_range(6, 64, 1)
        pin_length.set_value(self.settings.hello_pin_min_length if self.settings else 6)
        options.append(pin_length)
        options.append(Gtk.Label(label="Additional Himmelblau options ([global] only)", xalign=0))
        editor = Gtk.TextView(monospace=True)
        editor.set_size_request(-1, 110)
        if self.settings:
            editor.get_buffer().set_text(self.settings.additional)
        scroll = Gtk.ScrolledWindow()
        scroll.set_child(editor)
        options.append(scroll)
        options.append(Gtk.Label(
            label="Text options override ordinary form values. Account restrictions, private paths, "
                  "and unavailable host-management features are reserved. Intune is not included.",
            xalign=0, wrap=True))
        options.append(Gtk.Label(
            label="Supported options: " + ", ".join(sorted(ADDITIONAL_OPTIONS)) + ". "
                  "intune_auth_resource selects the authentication audience; management remains disabled.",
            xalign=0, wrap=True))
        self.body.append(advanced)

        def configure(_button) -> None:
            buffer = editor.get_buffer()
            try:
                self.settings = Settings(
                    account.get_text(), "join" if join.get_selected() else "register",
                    timeout.get_value_as_int(), pin_length.get_value_as_int(),
                    buffer.get_text(buffer.get_start_iter(), buffer.get_end_iter(), False),
                ).validate()
            except (ConfigurationError, ValueError) as error:
                self.messages.set_text(str(error))
                return
            self.begin_session()

        self.actions.append(self.button("Continue", configure))
        self.actions.append(self.button("Cancel", lambda _button: self.quit()))

    def begin_session(self) -> bool:
        if self.settings is None or self.closing:
            return False
        self.clear(self.body)
        self.clear(self.actions)
        self.messages.set_text("")
        self.status.set_text("Starting the private authentication service…")

        def start() -> None:
            try:
                self.supervisor.start_daemon(self.settings)
            except (OSError, SessionError, ConfigurationError) as error:
                GLib.idle_add(self.fatal, str(error))
                return
            GLib.idle_add(self.begin_authentication)

        threading.Thread(target=start, daemon=True, name="workspace-startup").start()
        return False

    def begin_authentication(self, purpose: str = "launch", force_reauth: bool = False) -> bool:
        if self.auth_active or self.closing:
            return False
        self.auth_active = True
        self.auth_purpose = purpose
        self.opened_urls.clear()
        self.message_history.clear()
        self.clear(self.body)
        self.clear(self.actions)
        self.messages.set_text("")
        self.status.set_text(f"Sign in to {self.settings.account}")
        self.actions.append(self.button("Cancel", lambda _button: self.cancel_authentication()))
        try:
            with self.auth_lock:
                self.helper = self.supervisor.start_auth_helper(force_reauth=force_reauth)
        except (OSError, SessionError) as error:
            self.auth_active = False
            self.fatal(str(error))
            return False
        helper = self.helper

        def read() -> None:
            result = None
            error = None
            try:
                while True:
                    line = helper.stdout.readline(65537)
                    if not line:
                        break
                    if len(line) > 65536 or not line.endswith("\n"):
                        raise ValueError("Invalid authentication response.")
                    event = json.loads(line)
                    if not isinstance(event, dict):
                        raise ValueError("Invalid authentication response.")
                    if event.get("type") == "complete":
                        result = event
                    else:
                        GLib.idle_add(self.auth_event, event)
                exit_code = helper.wait()
                if exit_code != 0:
                    error = "Authentication was cancelled or did not succeed."
            except (OSError, ValueError):
                error = "The authentication conversation ended unexpectedly."
            GLib.idle_add(self.auth_finished, result, error)

        threading.Thread(target=read, daemon=True, name="workspace-authentication").start()
        return False

    def reply(self, message: dict) -> bool:
        with self.auth_lock:
            if self.helper is None or self.helper.poll() is not None:
                return False
            try:
                self.helper.stdin.write(json.dumps(message) + "\n")
                self.helper.stdin.flush()
                return True
            except (OSError, ValueError):
                return False

    def auth_event(self, event: dict) -> bool:
        if not self.auth_active or self.closing:
            return False
        kind = event.get("type")
        if kind == "message":
            text = str(event.get("text", ""))[:4000]
            if text and text not in self.message_history:
                self.message_history.append(text)
                self.message_history = self.message_history[-6:]
            # Keep the device code visible while later poll messages arrive.
            # This history is memory-only and is cleared when the flow ends.
            self.messages.set_text("\n\n".join(self.message_history)[-12000:])
        elif kind == "prompt":
            self.clear(self.body)
            self.body.append(Gtk.Label(label=str(event.get("prompt", ""))[:4000], xalign=0, wrap=True))
            entry = Gtk.PasswordEntry(show_peek_icon=True) if event.get("secret") else Gtk.Entry()
            self.body.append(entry)
            submitted = False

            def answer(_widget) -> None:
                nonlocal submitted
                if submitted:
                    return
                submitted = True
                value = entry.get_text()
                entry.set_text("")
                entry.set_sensitive(False)
                self.reply({"value": value})
                submit.set_sensitive(False)

            entry.connect("activate", answer)
            submit = self.button("Continue", answer)
            self.body.append(submit)
            entry.grab_focus()
            self.window.present()
        elif kind == "browser":
            # Each challenge may fall back to a fresh device code at the same
            # verification URL used by an earlier MFA/enrollment attempt.
            self.opened_urls.clear()
            authorize_url, redirect_uri = event.get("authorize_url"), event.get("redirect_uri")
            if not valid_browser_url(authorize_url) or not valid_browser_url(redirect_uri):
                self.messages.set_text("The authentication service supplied an invalid browser request.")
                self.reply({"cancel": True})
            elif not CALLBACK_EXTENSION.is_file():
                self.status.set_text("Browser sign-in will use a device code.")
                self.messages.set_text(
                    "This test build does not include the signed Firefox callback extension. "
                    "Use the code shown next in the bundled sign-in browser.")
                self.reply({"unavailable": True})
            else:
                with self.auth_lock:
                    self.challenge = {"authorize_url": authorize_url, "redirect_uri": redirect_uri}
                self.open_auth_url(authorize_url)
        elif kind == "browser_url":
            self.open_auth_url(event.get("url"))
        return False

    def open_auth_url(self, url: str) -> None:
        if not valid_browser_url(url):
            self.messages.set_text("The authentication service supplied an invalid sign-in address.")
            self.reply({"cancel": True})
            return
        if url in self.opened_urls:
            return
        self.opened_urls.add(url)
        try:
            self.supervisor.open_auth_browser(url)
            self.status.set_text("Complete sign-in in the bundled Firefox window.")
        except (OSError, SessionError) as error:
            self.messages.set_text(str(error))
            self.reply({"cancel": True})

    def auth_finished(self, result: dict | None, error: str | None) -> bool:
        with self.auth_lock:
            self.challenge = None
            self.helper = None
        self.auth_active = False
        self.message_history.clear()
        self.supervisor.stop_child("authentication")
        self.supervisor.finish_authentication()
        accepted = authentication_accepted(result, error)
        pending = self.pending_request
        self.pending_request = None
        if pending is not None:
            done, response = pending
            response.update({"ok": accepted})
            if not accepted:
                response["error"] = "Authentication and PIN verification were not completed."
            done.set()
        if self.closing or self.supervisor.stopping:
            return False
        self.clear(self.body)
        self.clear(self.actions)
        if not accepted:
            self.status.set_text("The workspace is locked." if self.auth_purpose == "launch"
                                 else "Sign-in did not complete.")
            self.messages.set_text(error or "Authentication, account authorization and PIN verification are all required.")
            self.actions.append(self.button("Try again", lambda _button: self.begin_authentication()))
            self.actions.append(self.button("Close workspace", lambda _button: self.quit()))
            return False
        self.status.set_text("Opening your work browser…")
        self.messages.set_text("")

        def launch() -> None:
            try:
                self.supervisor.open_workspace()
            except (OSError, SessionError) as launch_error:
                GLib.idle_add(self.fatal, str(launch_error))
                return
            GLib.idle_add(self.show_running)

        threading.Thread(target=launch, daemon=True, name="workspace-browser").start()
        return False

    def show_running(self) -> bool:
        if self.closing:
            return False
        self.status.set_text(f"Work browser running for {self.settings.account}")
        self.messages.set_text("Close the browser or this window to stop the private workspace services.")
        self.clear(self.actions)
        self.actions.append(self.button("Sign in again", lambda _button: self.begin_authentication("reauth", True)))
        self.actions.append(self.button("Close workspace", lambda _button: self.quit()))
        return False

    def cancel_authentication(self) -> None:
        self.reply({"cancel": True})
        self.supervisor.close_auth_browser()
        self.status.set_text("Cancelling authentication…")
        # A browser/device-code poll can be waiting for the next server response.
        # Closing the helper ends that private conversation without launching.
        self.supervisor.stop_child("authentication")

    def dispatch(self, message: dict) -> dict:
        operation = message.get("operation")
        if operation == "challenge":
            with self.auth_lock:
                if self.challenge and self.auth_active:
                    return {"ok": True, **self.challenge}
            return {"ok": False, "error": "No browser authentication is active."}
        if operation == "callback":
            with self.auth_lock:
                callback = message.get("callback")
                if not self.challenge or not self.auth_active or not callback_matches(
                        callback, self.challenge["redirect_uri"]):
                    return {"ok": False, "error": "No matching browser authentication is active."}
                if not self.reply({"callback": callback}):
                    return {"ok": False, "error": "The authentication request has ended."}
                self.challenge = None
                return {"ok": True}
        if operation == "activate":
            GLib.idle_add(self.present_window)
            return {"ok": True}
        if operation == "authenticate":
            try:
                account = normalize_upn(message.get("account", ""))
            except (ConfigurationError, AttributeError):
                return {"ok": False, "error": "Invalid workspace account."}
            if self.settings is None or account != self.settings.account:
                return {"ok": False, "error": "This is not the configured workspace account."}
            done, response = threading.Event(), {}

            def authenticate() -> bool:
                if self.auth_active or self.closing or self.pending_request:
                    response.update({"ok": False, "error": "Another authentication request is active."})
                    done.set()
                else:
                    self.pending_request = (done, response)
                    self.present_window()
                    self.begin_authentication("broker")
                return False

            GLib.idle_add(authenticate)
            if not done.wait(timeout=600):
                return {"ok": False, "error": "The authentication request timed out."}
            return response
        return {"ok": False, "error": "Unknown workspace operation."}

    def present_window(self) -> bool:
        if self.window:
            self.window.present()
        return False

    def monitor(self) -> bool:
        if self.closing:
            return False
        failure = self.supervisor.child_failure()
        if failure:
            self.fatal(failure)
            return False
        if self.supervisor.browser_finished():
            self.quit()
            return False
        browser = self.supervisor.children.get("authentication-browser")
        if self.auth_active and browser is not None and browser.poll() is not None:
            self.cancel_authentication()
        return True

    def fatal(self, message: str) -> bool:
        if self.closing:
            return False
        self.status.set_text("The workspace could not continue.")
        self.messages.set_text(message)
        self.clear(self.body)
        self.clear(self.actions)
        self.actions.append(self.button("Close", lambda _button: self.quit()))
        self.supervisor.close()
        return False

    def on_close(self, _window) -> bool:
        self.quit()
        return False

    def cleanup(self) -> None:
        self.closing = True
        if self.pending_request:
            done, response = self.pending_request
            response.update({"ok": False, "error": "The workspace is closing."})
            done.set()
        self.control.close()
        self.supervisor.close()

