# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, you can obtain one at https://mozilla.org/MPL/2.0/.

import os
import re
import sys
from urllib.parse import urlsplit

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("WebKit2", "4.1")
from gi.repository import Gio, GLib, Gtk, WebKit2

# Check logind from inside the invoking user's session before opening a window.
bus = Gio.bus_get_sync(Gio.BusType.SYSTEM, None)


def properties(path, method, parameters):
    return bus.call_sync(
        "org.freedesktop.login1",
        path,
        "org.freedesktop.DBus.Properties",
        method,
        GLib.Variant("(" + "s" * len(parameters) + ")", parameters),
        None,
        Gio.DBusCallFlags.NONE,
        2000,
        None,
    ).unpack()[0]


try:
    session = properties(
        "/org/freedesktop/login1/session/self", "GetAll",
        ("org.freedesktop.login1.Session",),
    )
except GLib.Error:
    # Desktop terminals can run in systemd's user slice outside session.scope.
    _, path = properties(
        "/org/freedesktop/login1/user/self", "Get",
        ("org.freedesktop.login1.User", "Display"),
    )
    session = properties(path, "GetAll", ("org.freedesktop.login1.Session",))

display = os.environ.get("DISPLAY", "")
if (
    session["User"][0] != os.getuid()
    or session["Type"] not in ("wayland", "x11")
    or not session["Active"]
    or session["Remote"]
    or session["LockedHint"]
    or (display and not re.fullmatch(r":[0-9]+(?:\.[0-9]+)?", display))
    or (session["Display"] and display.split(".")[0] != session["Display"])
    or not Gtk.init_check()[0]
):
    sys.exit(1)

auth_url, redirect_uri, timeout = sys.argv[1:]
redirect = urlsplit(redirect_uri)
window = Gtk.Window(title="Microsoft Entra sign-in")
window.set_default_size(800, 700)
window.connect("destroy", lambda *_: Gtk.main_quit())
view = WebKit2.WebView.new_with_context(WebKit2.WebContext.new_ephemeral())
window.add(view)


def capture_redirect(_view, decision, decision_type):
    if decision_type != WebKit2.PolicyDecisionType.NAVIGATION_ACTION:
        return False
    uri = decision.get_navigation_action().get_request().get_uri()
    target = urlsplit(uri)
    if target._replace(query="", fragment="") != redirect:
        return False
    decision.ignore()
    # Send the redirect only over the private stdout pipe to PAM.
    if len(uri) < 8192:
        print(uri, flush=True)
    Gtk.main_quit()
    return True


view.connect("decide-policy", capture_redirect)
GLib.timeout_add_seconds(int(timeout), lambda: Gtk.main_quit())
window.show_all()
view.load_uri(auth_url)
Gtk.main()
