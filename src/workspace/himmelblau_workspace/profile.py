"""Create dedicated Firefox profiles without changing Firefox itself."""

from __future__ import annotations

import json
from pathlib import Path
import shutil

from .config import atomic_write, private_directory

CALLBACK_EXTENSION = Path("/app/share/himmelblau-workspace/callback-extension.xpi")
CALLBACK_EXTENSION_ID = "workspace-auth@himmelblau-idm.org"


def install_native_hosts(home: Path) -> None:
    """Firefox searches its private HOME, not the package's /app/lib prefix."""
    destination = home / ".mozilla" / "native-messaging-hosts"
    private_directory(destination)
    source = Path("/app/lib/mozilla/native-messaging-hosts")
    for manifest in source.glob("*.json"):
        # Inputs are immutable package files. Parse before copying so a broken
        # package fails before the user reaches a browser authentication flow.
        value = json.loads(manifest.read_text(encoding="utf-8"))
        if not isinstance(value, dict) or not str(value.get("path", "")).startswith("/app/"):
            raise ValueError("A packaged native-messaging manifest has an invalid executable path.")
        atomic_write(destination / manifest.name, json.dumps(value, indent=2) + "\n")


def prepare_profile(profile: Path, *, authentication: bool = False) -> None:
    private_directory(profile)
    marker = profile / ".himmelblau-profile"
    if marker.exists():
        return
    preferences = {
        "extensions.activeThemeID": "firefox-alpenglow@mozilla.org",
        "browser.shell.checkDefaultBrowser": False,
        "browser.startup.page": 0,
        "browser.startup.homepage": "about:blank",
        "browser.aboutwelcome.enabled": False,
        "browser.sessionstore.resume_from_crash": False,
        "browser.tabs.warnOnClose": False,
        # Helpers are bundled inside this sandbox; do not ask a host portal to
        # locate or execute a native-messaging program on the personal desktop.
        "widget.use-xdg-desktop-portal.native-messaging": 0,
    }
    if authentication:
        preferences.update({
            "places.history.enabled": False,
            "signon.rememberSignons": False,
            "browser.formfill.enable": False,
            "extensions.autoDisableScopes": 0,
        })
        if CALLBACK_EXTENSION.is_file():
            extensions = profile / "extensions"
            private_directory(extensions)
            shutil.copyfile(CALLBACK_EXTENSION, extensions / f"{CALLBACK_EXTENSION_ID}.xpi")
    content = "// Initial settings for this private Himmelblau profile.\n"
    content += "".join(f"user_pref({json.dumps(key)}, {json.dumps(value)});\n"
                       for key, value in preferences.items())
    # prefs.js seeds the fresh profile once. A permanent user.js would reset
    # the user's theme choice on every subsequent launch.
    atomic_write(profile / "prefs.js", content)
    atomic_write(marker, "1\n")
