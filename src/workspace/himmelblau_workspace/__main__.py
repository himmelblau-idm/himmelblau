"""Entry point installed as /app/bin/himmelblau-workspace."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import signal
import sys

from . import APP_ID
from .config import ConfigurationError, Paths, normalize_upn
from .ipc import request
from .supervisor import SessionLock, Supervisor


def main() -> int:
    parser = argparse.ArgumentParser(description="Himmelblau private Firefox workspace")
    parser.add_argument("--authenticate", metavar="UPN", help="Ask the running workspace to authenticate its account")
    arguments = parser.parse_args()
    os.umask(0o077)
    if os.environ.get("FLATPAK_ID") != APP_ID:
        print("Run this application through its Himmelblau Workspace Flatpak.", file=sys.stderr)
        return 1
    paths = Paths.from_environment()
    try:
        if arguments.authenticate:
            account = normalize_upn(arguments.authenticate)
            path = Path(os.environ.get("HIMMELBLAU_WORKSPACE_SOCKET", str(paths.control_socket)))
            response = request(path, {"operation": "authenticate", "account": account})
            if not response.get("ok"):
                print(response.get("error", "Authentication did not succeed."), file=sys.stderr)
                return 1
            return 0
        paths.prepare()
        try:
            lock = SessionLock(paths.data / "session.lock")
        except BlockingIOError:
            response = request(paths.control_socket, {"operation": "activate"}, timeout=10)
            return 0 if response.get("ok") else 1
    except (OSError, ConfigurationError, ValueError) as error:
        print(f"The workspace could not start: {error}", file=sys.stderr)
        return 1
    supervisor = Supervisor(paths)
    application = None
    try:
        from .gui import WorkspaceApplication
        from gi.repository import GLib
        application = WorkspaceApplication(paths, supervisor)
        for signum in (signal.SIGTERM, signal.SIGINT):
            GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, signum, application.quit)
        return application.run([sys.argv[0]])
    finally:
        if application is not None:
            application.cleanup()
        else:
            supervisor.close()
        lock.close()


if __name__ == "__main__":
    raise SystemExit(main())
