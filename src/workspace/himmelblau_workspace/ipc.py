"""Private control messages; no token-returning endpoint is exposed here."""

from __future__ import annotations

import json
from pathlib import Path
import socket
import socketserver
import struct
import threading
from typing import Callable
import os

MAX_MESSAGE = 32768


def request(path: Path, message: dict, *, timeout: float = 600) -> dict:
    encoded = json.dumps(message).encode("utf-8") + b"\n"
    if len(encoded) > MAX_MESSAGE:
        raise ValueError("Control message is too large.")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(timeout)
        connection.connect(str(path))
        connection.sendall(encoded)
        with connection.makefile("rb") as response:
            line = response.readline(MAX_MESSAGE + 1)
    if not line.endswith(b"\n") or len(line) > MAX_MESSAGE:
        raise ValueError("Invalid response from the workspace.")
    result = json.loads(line)
    if not isinstance(result, dict):
        raise ValueError("Invalid response from the workspace.")
    return result


class _Server(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True
    block_on_close = False


class ControlServer:
    def __init__(self, path: Path, dispatch: Callable[[dict], dict]):
        self.path = path
        self.dispatch = dispatch
        self.server: _Server | None = None

    def start(self) -> None:
        owner = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self) -> None:
                self.request.settimeout(600)
                try:
                    credentials = self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
                    _, uid, _ = struct.unpack("3i", credentials)
                    if uid != os.getuid():
                        raise ValueError("The workspace control socket belongs to another user.")
                    line = self.rfile.readline(MAX_MESSAGE + 1)
                    if len(line) > MAX_MESSAGE or not line.endswith(b"\n"):
                        raise ValueError("Invalid control message.")
                    message = json.loads(line)
                    if not isinstance(message, dict):
                        raise ValueError("Invalid control message.")
                    result = owner.dispatch(message)
                except (OSError, ValueError, TypeError):
                    # Never echo callback URLs, authorization codes, or secrets.
                    result = {"ok": False, "error": "The workspace request could not be completed."}
                try:
                    self.wfile.write(json.dumps(result).encode("utf-8") + b"\n")
                except OSError:
                    pass

        self.path.unlink(missing_ok=True)
        self.server = _Server(str(self.path), Handler)
        self.path.chmod(0o600)
        threading.Thread(target=self.server.serve_forever, daemon=True, name="workspace-control").start()

    def close(self) -> None:
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.server = None
        self.path.unlink(missing_ok=True)

