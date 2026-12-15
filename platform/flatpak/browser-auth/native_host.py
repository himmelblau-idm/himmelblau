#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Firefox native messaging adapter for one private workspace auth session.

Only the sign-in presenter uses this host. It never exchanges tokens, requests
arbitrary broker operations, or launches external programs.
"""

import json
import os
import socket
import struct
import sys

MAX_MESSAGE = 64 * 1024
MAX_CALLBACK = 16 * 1024


def read_exact(stream, length):
    chunks = bytearray()
    while len(chunks) < length:
        part = stream.read(length - len(chunks))
        if not part:
            raise EOFError("Incomplete native message")
        chunks.extend(part)
    return bytes(chunks)


def read_message(stream):
    header = stream.read(4)
    if not header:
        return None
    if len(header) != 4:
        header += read_exact(stream, 4 - len(header))
    length = struct.unpack("=I", header)[0]
    if not 0 < length <= MAX_MESSAGE:
        raise ValueError("Invalid native message length")
    value = json.loads(read_exact(stream, length))
    if not isinstance(value, dict):
        raise ValueError("Expected an object")
    return value


def write_message(stream, value):
    body = json.dumps(value, separators=(",", ":")).encode("utf-8")
    if len(body) > MAX_MESSAGE:
        body = b'{"ok":false,"error":"Response too large"}'
    stream.write(struct.pack("=I", len(body)))
    stream.write(body)
    stream.flush()


def sanitize_request(value):
    operation = value.get("operation")
    if operation == "challenge":
        return {"operation": operation}
    callback = value.get("callback")
    if operation == "callback" and isinstance(callback, str) and 0 < len(callback) <= MAX_CALLBACK:
        return {"operation": operation, "callback": callback}
    raise ValueError("Unsupported request")


def exchange(value, path):
    request = sanitize_request(value)
    if not path or not os.path.isabs(path):
        raise ValueError("No private workspace socket")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(15)
        connection.connect(path)
        credentials = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        _, uid, _ = struct.unpack("3i", credentials)
        if uid != os.getuid():
            raise ValueError("Unexpected workspace owner")
        connection.sendall(json.dumps(request, separators=(",", ":")).encode("utf-8") + b"\n")
        with connection.makefile("rb") as reader:
            raw = reader.readline(MAX_MESSAGE + 1)
        if not raw.endswith(b"\n") or len(raw) > MAX_MESSAGE:
            raise ValueError("Invalid workspace reply")
        reply = json.loads(raw)
        if not isinstance(reply, dict) or reply.get("ok") is not True:
            return {"ok": False, "error": "No active workspace sign-in"}
        if request["operation"] == "challenge":
            authorize = reply.get("authorize_url")
            redirect = reply.get("redirect_uri")
            if not isinstance(authorize, str) or not isinstance(redirect, str):
                raise ValueError("Invalid challenge")
            return {"ok": True, "authorize_url": authorize, "redirect_uri": redirect}
        return {"ok": True}


def main():
    while True:
        try:
            request = read_message(sys.stdin.buffer)
            if request is None:
                return 0
            reply = exchange(request, os.environ.get("HIMMELBLAU_WORKSPACE_SOCKET"))
        except (EOFError, OSError, ValueError, TypeError, UnicodeError):
            # No request data or exception text: callbacks contain credentials.
            write_message(sys.stdout.buffer, {"ok": False, "error": "Workspace sign-in unavailable"})
            return 1
        write_message(sys.stdout.buffer, reply)


if __name__ == "__main__":
    raise SystemExit(main())
