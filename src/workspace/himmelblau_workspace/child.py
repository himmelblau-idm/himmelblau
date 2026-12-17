"""Exec a session child which cannot outlive the Python supervisor.

This runs in a fresh interpreter, before exec, instead of using preexec_fn in
the multithreaded GTK process. No credential payload is handled here.
"""

from __future__ import annotations

import ctypes
import os
import signal
import sys

PR_SET_PDEATHSIG = 1


def main() -> int:
    if len(sys.argv) < 3:
        return 1
    try:
        parent = int(sys.argv[1])
    except ValueError:
        return 1
    if parent <= 1 or os.getppid() != parent:
        return 1
    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    libc.prctl.restype = ctypes.c_int
    if libc.prctl(PR_SET_PDEATHSIG, signal.SIGTERM, 0, 0, 0) != 0:
        return 1
    # Close the race between the initial parent check and installing the signal.
    if os.getppid() != parent:
        return 1
    try:
        os.execvpe(sys.argv[2], sys.argv[2:], os.environ)
    except OSError:
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
