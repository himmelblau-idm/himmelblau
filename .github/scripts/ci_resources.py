#!/usr/bin/env python3
"""Run a CI command while streaming resource evidence, even before a runner dies.

Samples contain memory/cgroup counters, disk capacity, and process names only;
environment variables and process command lines are deliberately excluded.
Unavailable counters are harmless. The command's exit status is preserved and
runner cancellation is forwarded to its process group.
"""

import argparse
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import signal
import subprocess
import sys
import time


MEMORY_FIELDS = {"MemTotal", "MemAvailable", "SwapTotal", "SwapFree", "Cached"}
CGROUP_FILES = (
    "memory.current", "memory.peak", "memory.max", "memory.swap.current",
    "memory.swap.max", "memory.events", "memory.events.local", "memory.pressure",
    "cpu.max", "cpu.stat", "pids.current", "pids.max",
)


def read_optional(path):
    try:
        return path.read_text().strip()
    except OSError:
        return None


def cgroup_directories(proc=Path("/proc"), root=Path("/sys/fs/cgroup")):
    """Include ancestors: a parent can impose a limit absent from the leaf."""
    current = root
    for line in (read_optional(proc / "self/cgroup") or "").splitlines():
        if line.startswith("0::"):
            relative = Path(line[3:].lstrip("/"))
            # A namespaced procfs can describe an inaccessible host ancestor.
            if ".." not in relative.parts and (root / relative).is_dir():
                current = root / relative
            break
    directories = []
    while True:
        directories.append(current)
        if current == root:
            return directories
        current = current.parent


def resource_snapshot(proc=Path("/proc"), cgroup_root=Path("/sys/fs/cgroup")):
    snapshot = {}
    memory = {}
    for line in (read_optional(proc / "meminfo") or "").splitlines():
        name, _, value = line.partition(":")
        if name in MEMORY_FIELDS:
            memory[name] = value.strip()
    snapshot["memory"] = memory
    snapshot["memory_pressure"] = read_optional(proc / "pressure/memory")
    snapshot["loadavg"] = read_optional(proc / "loadavg")
    groups = {}
    for directory in cgroup_directories(proc, cgroup_root):
        counters = {name: value for name in CGROUP_FILES
                    if (value := read_optional(directory / name)) is not None}
        if counters:
            groups[str(directory.relative_to(cgroup_root))] = counters
    snapshot["cgroups"] = groups
    disks = {}
    for directory in (".", "/tmp"):
        try:
            info = os.statvfs(directory)
            disks[directory] = {"available_bytes": info.f_bavail * info.f_frsize,
                                "available_inodes": info.f_favail}
        except OSError:
            pass
    snapshot["disk"] = disks
    try:
        # `comm` excludes arguments (which can contain credentials).
        result = subprocess.run(
            ["ps", "-eo", "pid=,ppid=,rss=,comm=", "--sort=-rss"],
            text=True, capture_output=True, timeout=2, check=False,
        )
        snapshot["largest_processes_pid_ppid_rss_kib_comm"] = result.stdout.splitlines()[:6]
    except (OSError, subprocess.TimeoutExpired):
        pass
    return snapshot


def redirect_broken_stdout():
    """Prevent Python's final buffered flush from replacing the command status."""
    try:
        stdout_fd = sys.stdout.fileno()
        null_fd = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(null_fd, stdout_fd)
        finally:
            os.close(null_fd)
    except (OSError, ValueError):
        # Error reporting must not write to the failed stream again.
        pass


def sample(stage, started, **extra):
    try:
        record = {"timestamp": datetime.now(timezone.utc).isoformat(),
                  "elapsed_seconds": round(time.monotonic() - started, 1),
                  "stage": stage, **resource_snapshot(), **extra}
        print("ci-resources: " + json.dumps(record, sort_keys=True), flush=True)
    except BrokenPipeError:
        redirect_broken_stdout()
    except (OSError, ValueError) as error:
        # A diagnostic must never replace the compiler/test result.
        try:
            print(f"ci-resources: sample unavailable ({type(error).__name__})", flush=True)
        except BrokenPipeError:
            redirect_broken_stdout()
        except OSError:
            pass


def run_command(command, interval=15):
    started = time.monotonic()
    child = None
    cancelled = None
    cancel_time = None

    def forward(signum, _frame):
        nonlocal cancelled, cancel_time
        if cancelled is None:
            cancelled, cancel_time = signum, time.monotonic()
        if child is not None:
            try:
                os.killpg(child.pid, signum)
            except ProcessLookupError:
                pass

    previous = {sig: signal.signal(sig, forward) for sig in (signal.SIGTERM, signal.SIGINT)}
    try:
        sample("start", started)
        try:
            child = subprocess.Popen(command, start_new_session=True)
        except OSError as error:
            code = 127 if isinstance(error, FileNotFoundError) else 126
            sample("launch-failed", started, returncode=code, error=type(error).__name__)
            return code
        if cancelled is not None:
            forward(cancelled, None)
        next_sample = time.monotonic() + interval
        cancellation_reported = False
        while True:
            try:
                # A signal handler does not interrupt Popen.wait's deadline.
                # Poll briefly even when samples are sparse, so cancellation
                # still reaches SIGKILL after the grace period.
                status = child.wait(timeout=min(interval, 1))
                break
            except subprocess.TimeoutExpired:
                now = time.monotonic()
                if now >= next_sample or (cancelled is not None and not cancellation_reported):
                    sample("running" if cancelled is None else "cancelling", started,
                           received_signal=cancelled)
                    next_sample = now + interval
                    cancellation_reported = cancelled is not None
                if cancel_time is not None and time.monotonic() - cancel_time >= 5:
                    try:
                        os.killpg(child.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
        code = 128 + cancelled if cancelled is not None else (128 - status if status < 0 else status)
        sample("exit", started, returncode=code, child_returncode=status,
               received_signal=cancelled)
        return code
    finally:
        if cancelled is not None and child is not None:
            # Clean any descendants that ignored cancellation after Cargo exited.
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            child.wait()
        for sig, handler in previous.items():
            signal.signal(sig, handler)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--interval", type=float, default=15,
                        help="seconds between resource samples (default: 15)")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        parser.error("a command is required after --")
    if not math.isfinite(args.interval) or args.interval <= 0:
        parser.error("--interval must be positive and finite")
    return run_command(command, args.interval)


if __name__ == "__main__":
    sys.exit(main())
