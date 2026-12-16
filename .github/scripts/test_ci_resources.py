#!/usr/bin/env python3
"""Check that diagnostics preserve failure/cancellation and reveal parent limits."""

import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock


SCRIPT = Path(__file__).with_name("ci_resources.py")
SPEC = importlib.util.spec_from_file_location("ci_resources", SCRIPT)
resources = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(resources)


class ResourceTests(unittest.TestCase):
    def test_reads_leaf_and_parent_memory_limits_without_credentials(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proc, groups = root / "proc", root / "cgroups"
            (proc / "self").mkdir(parents=True)
            (groups / "runner/step").mkdir(parents=True)
            (proc / "self/cgroup").write_text("0::/runner/step\n")
            (proc / "meminfo").write_text("MemAvailable: 2048 kB\nSwapFree: 0 kB\n")
            (proc / "self/environ").write_text("TOKEN=do-not-log")
            (groups / "runner/memory.max").write_text("4096\n")
            (groups / "runner/memory.events").write_text("oom 2\noom_kill 1\n")
            (groups / "runner/step/memory.current").write_text("1024\n")
            with mock.patch.object(resources.subprocess, "run", side_effect=OSError):
                result = resources.resource_snapshot(proc, groups)
            self.assertEqual(result["cgroups"]["runner"]["memory.max"], "4096")
            self.assertIn("oom_kill 1", result["cgroups"]["runner"]["memory.events"])
            self.assertEqual(result["cgroups"]["runner/step"]["memory.current"], "1024")
            self.assertNotIn("do-not-log", json.dumps(result))

    def test_missing_counters_and_namespaced_host_path_are_nonfatal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "proc/self").mkdir(parents=True)
            (root / "proc/self/cgroup").write_text("0::/../../host/runner\n")
            self.assertEqual(resources.cgroup_directories(root / "proc", root / "groups"),
                             [root / "groups"])
            with mock.patch.object(resources.subprocess, "run", side_effect=OSError):
                result = resources.resource_snapshot(root / "proc", root / "groups")
            self.assertEqual(result["cgroups"], {})

    def run_wrapper(self, *command):
        return subprocess.run([sys.executable, str(SCRIPT), "--interval", ".05", "--", *command],
                              capture_output=True, text=True, timeout=10)

    def test_preserves_command_failure_and_does_not_print_arguments(self):
        result = self.run_wrapper(sys.executable, "-c", "print('child output'); raise SystemExit(7)",
                                  "do-not-log-this-argument")
        self.assertEqual(result.returncode, 7, result.stderr)
        self.assertIn("child output", result.stdout)
        self.assertIn('"returncode": 7', result.stdout)
        self.assertNotIn("do-not-log-this-argument", result.stdout)

    def test_samples_during_work_and_preserves_signal_exit(self):
        result = self.run_wrapper(sys.executable, "-c",
                                  "import os,signal,time; time.sleep(.15); os.kill(os.getpid(),signal.SIGTERM)")
        self.assertEqual(result.returncode, 143, result.stderr)
        self.assertIn('"stage": "running"', result.stdout)
        self.assertIn('"child_returncode": -15', result.stdout)

    def test_cancellation_reaches_child_and_remains_a_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / "signal"
            ready = Path(tmp) / "ready"
            program = (
                "import pathlib,signal,sys,time; "
                "signal.signal(signal.SIGTERM, lambda signum,frame: "
                "(pathlib.Path(sys.argv[1]).write_text(str(signum)),sys.exit(0))); "
                "pathlib.Path(sys.argv[2]).touch(); time.sleep(20)"
            )
            process = subprocess.Popen(
                [sys.executable, str(SCRIPT), "--interval", ".05", "--", sys.executable,
                 "-c", program, str(marker), str(ready)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                deadline = time.monotonic() + 5
                while not ready.exists() and time.monotonic() < deadline:
                    time.sleep(.01)
                self.assertTrue(ready.exists(), "child did not start")
                process.send_signal(signal.SIGTERM)
                stdout, stderr = process.communicate(timeout=5)
                self.assertEqual(process.returncode, 143, stderr)
                self.assertEqual(marker.read_text(), "15")
                self.assertIn('"received_signal": 15', stdout)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate()

    def test_missing_executable_is_failure(self):
        result = self.run_wrapper("/nonexistent/ci-resource-test-command")
        self.assertEqual(result.returncode, 127)
        self.assertIn('"stage": "launch-failed"', result.stdout)

    def test_diagnostic_output_failure_does_not_change_command_result(self):
        with mock.patch.object(resources, "resource_snapshot", return_value={}), \
             mock.patch("builtins.print", side_effect=OSError):
            self.assertEqual(resources.run_command([sys.executable, "-c", "raise SystemExit(3)"]), 3)

    def test_closed_stdout_preserves_process_status_through_interpreter_shutdown(self):
        for status in (0, 3):
            with self.subTest(status=status):
                reader, writer = os.pipe()
                os.close(reader)
                try:
                    result = subprocess.run(
                        [sys.executable, str(SCRIPT), "--", sys.executable, "-c",
                         f"raise SystemExit({status})"],
                        stdout=writer, stderr=subprocess.PIPE, text=True, timeout=10,
                    )
                finally:
                    os.close(writer)
                self.assertEqual(result.returncode, status, result.stderr)
                self.assertNotIn("BrokenPipeError", result.stderr)

    def test_ignored_cancellation_is_bounded_with_default_sample_interval(self):
        with tempfile.TemporaryDirectory() as tmp:
            ready = Path(tmp) / "ready"
            program = (
                "import os,pathlib,signal,sys,time; "
                "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                "pathlib.Path(sys.argv[1]).write_text(str(os.getpid())); time.sleep(30)"
            )
            process = subprocess.Popen(
                [sys.executable, str(SCRIPT), "--", sys.executable, "-c", program, str(ready)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                deadline = time.monotonic() + 5
                while not ready.exists() and time.monotonic() < deadline:
                    time.sleep(.01)
                self.assertTrue(ready.exists(), "child did not start")
                process.send_signal(signal.SIGTERM)
                stdout, stderr = process.communicate(timeout=8)
                self.assertEqual(process.returncode, 143, stderr)
                self.assertIn('"child_returncode": -9', stdout)
                self.assertIn('"stage": "cancelling"', stdout)
            finally:
                if process.poll() is None:
                    # Do not leave the deliberately resistant test process behind.
                    if ready.exists() and ready.read_text():
                        try:
                            os.killpg(int(ready.read_text()), signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                    process.kill()
                    process.communicate()


if __name__ == "__main__":
    unittest.main()
