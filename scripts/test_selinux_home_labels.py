#!/usr/bin/env python3
"""Test home creation as root ONLY in a disposable Fedora/Aurora SELinux VM.

Requires Himmelblau and its SELinux package, Python 3, setools-console,
policycoreutils and policycoreutils-python-utils (semanage). Install the policy
built from src/selinux/src/himmelblaud.te,
then run: sudo python3 scripts/test_selinux_home_labels.py

Uses private configuration/socket/skeleton mounts and a synthetic UID/GID 0
HomeDirectory request; no tenant login or identity/enrollment changes. Verifies
read-only configuration mounts hide host drop-ins and server config. Checks every
copied fixture entry before any relabeling, then dry-runs restorecon.
Global SELinux must be enforcing; reports the loaded task domain's mode without
changing it. Also tests temporary nested and external prefixes with the
documented /home file-context equivalence; removes only its own mappings.
Removes the temporary unit, home, alias and prefixes on completion.
"""

import argparse
import ctypes
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tempfile


COMMAND_TIMEOUT = 60


# Ordinary nested content and each special-name transition in the policy.
# The daemon copies this private fixture through its /etc/skel bind mount.
SKELETON_FILES = {
    ".bashrc": b"# Himmelblau home-label regression\n",
    ".cache/nested/cache.data": b"cache fixture\n",
    "Documents/nested/example.txt": b"ordinary nested content\n",
    ".config/himmelblau/nested/settings.conf": b"fixture=true\n",
    ".local/share/notes.txt": b"shared data\n",
    ".local/share/flatpak/nested/metadata": b"flatpak fixture\n",
    ".ssh/config": b"# no keys or hosts in this fixture\n",
}

# Symlinks are copied as symlinks. The first dangles inside the skeleton and
# only resolves in a set-up home, like Omarchy's nvim theme link.
SKELETON_LINKS = {
    ".config/nvim/lua/plugins/theme.lua": "../../../../.local/state/theme/neovim.lua",
    ".bash_profile": ".bashrc",
    ".local/share/notes": "flatpak/nested",
}


def output(*args):
    """Run a checked command and return its trimmed stdout."""
    return subprocess.check_output(args, text=True, timeout=COMMAND_TIMEOUT).strip()


def label_type(path):
    """Read the actual SELinux type without following an alias symlink."""
    context = os.getxattr(path, "security.selinux", follow_symlinks=False)
    return context.decode().rstrip("\0").split(":")[2]


def expected_type(path):
    """Look up the persistent file-context type expected for a path."""
    context = output("matchpathcon", "-n", str(path))
    return None if context == "<<none>>" else context.split(":")[2]


def require_home_prefix(prefix):
    """Reject a prefix unless both its actual and persistent types are home_root_t."""
    actual, expected = label_type(prefix), expected_type(prefix)
    print(f"Parent {prefix}: actual={actual}, expected={expected}", flush=True)
    if actual != "home_root_t" or expected != "home_root_t":
        raise ValueError("Configure the prefix's /home file-context equivalence "
                         "and restorecon it first; see home_prefix documentation")


@contextmanager
def fixture_socket_permission():
    """Let only the unconfined fixture create sockets labeled like the daemon.

    setsockcreatecon does not authorize the subsequent socket operations.
    Install a temporary module for the Python server only, with no additional
    permissions for any shipped daemon domain. The task still exercises the
    packaged task-to-daemon connectto and home-creation permissions.
    """
    if ':unconfined_t:' not in Path('/proc/self/attr/current').read_text():
        raise RuntimeError('Run the synthetic server from unconfined_t in the disposable VM')
    with tempfile.TemporaryDirectory(prefix='himmelblau_home_fixture_') as directory:
        name = Path(directory).name
        source = Path(directory) / (name + '.cil')
        source.write_text(
            '(allow unconfined_t himmelblaud_t (unix_stream_socket '
            '(create bind listen accept read write getattr getopt setopt shutdown)))\n'
        )
        installed = False
        try:
            subprocess.run(['semodule', '-i', str(source)], check=True, timeout=COMMAND_TIMEOUT)
            installed = True
            yield
        finally:
            # Even a timed-out installation may have committed. Cleanup must
            # not replace the original failure, but a normal exit checks it.
            import sys
            failed = sys.exc_info()[0] is not None
            try:
                subprocess.run(['semodule', '-r', name], check=installed and not failed,
                               timeout=COMMAND_TIMEOUT)
            except (OSError, subprocess.SubprocessError):
                if not failed:
                    raise


@contextmanager
def daemon_peer_socket():
    """Label the synthetic server like the real daemon the task connects to.

    Only this socket gets the label; the Python fixture remains unconfined.
    Otherwise strict policy correctly refuses a task-to-unconfined connection.
    """
    selinux = ctypes.CDLL('libselinux.so.1', use_errno=True)
    selinux.setsockcreatecon.argtypes = [ctypes.c_char_p]
    selinux.setsockcreatecon.restype = ctypes.c_int
    context = b'system_u:system_r:himmelblaud_t:s0'
    with fixture_socket_permission():
        if selinux.setsockcreatecon(context) != 0:
            raise OSError(ctypes.get_errno(), 'Cannot label the synthetic daemon socket')
        try:
            server = socket.socket(socket.AF_UNIX)
        finally:
            if selinux.setsockcreatecon(None) != 0:
                raise OSError(ctypes.get_errno(), 'Cannot reset socket creation context')
        with server:
            yield server


def test_home_prefix(prefix):
    """Create a home through the real task domain and verify its copied fixture."""
    require_home_prefix(prefix)
    failures = []
    with tempfile.TemporaryDirectory(prefix="himmel-home-label-") as directory:
        root = Path(directory)
        home = prefix / root.name
        alias = prefix / (root.name + "-alias")
        if os.path.lexists(home) or os.path.lexists(alias):
            raise RuntimeError("Test paths already exist")
        skeleton = root / "skel"
        skeleton.mkdir()
        for relative, content in SKELETON_FILES.items():
            path = skeleton / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        for relative, target in SKELETON_LINKS.items():
            path = skeleton / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.symlink_to(target)
        entries = sorted(skeleton.rglob("*"))
        configuration = root / "configuration"
        configuration.mkdir()
        empty = root / "empty-config"
        empty.mkdir()
        config, endpoint = configuration / "himmelblau.conf", root / "tasks.sock"
        unit = root.name
        config.write_text(
            f"[global]\nhome_prefix = {prefix}/\n"
            f"task_socket_path = {endpoint}\nuse_etc_skel = true\nselinux = true\n"
        )
        subprocess.run(["chcon", "-t", "himmelblau_var_run_t", str(root)], check=True,
                       timeout=COMMAND_TIMEOUT)
        subprocess.run(["chcon", "-R", "-t", "himmelblau_etc_t",
                        str(configuration), str(empty)], check=True, timeout=COMMAND_TIMEOUT)
        subprocess.run(["chcon", "-R", "-t", "etc_t", str(skeleton)], check=True,
                       timeout=COMMAND_TIMEOUT)
        with daemon_peer_socket() as server, (root / "log").open("w") as log:
            server.bind(str(endpoint))
            server.listen(1)
            server.settimeout(20)
            subprocess.run(["chcon", "-t", "himmelblau_var_run_t", str(endpoint)], check=True,
                           timeout=COMMAND_TIMEOUT)
            task = subprocess.Popen([
                "systemd-run", "--quiet", "--wait", "--collect", "--unit=" + unit,
                "-p", f"BindReadOnlyPaths={configuration}:/etc/himmelblau",
                "-p", f"BindReadOnlyPaths={empty}:/usr/lib/himmelblau",
                "-p", f"BindReadOnlyPaths={empty}:/run/himmelblau",
                "-p", f"BindReadOnlyPaths={empty}:/var/cache/himmelblaud",
                "-p", f"BindReadOnlyPaths={skeleton}:/etc/skel",
                "/usr/sbin/himmelblaud_tasks",
            ], stdout=log, stderr=log)
            try:
                connection, _ = server.accept()
                with connection:
                    connection.settimeout(20)
                    pid = output("systemctl", "show", unit, "--property=MainPID", "--value")
                    context = Path(f"/proc/{pid}/attr/current").read_text().rstrip("\0")
                    if ":himmelblaud_tasks_t:" not in context:
                        raise RuntimeError("Unexpected task daemon domain")
                    print("Task process:", context, flush=True)
                    view = Path(f"/proc/{pid}/root")
                    for path in ["/etc/himmelblau", "/usr/lib/himmelblau",
                                 "/run/himmelblau", "/var/cache/himmelblaud"]:
                        if not os.statvfs(view / path.lstrip("/")).f_flag & os.ST_RDONLY:
                            raise RuntimeError(f"Task daemon configuration mount is writable: {path}")
                    private = view / "etc/himmelblau"
                    if ({path.name for path in private.iterdir()} != {"himmelblau.conf"}
                            or (private / "himmelblau.conf").read_bytes() != config.read_bytes()):
                        raise RuntimeError("Task daemon configuration is not private")
                    for directory in ["usr/lib/himmelblau", "run/himmelblau",
                                      "var/cache/himmelblaud"]:
                        if any((view / directory).iterdir()):
                            raise RuntimeError("Host configuration is visible to the test daemon")
                    connection.sendall(json.dumps({"HomeDirectory": {
                        "uid": 0, "gid": 0, "name": root.name, "aliases": [alias.name],
                    }}).encode())
                    data = b""
                    while True:
                        chunk = connection.recv(4096)
                        if not chunk:
                            raise RuntimeError("Task daemon disconnected")
                        data += chunk
                        try:
                            response = json.loads(data)
                            break
                        except json.JSONDecodeError:
                            continue
                    if response != {"Success": 0}:
                        raise RuntimeError("HomeDirectory task failed")
                for name, path in [("HOME", home), ("ALIAS", alias)]:
                    actual, expected = label_type(path), expected_type(path)
                    print(f"{name}: actual={actual}, expected={expected}", flush=True)
                    if actual != expected:
                        failures.append(name + " label")
                    if actual != "user_home_dir_t" or expected != "user_home_dir_t":
                        failures.append(name + " must be user_home_dir_t")
                if not alias.is_symlink() or os.readlink(alias) != home.name:
                    failures.append("alias target")
                mismatches = 0
                for source in entries:
                    relative = source.relative_to(skeleton)
                    target = home / relative
                    if not os.path.lexists(target):
                        failures.append(f"missing skeleton entry: {relative}")
                        continue
                    if source.is_symlink():
                        copied = (target.is_symlink()
                                  and os.readlink(target) == os.readlink(source))
                    elif source.is_file():
                        copied = (not target.is_symlink() and target.is_file()
                                  and source.read_bytes() == target.read_bytes())
                    else:
                        copied = not target.is_symlink() and target.is_dir()
                    actual, expected = label_type(target), expected_type(target)
                    print(f"SKEL {relative}: actual={actual}, expected={expected}, "
                          f"contents={'OK' if copied else 'FAIL'}", flush=True)
                    if not copied:
                        failures.append(f"skeleton contents differ: {relative}")
                    if actual != expected:
                        mismatches += 1
                print(f"SKELETON: {len(entries)} entries checked, "
                      f"{mismatches} label mismatches", flush=True)
                if mismatches:
                    failures.append("skeleton labels")
                changes = output("restorecon", "-nRv", str(home), str(alias))
                if changes:
                    failures.append("restorecon would change labels")
                print("restorecon dry-run:",
                      "corrections required" if changes else "no corrections", flush=True)
            finally:
                # Preserve the useful failure details before TemporaryDirectory
                # removes the private fixture and systemd collects the unit.
                log.flush()
                print((root / "log").read_text(), flush=True)
                try:
                    subprocess.run(["journalctl", "--no-pager", "-u", unit], check=False,
                                   timeout=COMMAND_TIMEOUT)
                except (OSError, subprocess.TimeoutExpired) as error:
                    print("Could not collect fixture journal:", error, flush=True)
                try:
                    subprocess.run(["systemctl", "stop", unit], check=False,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   timeout=COMMAND_TIMEOUT)
                finally:
                    try:
                        task.wait(timeout=20)
                    finally:
                        if alias.is_symlink():
                            alias.unlink()
                        if home.is_dir():
                            shutil.rmtree(home)
    print("FAIL: " + ", ".join(failures) if failures
          else "PASS: home, alias and skeleton", flush=True)
    return 1 if failures else 0


@contextmanager
def custom_home_prefix(parent):
    """Own an empty prefix and its temporary /home equivalence, then clean both."""
    with tempfile.TemporaryDirectory(prefix="himmel-prefix-", dir=parent) as directory:
        prefix = Path(directory).resolve()
        mapping_attempted = False
        try:
            # A parent-only relabel must not masquerade as a configured subtree.
            subprocess.run(["chcon", "-t", "home_root_t", str(prefix)], check=True,
                           timeout=COMMAND_TIMEOUT)
            try:
                require_home_prefix(prefix)
            except ValueError:
                print("PASS: parent-only relabel refused", flush=True)
            else:
                raise RuntimeError("Prefix without a /home equivalence was accepted")
            # The add can commit before its command times out.
            mapping_attempted = True
            subprocess.run(["semanage", "fcontext", "-a", "-e", "/home", str(prefix)],
                           check=True, timeout=COMMAND_TIMEOUT)
            subprocess.run(["restorecon", str(prefix)], check=True, timeout=COMMAND_TIMEOUT)
            yield prefix
        finally:
            if mapping_attempted:
                subprocess.run(["semanage", "fcontext", "-d", str(prefix)], check=True,
                               timeout=COMMAND_TIMEOUT)


def main():
    """Check prerequisites and test standard, nested and external home prefixes."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--home-prefix", type=Path,
        default=Path("/var/home") if Path("/var/home").is_dir() else Path("/home"),
        help="existing home prefix; custom prefixes need the documented equivalence",
    )
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise RuntimeError("Run as root in a disposable test VM")
    mode = output("getenforce")
    if mode != "Enforcing":
        raise RuntimeError("This regression requires global SELinux Enforcing")
    print(output("rpm", "-q", "himmelblau", "himmelblau-selinux",
                 "selinux-policy", "selinux-policy-targeted"), flush=True)
    permissive_types = output("seinfo", "--permissive=himmelblaud_tasks_t")
    permissive = bool(re.search(
        r"^\s*(?:type\s+)?himmelblaud_tasks_t(?:[,;\s]|$)",
        permissive_types, re.M,
    ))
    print("Global SELinux:", mode, flush=True)
    print("Loaded himmelblaud_tasks_t:",
          "permissive" if permissive else "enforcing", flush=True)
    prefix = args.home_prefix.resolve(strict=True)
    print("CASE configured prefix", flush=True)
    failed = test_home_prefix(prefix)
    for name, parent in [("nested", prefix), ("external", Path("/var/tmp"))]:
        with custom_home_prefix(parent) as custom:
            print(f"CASE {name} prefix", flush=True)
            failed |= test_home_prefix(custom)
    return failed


if __name__ == "__main__":
    raise SystemExit(main())
