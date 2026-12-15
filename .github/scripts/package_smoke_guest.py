#!/usr/bin/env python3
"""Probe the packaged services without enrollment, credentials, or login."""

from pathlib import Path
import subprocess
import sys
import time

SERVICES = ["himmelblaud.service", "himmelblaud-tasks.service"]
HELD_UNITS = SERVICES + ["himmelblaud.socket", "himmelblaud-tasks.socket",
                         "himmelblaud-broker.socket", "himmelblau-hsm-pin-init.service"]
PREPARED_MARKER = Path("var/tmp/himmelblau-smoke-instance-marker")


def command(*args, check=True, timeout=30):
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=check)
    except subprocess.CalledProcessError as error:
        if args[0] == "systemctl":
            print(error.stdout or "", error.stderr or "", file=sys.stderr, flush=True)
        raise


def hold_packaged_services():
    # Package installation enables units. Clones must not start them before
    # configuration: repeated unconfigured starts exhaust systemd start limits.
    # Mask rather than disable so the package's enablement links remain intact.
    command("systemctl", "mask", "--now", *HELD_UNITS, timeout=120)


def check_held_units(root=Path("/")):
    for unit in HELD_UNITS:
        mask = root / "etc/systemd/system" / unit
        if not mask.is_symlink() or mask.readlink() != Path("/dev/null"):
            raise RuntimeError("Prepared image lacks boot-time mask for " + unit)


def release_packaged_services(root=Path("/")):
    # Standalone smoke still installs directly into the scenario guest.
    if (root / PREPARED_MARKER).exists():
        check_held_units(root)
        command("systemctl", "unmask", *HELD_UNITS, timeout=120)
        command("systemctl", "daemon-reload")


def wait_for(predicate, seconds=120):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            if predicate():
                return
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            pass
        time.sleep(.25)
    raise RuntimeError("Timed out waiting for systemd/service readiness")


def working(result):
    return result.returncode == 0 and "working!" in result.stdout.splitlines()


def ready():
    return (all(command("systemctl", "is-active", "--quiet", unit, check=False).returncode == 0 for unit in SERVICES)
            and working(command("aad-tool", "status", check=False)))


def properties(unit):
    output = command("systemctl", "show", unit, "--property=MainPID,NRestarts,InvocationID,Result").stdout
    return dict(line.split("=", 1) for line in output.splitlines() if "=" in line)


def healthy():
    wait_for(ready)
    before = {unit: properties(unit) for unit in SERVICES}
    for props in before.values():
        if int(props["MainPID"]) <= 0 or int(props["NRestarts"]) != 0 or props["Result"] != "success":
            raise RuntimeError("Unhealthy packaged service: " + repr(props))
    for _ in range(6):
        time.sleep(5)
        if not ready() or any(properties(unit) != before[unit] for unit in SERVICES):
            raise RuntimeError("Service stopped, restarted, or became unresponsive")


def nss():
    """Resolve the live account without requiring an authenticated group cache."""
    account = "tux@himmelblau-idm.org"
    result = command("getent", "passwd", account, timeout=60)
    print(result.stdout, end="", flush=True)
    lines = result.stdout.splitlines()
    if len(lines) != 1:
        raise RuntimeError(f"Expected one passwd record for {account}: {result.stdout!r}")
    fields = lines[0].split(":")
    if (len(fields) != 7 or fields[0] != account
            or not fields[2].isascii() or not fields[2].isdigit()
            or not fields[3].isascii() or not fields[3].isdigit()):
        raise RuntimeError(f"Invalid passwd record for {account}: {result.stdout!r}")
    # Unauthenticated Entra lookups are LookupOnly: neither the user nor its
    # synthetic group is cached. Group lookup requires an authenticated fixture.

def check_fresh_prepared_guest(root=Path("/")):
    # This is a real writable-layer sentinel, not a /run or /tmp tmpfs check.
    # Every cloned root must start without previous probe changes or fixture CA.
    for relative in ("run/fake-entra", "etc/systemd/system/blaud.service",
                     "usr/local/share/ca-certificates/himmelblau-ci.crt",
                     "etc/pki/ca-trust/source/anchors/himmelblau-ci.crt"):
        if (root / relative).exists():
            raise RuntimeError("Prepared guest already contains authentication fixture state: " + relative)
    with (root / PREPARED_MARKER).open("x") as marker:
        marker.write("Fresh isolated smoke guest\n")


def main():
    if sys.argv[1] == "boot":
        if Path("/proc/1/comm").read_text().strip() != "systemd":
            raise RuntimeError("PID 1 is not systemd")
        wait_for(lambda: command("systemctl", "is-system-running", check=False).stdout.strip() in ("running", "degraded"))
        if len(sys.argv) > 2 and sys.argv[2] == "prepared":
            check_held_units()
            check_fresh_prepared_guest()
    elif sys.argv[1] == "hold":
        hold_packaged_services()
        check_held_units()
    elif sys.argv[1] == "services":
        config = Path("/etc/himmelblau/himmelblau.conf")
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text("[global]\ndomain = himmelblau-idm.org\nhsm_type = soft\ncn_name_mapping = false\n")
        release_packaged_services()
        command("systemctl", "daemon-reload")
        command("systemctl", "start", *SERVICES, timeout=120)
        healthy()
        nss()
        invocation = properties(SERVICES[0])["InvocationID"]
        command("systemctl", "restart", *SERVICES, timeout=120)
        healthy()
        if properties(SERVICES[0])["InvocationID"] == invocation:
            raise RuntimeError("Restart did not create a new invocation")
        command("systemctl", "stop", *SERVICES, timeout=120)
        if any(command("systemctl", "is-active", "--quiet", unit, check=False).returncode == 0 for unit in SERVICES):
            raise RuntimeError("Service failed to stop")
        command("systemctl", "start", *SERVICES, timeout=120)
        healthy()
        nss()
    else:
        raise ValueError("Unknown probe")


if __name__ == "__main__":
    main()


