#!/usr/bin/env python3
"""Configure the fake Entra service inside a disposable, disconnected smoke guest."""

import json
from pathlib import Path
import shutil
import subprocess
import sys
import time
import urllib.request
from auth_smoke_matrix import SCENARIOS


def reset_sdk_fixture(root=Path("/")):
    """Restore the pre-fixture hosts file and discard the old backend/PKI state."""
    hosts = root / "etc/hosts"
    original = root / "run/himmelblau-sdk-original-hosts"
    pki = root / "run/fake-entra"
    unit = root / "etc/systemd/system/blaud.service"
    if not original.exists():
        # A newly started SDK guest must not contain a previous fixture.
        if pki.exists() or unit.exists():
            raise RuntimeError("SDK guest already contains fixture state")
        with original.open("xb") as saved:
            saved.write(hosts.read_bytes())
    else:
        # Stop and reap the old backend before deleting its state.
        subprocess.run(["systemctl", "stop", "blaud"], check=True, timeout=30)
        if pki.exists():
            shutil.rmtree(pki)
        hosts.write_bytes(original.read_bytes())


def main():
    # Refuse accidental use on a workstation. The orchestrator disconnects the
    # guest from its Podman network before invoking this script.
    assert Path("/run/.containerenv").exists(), "requires a Podman smoke container"
    routes = Path("/proc/net/route").read_text().splitlines()[1:]
    assert not any(line.split()[1] == "00000000" for line in routes), "guest still has a default route"
    ipv6 = Path("/proc/net/ipv6_route").read_text().splitlines()
    assert not any(line.split()[0] == "0" * 32 and line.split()[1] == "00"
                   and line.split()[-1] != "lo" for line in ipv6), "guest still has an IPv6 default route"
    scenario = sys.argv[1] if len(sys.argv) > 1 else "fallback"
    assert scenario in SCENARIOS
    shared_sdk = sys.argv[2:] == ["--shared-sdk"]
    if sys.argv[2:] and not shared_sdk:
        raise ValueError("Unknown fixture setup arguments")
    if shared_sdk:
        assert SCENARIOS[scenario].get("driver") == "sdk", "shared guest is only for SDK scenarios"
        reset_sdk_fixture()
    pki = Path("/run/fake-entra")
    subprocess.run(["/packages/blaud", "pki", str(pki)], check=True, timeout=120)
    fixture = json.loads((pki / "fixture.json").read_text())
    fixture['scenario'] = scenario
    (pki / 'fixture.json').write_text(json.dumps(fixture))
    hosts_config = fixture['hosts']
    if Path("/usr/sbin/update-ca-certificates").exists():
        anchor = Path("/usr/local/share/ca-certificates/himmelblau-ci.crt")
        update = "update-ca-certificates"
    else:
        anchor = Path("/etc/pki/ca-trust/source/anchors/himmelblau-ci.crt")
        update = "update-ca-trust"
    anchor.write_bytes((pki / "ca.pem").read_bytes())
    update_args = [update, "--fresh"] if shared_sdk and update == "update-ca-certificates" else [update]
    subprocess.run(update_args, check=True, timeout=30)
    with Path("/etc/hosts").open("a") as hosts:
        hosts.write("\n127.0.0.1 " + " ".join(hosts_config) + "\n")
    Path("/etc/systemd/system/blaud.service").write_text(
        "[Unit]\nDescription=CI-only blaud\n[Service]\n"
        f"ExecStart=/packages/blaud serve /run/fake-entra 443 {scenario}\n")
    Path("/etc/himmelblau").mkdir(exist_ok=True)
    subprocess.run(["systemctl", "daemon-reload"], check=True, timeout=30)
    subprocess.run(["systemctl", "start", "blaud"], check=True, timeout=30)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            with opener.open("https://" + hosts_config[0] + "/__events", timeout=1) as response:
                if response.status == 200:
                    break
        except (OSError, urllib.error.URLError):
            time.sleep(.25)
    else:
        raise AssertionError("fake Entra did not become ready with trusted TLS")


if __name__ == "__main__":
    main()
