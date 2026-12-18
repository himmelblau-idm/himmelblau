#!/usr/bin/env python3
"""Check a Himmelblau device join without using the BPRT."""

import argparse
import configparser
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from uuid import UUID


def validate_local(device_id, config_path, db_path):
    config = configparser.ConfigParser(interpolation=None)
    with config_path.open(encoding="utf-8") as config_file:
        config.read_file(config_file)

    domains = [
        name
        for name in config.sections()
        if name.lower() != "global"
        and config[name].get("device_id", "").lower() == str(device_id)
    ]
    if len(domains) != 1:
        raise ValueError(f"Expected one entry for device {device_id} in {config_path}")
    domain = domains[0]
    tenant = UUID(config[domain]["tenant_id"])

    tags = (f"{domain}/certificate", f"{domain}/transport")
    with closing(sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        found = {
            key
            for (key,) in db.execute(
                "SELECT key FROM hsm_data_t WHERE key IN (?, ?) AND length(value) > 0",
                tags,
            )
        }
    missing = set(tags) - found
    if missing:
        raise ValueError(f"Missing device key records in {db_path}: {', '.join(sorted(missing))}")

    print(f"PASS local: {domain} device {device_id}, tenant {tenant}")
    print("Certificate and transport key records are present.")
    print("Cloud check: confirm the Device ID under Entra ID → Devices → All devices.")


def validate_cloud(device_id):
    url = (
        f"https://graph.microsoft.com/v1.0/devices(deviceId='{device_id}')"
        "?$select=deviceId,displayName,accountEnabled,trustType,operatingSystem,operatingSystemVersion"
    )
    result = subprocess.run(
        ["az", "rest", "--method", "get", "--url", url, "--output", "json", "--only-show-errors"],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    device = json.loads(result.stdout)
    if UUID(device["deviceId"]) != device_id:
        raise ValueError("Microsoft Graph returned a different device ID")
    if device["accountEnabled"] is not True or device["trustType"] != "AzureAd":
        raise ValueError("The Entra device is disabled or is not Entra joined")
    os_name = device.get("operatingSystem") or ""
    os_version = device.get("operatingSystemVersion")
    if os_name.strip().lower() != "linux":
        raise ValueError(
            f"Device {device_id} is joined, but Entra reports OS {os_name!r} "
            f"and version {os_version!r}. Expected Linux."
        )
    print(f"PASS Entra: {device['displayName']!r} ({device_id}) is an enabled Linux joined device.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device_id", type=UUID, help="device ID printed by aad-tool enroll-device")
    parser.add_argument("--config", type=Path, default=Path("/var/cache/himmelblaud/himmelblau.conf"))
    parser.add_argument("--db", type=Path, default=Path("/var/cache/himmelblaud/himmelblau.cache.db"))
    parser.add_argument(
        "--cloud-only", action="store_true",
        help="check the Entra record from a workstation signed into Azure CLI in the target tenant",
    )
    args = parser.parse_args()
    try:
        if args.cloud_only:
            validate_cloud(args.device_id)
        else:
            validate_local(args.device_id, args.config, args.db)
    except subprocess.CalledProcessError as error:
        print(f"FAIL: Microsoft Graph lookup failed. {error.stderr.strip()}", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, sqlite3.Error, configparser.Error, subprocess.TimeoutExpired) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
