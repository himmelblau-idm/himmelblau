#!/usr/bin/env python3
# Adapted from Mittelblau 9804a7e tests/interop (GPL-3.0-or-later).
"""Freeze libhimmelblau HTTP call sites and check their CI request-shape witnesses.

This is an inventory/shape coverage gate, not a Rust code-coverage instrument.
The plan explicitly labels requests made by libhimmelblau, browser/test fixtures,
and probes for private continuations blocked by unsupported prerequisites.
"""
import argparse
import collections
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tomllib

MODULES = ("auth", "discovery", "graph", "intune", "confidential_client", "ssh")
# Mask Rust strings/comments so semicolons in Content-Type and sample source
# text cannot truncate chains or introduce false HTTP calls. Preserve newlines.
TOKENS = re.compile(r'''/\*.*?\*/|//[^\n]*|'(?:\\.|[^'\\])'|r(?P<hash>\#*)".*?"(?P=hash)|"(?:\\.|[^"\\])*"''', re.S)

def inventory(source):
    version = tomllib.loads((source.parent / "Cargo.toml").read_text())["package"]["version"]
    result = {"crate": "libhimmelblau", "version": version, "modules": {}, "requests": []}
    for module in MODULES:
        raw = (source / f"{module}.rs").read_text()
        result["modules"][module] = hashlib.sha256(raw.encode()).hexdigest()
        # Tests are not part of the client request surface.
        raw = raw.split("#[cfg(test)]\nmod tests", 1)[0]
        masked = TOKENS.sub(lambda m: ''.join('\n' if c == '\n' else ' ' for c in m[0]), raw)
        function = "module"
        occurrences = collections.Counter()
        offset = 0
        for number, line in enumerate(masked.splitlines(keepends=True), 1):
            found = re.search(r'\bfn\s+(\w+)', line)
            if found:
                function = found[1]
            for match in re.finditer(r'\.(get|post|put|patch|delete|request)\s*\(', line):
                position = offset + match.start()
                tail = masked[position:].split(';', 1)[0]
                helper = module == "intune" and function in {
                    "details_request", "status_request", "policies_request", "device_state_request"
                }
                helper = helper or (module == "intune" and function == "enroll" and match[1] == "post")
                sent = re.search(r'\.\s*send\s*\(\s*\)', tail)
                if not sent:
                    # RequestBuilder may be stored, conditionally extended and
                    # sent in a later statement. Stay within this function and
                    # follow only the variable assigned this builder, so map
                    # lookups and another function's same-name local don't count.
                    start = max(masked.rfind(';', 0, position), masked.rfind('{', 0, position)) + 1
                    binding = re.search(r'\blet\s+(?:mut\s+)?(\w+)\s*=[^;]*$', masked[start:position])
                    if binding:
                        rest = re.split(r'\bfn\s+\w+', masked[position + len(tail):], maxsplit=1)[0]
                        receiver = re.escape(binding[1])
                        sent = re.search(r'\b' + receiver + r'\s*\.[^;]*\.\s*send\s*\(\s*\)', rest)
                        sent = sent or re.search(r'\b' + receiver + r'\s*\.\s*send\s*\(\s*\)', rest)
                if not sent and not helper:
                    continue
                method = match[1].upper()
                prefix = f"{module}::{function}:{method}"
                occurrences[prefix] += 1
                key = f"{prefix}:{occurrences[prefix]}"
                result["requests"].append({"id": key, "line": number})
            offset += len(line)
    return result

def witness_matches(record, case):
    return (record['scenario'] == case['scenario'] and record['method'] == case['method']
            and re.fullmatch(case['path'], record['path']) and record['driver'] == case['driver']
            and all(record.get(k) == v for k, v in case.get('fields', {}).items())
            and (case.get('origin') is None or record.get('origin') == case['origin'])
            and record['status'] in case['statuses'])

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--source-inventory", type=Path)
    parser.add_argument("--write-source-inventory", type=Path)
    parser.add_argument("--reports", type=Path)
    parser.add_argument("--update", action="store_true")
    args = parser.parse_args()
    here = Path(__file__).resolve().parent
    if args.manifest:
        metadata = json.loads(subprocess.check_output([
            "cargo", "metadata", "--locked", "--offline", "--format-version", "1",
            "--filter-platform", "x86_64-unknown-linux-gnu", "--manifest-path", str(args.manifest)]))
        package, = [p for p in metadata['packages'] if p['name'] == 'libhimmelblau']
        args.source = Path(package['manifest_path']).parent / 'src'
    if args.source:
        current = inventory(args.source)
    elif args.source_inventory:
        current = json.loads(args.source_inventory.read_text())
    else:
        parser.error('provide --source, --manifest or a build-verified --source-inventory')
    frozen = here / "request-inventory.json"
    if args.update:
        frozen.write_text(json.dumps(current, indent=2) + '\n')
        print(f"Recorded {len(current['requests'])} HTTP call sites")
        return
    expected = json.loads(frozen.read_text())
    if current != expected:
        raise SystemExit("libhimmelblau source/request inventory changed; review and update inventory and coverage plan")
    plan = json.loads((here / "coverage-plan.json").read_text())
    found = {item['id'] for item in current['requests']}
    if set(plan) != found:
        raise SystemExit(f"Unmapped/stale requests: {sorted(found-set(plan))}; stale: {sorted(set(plan)-found)}")
    if args.write_source_inventory:
        args.write_source_inventory.write_text(json.dumps(current, indent=2) + '\n')
    if not args.reports:
        print(f"Reviewed inventory: {len(found)} HTTP call sites; use --reports to require runtime evidence")
        return
    captures = []
    for path in args.reports.rglob('auth-requests.jsonl'):
        captures.extend(json.loads(line) for line in path.read_text().splitlines() if line)
    allowed_fields = {"scenario", "origin", "driver", "method", "path", "grant_type", "signed_grant", "request_client", "token_type", "prt_protocol_version", "status", "auth_method", "auth_success", "tap_available", "authorization_state", "auth_result"}
    for record in captures:
        if record.get('origin') not in (None, 'sdk', 'installed') or (record.get('authorization_state') is not None and (type(record['authorization_state']) is not int or record['authorization_state'] not in (0, 1, 2))) or (record.get('tap_available') is not None and not isinstance(record['tap_available'], bool)) or record.get('request_client') not in (None, 'azure-cli', 'broker') or record.get('auth_result') not in (None, 'Success', 'AuthenticationPending', 'AuthenticationFailed') or (record.get('auth_success') is not None and not isinstance(record['auth_success'], bool)) or set(record) - allowed_fields or '?' in record['path'] or any(len(segment)>256 or (segment.startswith('eyJ') and '.' in segment) for segment in record['path'].split('/')):
            raise SystemExit("Unsafe diagnostic field/path in request report")
    failures = []
    coverage = []
    for key, case in plan.items():
        matches = [r for r in captures if witness_matches(r, case)]
        if not matches:
            failures.append(key)
        coverage.append({"id": key, **case, "matched_requests": len(matches)})
    (args.reports / "request-coverage.json").write_text(json.dumps(coverage, indent=2) + '\n')
    if failures:
        raise SystemExit("Missing runtime request evidence:\n" + '\n'.join(failures))
    counts = collections.Counter(row['driver'] for row in coverage)
    print(f"All {len(coverage)} inventoried call sites have request-shape witnesses: {dict(counts)}")
    print("Probe witnesses are attempts of blocked/unsupported request shapes, not execution of private client continuations.")

if __name__ == '__main__':
    main()
