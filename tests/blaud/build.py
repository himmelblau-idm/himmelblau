#!/usr/bin/env python3
"""Build/check CI clients and inventory their actual source in one build container."""
from pathlib import Path
import subprocess
import sys
import tomllib

root = Path(__file__).resolve().parents[2]
# Keep standalone SDK probes on the exact client exercised by stable packages.
production = tomllib.loads((root / 'Cargo.lock').read_text())
fixture = tomllib.loads((root / 'tests/blaud/Cargo.lock').read_text())
client_versions = lambda lock: {p['version'] for p in lock['package'] if p['name'] == 'libhimmelblau'}
if client_versions(production) != client_versions(fixture) or len(client_versions(production)) != 1:
    raise SystemExit('Fixture and production libhimmelblau versions differ; review the fixture lock and request inventory')
common = ['--locked', '--release', '--manifest-path', 'tests/blaud/Cargo.toml',
          '--target-dir', 'target/blaud']
for operation in ('build', 'test'):
    subprocess.run(['cargo', operation, *common], cwd=root, check=True)
# Keep this in the same container: Cargo's downloaded source is disposable and
# is absent from the next container even though compiled artifacts are mounted.
subprocess.run([sys.executable, 'tests/authentication/inventory.py',
                '--manifest', 'tests/blaud/Cargo.toml', '--write-source-inventory',
                'target/blaud/client-source-inventory.json'], cwd=root, check=True)
