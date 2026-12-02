#!/usr/bin/env python3
"""Build/check CI clients and inventory their actual source in one build container."""
from pathlib import Path
import subprocess
import sys

root = Path(__file__).resolve().parents[2]
common = ['--locked', '--release', '--manifest-path', 'tests/blaud/Cargo.toml',
          '--target-dir', 'target/blaud']
for operation in ('build', 'test'):
    subprocess.run(['cargo', operation, *common], cwd=root, check=True)
# Keep this in the same container: Cargo's downloaded source is disposable and
# is absent from the next container even though compiled artifacts are mounted.
subprocess.run([sys.executable, 'tests/authentication/inventory.py',
                '--manifest', 'tests/blaud/Cargo.toml', '--write-source-inventory',
                'target/blaud/client-source-inventory.json'], cwd=root, check=True)
