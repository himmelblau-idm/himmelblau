#!/bin/sh
set -eu
test -f /.dockerenv || { echo "Use a disposable Docker container" >&2; exit 1; }
rm -f /etc/yum.repos.d/*.repo
printf '[main]\nreposdir=/etc/yum.repos.d\n' >/etc/dnf/dnf.conf
printf '[base-fixture]\nname=Base fixture\nbaseurl=file:///fixtures/rpm-base\nenabled=1\ngpgcheck=1\nrepo_gpgcheck=1\ngpgkey=file:///fixtures/key.asc\n' >/etc/yum.repos.d/base-fixture.repo
rpm --import /fixtures/key.asc
python3 /tooling/collect_greeter_browser_rpms.py rocky9 el/9 /artifacts
python3 - <<'PY'
import json
from pathlib import Path
d=json.loads(Path('/artifacts/manifest.json').read_text())
assert d['provider']=='chromium', d
assert [p['name'] for p in d['packages']]==['lab-browser-runtime','chromium'], d
print('ACTUAL_NATIVE_COLLECTOR_PASSED',json.dumps(d,sort_keys=True))
PY
