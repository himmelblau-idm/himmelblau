"""Shared, explicit installed-stack authentication scenario inventory."""
import json
from pathlib import Path

_cases = json.loads(Path(__file__).with_name('auth_smoke_scenarios.json').read_text())
SCENARIOS = {s['name']: s for s in _cases}
assert len(_cases) == len(SCENARIOS), 'duplicate authentication scenario'
assert {'normal', 'fallback'} <= SCENARIOS.keys(), 'baseline lifecycle scenarios missing'
assert all(s.get('driver', 'pam') in ('pam', 'daemon', 'sdk') for s in _cases), 'unknown authentication driver'

if __name__ == '__main__':
    print('\n'.join(SCENARIOS))
