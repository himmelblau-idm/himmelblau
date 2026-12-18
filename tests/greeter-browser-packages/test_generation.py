"""Check that OBS packages the same pre-install prerequisite as native builds."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class SpecTests(unittest.TestCase):
    def test_suse_preinst_propagates_failure_without_set_e(self):
        # OBS strips set -e. A later script fragment must not hide acquisition
        # failure or allow the new greeter to replace a working old version.
        with tempfile.TemporaryDirectory() as directory:
            temporary = Path(directory)
            for name, result in [('rpm', 1), ('acquire', 23)]:
                helper = temporary / name
                helper.write_text('#!/bin/sh\nexit %s\n' % result)
                helper.chmod(0o755)
            pre = (ROOT / 'src/qr-greeter/scripts/rpm-preinst').read_text()
            pre = '\n'.join(line for line in pre.splitlines()
                            if not line.startswith(('set -', '#!')))
            pre = pre.replace('/usr/libexec/himmelblau-qr-greeter-install-browser',
                              str(temporary / 'acquire'))
            result = subprocess.run(['/bin/sh', '-c', pre + '\necho continued\n', 'preinst', '1'],
                                    env={'PATH': str(temporary)}, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn('continued', result.stdout)

    def test_obs_suse_targets_include_an_installed_prerequisite(self):
        for target in ['sle15sp7', 'sle16', 'tumbleweed']:
            with self.subTest(target=target), tempfile.TemporaryDirectory() as directory:
                spec = Path(directory) / 'himmelblau.spec'
                subprocess.run([sys.executable, str(ROOT / 'scripts/gen_rpm_spec.py'),
                                '--root', str(ROOT), '--target', target,
                                '--output', str(spec)], check=True)
                text = spec.read_text()
                self.assertIn('%package -n himmelblau-qr-greeter-prereq', text)
                self.assertIn('%files -n himmelblau-qr-greeter-prereq', text)
                # Older SUSE may set _libexecdir=/usr/lib. The package must still
                # own the literal /usr/libexec path executed by greeter %pre.
                helper = '%{_prefix}/libexec/himmelblau-qr-greeter-install-browser'
                self.assertIn('install -m 0755 platform/rpm/greeter-prereq/install-browser %{buildroot}' + helper, text)
                self.assertIn('\n' + helper + '\n', text)
                self.assertIn('/usr/libexec/himmelblau-qr-greeter-install-browser || exit 1\nfi', text)
                self.assertIn('Requires:       /usr/bin/curl', text)
                self.assertIn('google-linux-signing-key.asc', text)


if __name__ == '__main__':
    unittest.main()
