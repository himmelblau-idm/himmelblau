"""Check executable and data installation in generated Gentoo ebuilds."""

from pathlib import Path
import unittest

from scripts import gen_ebuild


class GentooLibexecTests(unittest.TestCase):
    def test_packaged_helpers_are_executable(self):
        ebuild = gen_ebuild.generate_ebuild(Path(__file__).resolve().parents[1])
        for source in (
            'target/release/himmelblau-greeter-browser',
            'src/qr-greeter/system/himmelblau-greeter-dispatch',
            'src/daemon/scripts/himmelblau-init-hsm-pin',
        ):
            with self.subTest(source=source):
                self.assertIn(f'exeinto "/usr/libexec"\n\tdoexe "${{S}}/{source}"', ebuild)
                self.assertNotIn(f'doins "${{S}}/{source}"', ebuild)

    def test_nested_rename_and_data_modes(self):
        commands = gen_ebuild.render_install_commands([
            {'source': 'tool', 'dest': '/usr/libexec/qa/renamed', 'mode': '0755'},
            {'source': 'config', 'dest': '/usr/libexec/qa/', 'mode': '0644'},
            {'source': 'note', 'dest': '/usr/libexec/qa/readme', 'mode': '644'},
        ])
        self.assertIn('exeinto "/usr/libexec/qa"\n\tnewexe "${S}/tool" "renamed"', commands)
        self.assertIn('insinto "/usr/libexec/qa"\n\tdoins "${S}/config"', commands)
        self.assertIn('insinto "/usr/libexec/qa"\n\tnewins "${S}/note" "readme"', commands)
