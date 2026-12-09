#!/usr/bin/env python3
"""Host controls for informational pages in the actual rendered manual payload."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import operator_image as oi
import ssh_absd

ROOT = Path(__file__).resolve().parent.parent
SECTIONS = ('1', '8', '6', '2', '3', '5', '7', '4', '9')


class RenderedCatalogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files = dict(ssh_absd.manual(ROOT))
        cls.index = cls.files['/share/man/whatis'].decode('ascii').splitlines()

    def lookup(self, name):
        for section in SECTIONS:
            page = self.files.get(f'/share/man/cat{section}/{name}.0')
            if page is not None:
                return page.decode('ascii')
        return None

    def reverse_lookup(self, word):
        return [line for line in self.index if word.lower() in line.lower()]

    def test_absent_unix_commands_resolve_to_informational_pages(self):
        for name in ('chmod', 'chown'):
            with self.subTest(command=name):
                page = self.lookup(name)
                self.assertIsNotNone(page, f'man {name} found no shipped page')
                for heading in ('STATUS', 'WHY', 'CURRENTLY AVAILABLE', 'PLANNED', 'SEE ALSO'):
                    self.assertIn(heading, page)
                self.assertIn('Not provided as an ABSD executable.', page)
                self.assertIn('FSD', page)
                self.assertIn('planned', page)
                self.assertRegex(page, r'not\s+currently\s+available')

    def test_snapshot_alternatives_resolve_without_executables(self):
        for name, reference in (('free', 'sysinfo(1)'),):
            with self.subTest(name=name):
                page = self.lookup(name)
                self.assertIsNotNone(page)
                self.assertIn('Not provided as an ABSD executable.', page)
                self.assertIn(reference, page)
                self.assertNotIn(name, oi.command_names())
                self.assertTrue(any(line.startswith(f'{name}(1) - ') for line in self.index))
        for name in ('ls', 'sysinfo', 'top', 'du'):
            self.assertIsNotNone(self.lookup(name))

    def test_reverse_lookup_finds_native_access_direction(self):
        matches = self.reverse_lookup('native filesystem access')
        self.assertIn('chmod(1) - explain absent Unix permission commands and native filesystem access', matches)
        self.assertIn('chown(1) - explain absent Unix ownership commands and native filesystem access', matches)

    def test_unix_lookup_guidance_survives_rendering(self):
        guidance = {
            'chmod': ('ro df', 'shell handles redirections', 'tar(1) -x'),
            'chown': ('ro and nofs', 'transfer custody'),
            'free': ('memory: unknown', 'status 1'),
            'top': ('ps(1)', 'CPU time'),
            'ps': ('/bin/ps', 'earlier rows may already have been printed'),
        }
        for name, phrases in guidance.items():
            with self.subTest(page=name):
                page = self.lookup(name)
                self.assertIsNotNone(page)
                text = ' '.join(page.split())
                for phrase in phrases:
                    self.assertIn(phrase, text)
                self.assertTrue(any(line.startswith(f'{name}(1) - ') for line in self.index))

    def test_unknown_command_has_no_manual_or_reverse_lookup(self):
        self.assertIsNone(self.lookup('absd-no-such-command'))
        self.assertEqual(self.reverse_lookup('absd-no-such-command'), [])

    def test_informational_pages_do_not_install_commands(self):
        names = oi.command_names(https_document=True, private_https_fetch=True)
        self.assertIn('top', names)
        self.assertIn('du', names)
        for name in ('chmod', 'chown', 'free'):
            with self.subTest(command=name):
                self.assertNotIn(name, names)
                self.assertFalse((ROOT / 'commands' / name).exists())


if __name__ == '__main__':
    unittest.main()
