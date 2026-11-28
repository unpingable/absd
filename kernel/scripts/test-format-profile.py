#!/usr/bin/env python3
"""Exercise the real make recipe's profile selection without building a VM."""
import os
from pathlib import Path
import re
import subprocess
import unittest

ROOT = Path(__file__).resolve().parent.parent

class FormatProfile(unittest.TestCase):
    def selected(self, step, *, ambient='', explicit=None, old_ambient='', env_override=False):
        env = dict(os.environ, ABSD_FORMAT_IMPORT=ambient, FORMAT_IMPORT=old_ambient)
        command = ['make', '--no-print-directory', '-n', 'external-build', f'DURABLE_STEP={step}']
        if env_override:
            command.append('-e')
        if explicit is not None:
            command.append('ABSD_FORMAT_IMPORT=' + explicit)
        result = subprocess.run(command, cwd=ROOT, env=env, check=True, capture_output=True, text=True)
        values = re.findall(r'ABSD_FORMAT_IMPORT="([^"]*)"', result.stdout)
        self.assertEqual(len(values), 1, result.stdout)
        return values[0]

    def test_only_explicit_first_step_is_admitted(self):
        self.assertEqual(self.selected(1, explicit='1'), '1')
        self.assertEqual(self.selected(2, explicit='1'), '')
        self.assertEqual(self.selected(0, explicit='1'), '')

    def test_ambient_flags_cannot_enable_other_step_one_callers(self):
        # These callers provide a step but no format-profile command argument.
        # Prove their shared real make boundary rejects both environment names,
        # including make -e rather than mocking each Python subprocess call.
        for override in (False, True):
            with self.subTest(make_e=override):
                self.assertEqual(self.selected(1, ambient='1', old_ambient='1', env_override=override), '')

if __name__ == '__main__': unittest.main()
