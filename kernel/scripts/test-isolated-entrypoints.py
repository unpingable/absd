#!/usr/bin/env python3
"""Load sibling-importing oracles under the flags in their real callers."""
import os
from pathlib import Path
import re
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
CALLERS = {
    'test-capacity-oracles.py': 'Makefile',
    'test-logd-admission.py': 'Makefile',
    'semantic-differential.py': 'Makefile',
    'check-smp-app-scale.py': 'scripts/smp-app-scale-run.sh',
    'check-smp-bsp-pressure.py': 'scripts/smp-bsp-pressure-run.sh',
    'check-smp-nway-startup.py': 'scripts/smp-nway-startup-run.sh',
}


class CallerImports(unittest.TestCase):
    def test_local_imports_under_caller_flags(self):
        for script, caller in CALLERS.items():
            pattern = (r'\bpython3((?:\s+-[A-Za-z]+)*)\s+scripts/' +
                       re.escape(script) + r'(?=\s|$)')
            matches = re.findall(pattern, (ROOT / caller).read_text())
            self.assertTrue(matches, f'no caller found: {caller}: {script}')
            for options in sorted(set(matches)):
                with self.subTest(script=script, caller=caller, flags=options):
                    path = ROOT / 'scripts' / script
                    # runpy leaves -I's sys.path intact and does not enter main:
                    # importing a runner here must never start its producer.
                    program = ('import runpy, sys; sys.argv = [' + repr(str(path)) +
                               ']; runpy.run_path(' + repr(str(path)) +
                               ", run_name='caller_import_probe')")
                    result = subprocess.run(
                        [sys.executable, *options.split(), '-c', program],
                        cwd=ROOT, env=dict(os.environ, PYTHONOPTIMIZE='1'),
                        capture_output=True, text=True, timeout=30)
                    self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == '__main__':
    unittest.main()
