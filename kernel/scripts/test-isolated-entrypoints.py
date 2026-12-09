#!/usr/bin/env python3
"""Load sibling-importing oracles under the flags in their real callers."""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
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
    def test_bsp_suite_runner_passes_the_configured_peak_to_the_oracle(self):
        caller = ROOT / CALLERS['check-smp-bsp-pressure.py']
        commands = [line for line in caller.read_text().splitlines()
                    if line.startswith('python3 -I scripts/check-smp-bsp-pressure.py ')]
        self.assertEqual(len(commands), 1)
        expected_peak = subprocess.check_output(
            [sys.executable, '-I', 'scripts/kernel_capacities.py'],
            cwd=ROOT, text=True, timeout=30).strip()
        # Record the shell-expanded arguments and let the real oracle parse them.
        capture = """
out=$1
cpus=2
python3() {
    if [ "$2" = scripts/check-smp-bsp-pressure.py ]; then
        printf '%s\\000' "$@" > "$out/oracle.argv"
    fi
    command python3 "$@"
}
"""
        with tempfile.TemporaryDirectory() as output:
            result = subprocess.run(
                ['sh', '-e', '-c', capture + commands[0],
                 'bsp-oracle-call', output],
                cwd=ROOT, capture_output=True, text=True, timeout=30)
            argv = (Path(output) / 'oracle.argv').read_bytes().split(b'\0')[:-1]
            self.assertEqual(argv.count(b'--expected-peak'), 1, argv)
            peak_index = argv.index(b'--expected-peak')
            self.assertEqual(argv[peak_index + 1:peak_index + 2], [expected_peak.encode()])
            self.assertEqual(argv.count(b'--kernel'), 1, argv)
            kernel_index = argv.index(b'--kernel')
            self.assertEqual(argv[kernel_index + 1:kernel_index + 2],
                             [os.fsencode(Path(output) / 'iso/boot/absd-kernel')])
            diagnostic = (Path(output) / 'oracle.log').read_text()
            self.assertEqual(result.returncode, 1, diagnostic)
            self.assertIn('FileNotFoundError', diagnostic)
            self.assertIn(str(Path(output) / 'serial.log'), diagnostic)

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
