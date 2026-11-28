#!/usr/bin/env python3
"""Negative controls for the portability serial verdict: a missing, doubled or
embedded marker, or a panic, must fail the cell; the complete log must pass."""

import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('portability_markers', HERE / 'portability-markers.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

# A plausible log shape: boot noise and fault-corpus lines around the markers.
COMPLETE = '\n'.join(['ABSD BOOT OK', 'USER INIT STARTED', 'FLT1 10 7 2 000000000000000e 0000008011fff000 0000000000000004']
                     + list(m.REQUIRED) + ['inherited crash record, launcher flags 0x0', '']) + '\n'


class PortabilityMarkers(unittest.TestCase):
    def run_cli(self, text):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'serial.log'
            path.write_text(text)
            return subprocess.run([sys.executable, '-I', str(HERE / 'portability-markers.py'), str(path)],
                                  capture_output=True, text=True).returncode

    def test_crash_record_and_fault_pc_are_required(self):
        self.assertIn('PORTABLE CRASH RECORD OK', m.REQUIRED)
        self.assertIn('PORTABLE FAULT PC OK', m.REQUIRED)

    def test_complete_log_passes(self):
        self.assertEqual(m.problems(COMPLETE), [])
        self.assertEqual(self.run_cli(COMPLETE), 0)

    def test_each_missing_marker_fails(self):
        for marker in m.REQUIRED:
            with self.subTest(marker=marker):
                text = COMPLETE.replace(marker + '\n', '')
                self.assertEqual(m.problems(text), [f'{marker}: count 0, want 1'])
                self.assertEqual(self.run_cli(text), 1)

    def test_doubled_marker_fails(self):
        text = COMPLETE + 'PORTABLE CRASH RECORD OK\n'
        self.assertEqual(m.problems(text), ['PORTABLE CRASH RECORD OK: count 2, want 1'])

    def test_marker_inside_another_line_does_not_count(self):
        text = COMPLETE.replace('PORTABLE CRASH RECORD OK\n', 'not PORTABLE CRASH RECORD OK\n')
        self.assertEqual(m.problems(text), ['PORTABLE CRASH RECORD OK: count 0, want 1'])

    def test_panic_fails_even_with_every_marker(self):
        self.assertEqual(m.problems(COMPLETE + 'ABSD PANIC at src/sched.rs\n'), ['ABSD PANIC in serial log'])
        self.assertEqual(self.run_cli(COMPLETE + 'ABSD PANIC\n'), 1)

    def test_the_qemu_target_applies_this_verdict(self):
        script = (HERE / 'portability-x86-test.sh').read_text()
        self.assertIn('python3 -I scripts/portability-markers.py "$output/serial.log"\n', script)
        self.assertNotIn("'PORTABLE ", script)

    def test_empty_log_fails_every_marker(self):
        self.assertEqual(len(m.problems('')), len(m.REQUIRED))


if __name__ == '__main__':
    unittest.main()
