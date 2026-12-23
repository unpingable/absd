#!/usr/bin/env python3
"""Test the console renderer and final-frame capture boundary."""
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('frame_fixture', SCRIPTS / 'test-laptop-capture.py')
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)
m = fixture.m.fbcheck


class Scroll(unittest.TestCase):
    def test_rust_frame_retains_ordered_suffix(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            library = work / 'libabsd_fbcon.rlib'
            renderer = work / 'framebuffer-capture'
            subprocess.run(
                ['rustc', '--edition=2024', '--crate-type=rlib', '--crate-name=absd_fbcon',
                 '-O', str(SCRIPTS.parent / 'fbcon/src/lib.rs'), '-o', library],
                check=True,
            )
            subprocess.run(
                ['rustc', '--edition=2024', '-O', '--extern', f'absd_fbcon={library}',
                 str(SCRIPTS / 'fixtures/framebuffer-capture.rs'), '-o', renderer],
                check=True,
            )
            for width, height, bpp, scale in ((1024, 768, 24, 1), (1920, 1080, 32, 2)):
                with self.subTest(width=width, height=height, bpp=bpp, scale=scale):
                    columns, rows = width // (8 * scale), height // (13 * scale)
                    summary = (f'FRAMEBUFFER CONSOLE OK width={width} height={height} pitch={width * (bpp // 8) + 64} '
                               f'bpp={bpp} rgb=8:8:8 columns={columns} rows={rows} scale={scale} \n')
                    diagnostics = [f'diagnostic {i:04d}'.encode() for i in range(3 * rows + 7)]
                    for i in range(0, len(diagnostics), 5):
                        diagnostics[i] = diagnostics[i].ljust(columns, b'#')
                    prompt = b'install> devices'
                    serial = b'ABSD KERNEL BOOT\n' + summary.encode() + b'\n'.join(diagnostics + [prompt])
                    expected = (diagnostics + [prompt])[-rows:]
                    grid = m.model(serial, columns, rows, None)
                    actual = [
                        bytes(grid.get((col, row), (None, None))[0] or 32 for col in range(columns)).rstrip()
                        for row in range(rows)
                    ]
                    self.assertEqual(actual, expected)
                    screen = work / 'scroll.ppm'
                    with screen.open('wb') as capture:
                        subprocess.run([renderer, str(width), str(height), str(bpp)], input=serial,
                                       stdout=capture, check=True)
                    ok, why = m.check(m.read_ppm(screen), serial, None)
                    self.assertTrue(ok, why)


class Capture(unittest.TestCase):
    def test_error_advice_follows_halt_in_fault_colours(self):
        advice = b'The system stopped after an error. Restart the computer.'
        for code in (1, 2):
            grid = m.model(b'', 80, 4, code)
            self.assertEqual([grid.get((x, 1)) for x in range(len(advice))],
                             [(byte, m.FAULT) for byte in advice])
        self.assertNotIn((0, 1), m.model(b'', 80, 4, 0))

    def exercise(self, mode):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            serial, screen = work / 'serial.log', work / 'frame.ppm'
            complete = fixture.SERIAL
            code = 0
            if mode == 'late-serial':
                complete += b'KERNEL FAULT vector=14 error=0 rip=1234 cr2=5678\n'
                code = 2
            good = fixture.frame(complete, code)
            bad = bytearray(good)
            bad[-3:] = b'\xff\x00\xff'
            screen.write_bytes(good)  # Must never satisfy this new execution.
            state = dict(commands=[], dumps=0, done=False)
            def launch(*a, **kw):
                serial.write_bytes(complete.split(b' error=')[0] if mode == 'late-serial' else complete)
                return types.SimpleNamespace(poll=lambda: 0 if state['done'] else None,
                                             wait=lambda **kw: 0, kill=lambda: None)
            def monitor(path, command):
                state['commands'].append(command)
                if command == 'info registers':
                    if mode == 'late-serial':
                        serial.write_bytes(complete)
                        return b'EIP=00101234 EFL=00000002 HLT=1\n(qemu) '
                    return b'RIP=0000000000101234 RFL=00000002 [-------] CPL=0 II=0 A20=1 SMM=0 HLT=1\n(qemu) '
                if command == 'info status':
                    return b'VM status: paused\n(qemu) '
                if command.startswith('screendump '):
                    state['dumps'] += 1
                    if mode != 'stale':
                        screen.write_bytes(bytes(bad) if mode == 'bad-then-good' and state['dumps'] == 1 else good)
                if command == 'quit':
                    state['done'] = True
                return b'(qemu) '
            args = ['framebuffer-check.py', '--iso', 'fixture.iso', '--serial', str(serial),
                    '--screen', str(screen), '--until', 'ABSD BOOT OK', '--halt-code', str(code), '--timeout', '0.6']
            with patch.object(m.sys, 'argv', args), patch.object(m.subprocess, 'Popen', side_effect=launch), \
                 patch.object(m, 'monitor', side_effect=monitor):
                m.main()
            return state

    def test_stable_bad_frame_cannot_be_rescued_by_later_good(self):
        with self.assertRaises(SystemExit):
            self.exercise('bad-then-good')

    def test_exact_good_frame_is_judged_once_after_completion(self):
        state = self.exercise('good')
        self.assertEqual(state['dumps'], 1)
        self.assertIn('info registers', state['commands'])
        self.assertIn('stop', state['commands'])
        self.assertIn('info status', state['commands'])

    def test_serial_suffix_is_acquired_after_terminal_halt(self):
        state = self.exercise('late-serial')
        self.assertEqual(state['dumps'], 1)

    def test_long_mode_register_format_and_conflicts(self):
        self.assertTrue(m.terminal_cpu(b'RIP=0000000000101234 RFL=00000002 [-------] CPL=0 II=0 A20=1 SMM=0 HLT=1'))
        self.assertFalse(m.terminal_cpu(b'RIP=0000000000101234 RFL=00000202 HLT=1'))
        self.assertFalse(m.terminal_cpu(b'RFL=00000002 HLT=0'))
        self.assertFalse(m.terminal_cpu(b'RFL=malformed HLT=1'))
        self.assertFalse(m.terminal_cpu(b'RFL=00000002 EFL=00000202 HLT=1'))
        self.assertFalse(m.terminal_cpu(b'RFL=00000002 HLT=1 HLT=0'))

    def test_interruptible_idle_halt_is_not_completion(self):
        if not hasattr(m, 'terminal_cpu'):
            self.fail('terminal CPU boundary missing')
        self.assertFalse(m.terminal_cpu(b'EFL=00000202 HLT=1'))
        self.assertFalse(m.terminal_cpu(b'EFL=00000002 HLT=0'))
        self.assertFalse(m.terminal_cpu(b'old unrelated response'))
        self.assertTrue(m.terminal_cpu(b'EFL=00000002 HLT=1'))

    def test_stale_screen_does_not_satisfy_new_execution(self):
        with self.assertRaises((SystemExit, FileNotFoundError)):
            self.exercise('stale')


if __name__ == '__main__':
    unittest.main()
