#!/usr/bin/env python3
"""Scripted monitor, real PPM decode and whole-frame oracle; no guest."""
import hashlib
import importlib.util
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('laptop_capture', SCRIPTS / 'laptop-boot.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def frame(serial, code=0):
    width, height = 640, 260
    grid = m.fbcheck.model(serial, 80, 20, code)
    glyphs = m.font.glyphs()
    pixels = bytearray(m.fbcheck.rgb(m.fbcheck.NORMAL[1]) * width * height)
    for (col, row), (byte, (fg, bg)) in grid.items():
        bits = glyphs[byte] if byte is not None else [0] * 13
        for y in range(13):
            start = ((row * 13 + y) * width + col * 8) * 3
            pixels[start:start + 24] = b''.join(m.fbcheck.rgb(fg if bits[y] & (0x80 >> x) else bg) for x in range(8))
    return f'P6\n{width} {height}\n255\n'.encode() + pixels


SERIAL = (b'ABSD KERNEL BOOT\n'
          b'FRAMEBUFFER CONSOLE OK width=640 height=260 pitch=2560 bpp=32 rgb=8:8:8 columns=80 rows=20 scale=1 cursor=0 \n'
          b'ABSD BOOT OK\n')


class FixtureClock:
    """Scripted run slices advance fixture time; decoding consumes none."""

    def __init__(self):
        self.now = 0.0
        self.reads = 0

    def monotonic(self):
        self.reads += 1
        # A runaway guard only. Capture slices are sized for a fast burst (laptop-boot.py next_slice, about
        # 5 ms), so a 2 s timeout with no halt takes several hundred quiet slices.
        if self.reads > 4096:
            raise AssertionError('capture fixture did not advance its timeline')
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class Capture(unittest.TestCase):
    def fixture(self, directory, corrupt=False, halt_code=0):
        work = Path(directory)
        good = frame(SERIAL, halt_code)
        bad = bytearray(good)
        # A stable one-pixel mismatch is retained, never rescued by a new dump.
        bad[-3:] = b'\xff\x00\xff'
        state = dict(paused=False, dumps=0, commands=[], done=False)

        class Monitor:
            def __init__(self, path):
                pass
            def command(self, text):
                state['commands'].append(text)
                if text == 'stop':
                    state['paused'] = True
                elif text == 'cont':
                    state['paused'] = False
                elif text == 'info status':
                    return 'VM status: paused\n(qemu) '
                elif text.startswith('screendump '):
                    state['dumps'] += 1
                    # In normal mode only a forbidden fifth dump differs.
                    content = bytes(bad) if state['dumps'] > 4 or corrupt else good
                    Path(text.split(' ', 1)[1]).write_bytes(content)
                elif text == 'quit':
                    state['done'] = True
                return '(qemu) '

        def launch(argv, **kwargs):
            monitor = argv[argv.index('-monitor') + 1].split(',', 1)[0].removeprefix('unix:')
            Path(monitor).touch()
            return types.SimpleNamespace(poll=lambda: 0 if state['done'] else None,
                                         wait=lambda **kw: 0, kill=lambda: None)
        return work, good, state, Monitor, launch

    def test_terminal_capture_keeps_accepted_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            work, good, state, monitor, launch = self.fixture(directory)
            output = work / 'accepted.ppm'
            args = ['laptop-boot.py', '--iso', 'fixture.iso', '--log', str(work / 'suite.log'),
                    '--screen', str(output), '--timeout', '2']
            with patch.object(m.sys, 'argv', args), patch.object(m, 'Monitor', monitor), \
                 patch.object(m, 'profile_args', return_value=[]), patch.object(m.subprocess, 'Popen', side_effect=launch), \
                 patch.object(m, 'time', FixtureClock()):
                result = m.main()
            self.assertEqual(result, 0)
            self.assertEqual(hashlib.sha256(output.read_bytes()).hexdigest(), hashlib.sha256(good).hexdigest())
            self.assertEqual(state['dumps'], 4, state['commands'])
            last_dump = max(i for i, c in enumerate(state['commands']) if c.startswith('screendump '))
            self.assertNotIn('cont', state['commands'][last_dump + 1:])
            self.assertIn('info status', state['commands'])

    def test_missing_halt_still_times_out(self):
        with tempfile.TemporaryDirectory() as directory:
            work, good, state, monitor, launch = self.fixture(directory, halt_code=None)
            clock = FixtureClock()
            args = ['laptop-boot.py', '--iso', 'fixture.iso', '--log', str(work / 'suite.log'),
                    '--screen', str(work / 'accepted.ppm'), '--timeout', '2']
            with patch.object(m.sys, 'argv', args), patch.object(m, 'Monitor', monitor), \
                 patch.object(m, 'profile_args', return_value=[]), \
                 patch.object(m.subprocess, 'Popen', side_effect=launch), patch.object(m, 'time', clock):
                result = m.main()
            self.assertEqual(result, 1)
            self.assertGreaterEqual(clock.now, 2.0)
            self.assertTrue(state['done'], 'the fixture must still stop its producer')

    def test_host_decode_latency_is_not_fixture_time(self):
        # A deterministic scheduler-delay model, not a sleep or a retry.
        # The old wall clock loses its deadline before four stable frames.
        now = [0.0]
        def advance(seconds):
            now[0] += seconds
        host_clock = types.SimpleNamespace(monotonic=lambda: now[0], sleep=advance)
        original = m.Screen.decode
        def delayed(screen, path):
            rows = original(screen, path)
            advance(3.0)
            return rows
        with patch.object(m, 'time', host_clock), patch.object(m.Screen, 'decode', delayed):
            self.test_terminal_capture_keeps_accepted_snapshot()
        self.assertEqual(now[0], 12.0, 'all four real decodes must execute')

    def test_stable_bad_cell_fails_once(self):
        with tempfile.TemporaryDirectory() as directory:
            work, good, state, monitor, launch = self.fixture(directory)
            # Keep glyph-valid decoding possible; corrupt only the margin
            # (width has no margin), so use the accepted image's pixel oracle
            # directly and offer a later good image that must stay unused.
            good_path = work / 'good.ppm'
            good_path.write_bytes(good)
            rows = m.Screen().decode(good_path)
            target = work / 'bad.ppm'
            bad = bytearray(good)
            bad[-3:] = b'\xff\x00\xff'
            target.write_bytes(bad)
            calls = []
            original = m.fbcheck.check
            def check(*args):
                calls.append(args)
                return original(*args)
            # The custody helper must judge its preserved frame once, with
            # no monitor recapture to replace it with the supplied good one.
            with patch.object(m.fbcheck, 'check', side_effect=check):
                if hasattr(m, 'judge_capture'):
                    ok, reason = m.judge_capture(target, SERIAL, 0)
                else:
                    # Old main always takes a fresh dump after capture.
                    target.write_bytes(good)
                    ok, reason = m.fbcheck.check(m.fbcheck.read_ppm(target), SERIAL, 0)
            self.assertFalse(ok, reason)
            self.assertEqual(len(calls), 1)
            self.assertEqual(target.read_bytes(), bytes(bad))


if __name__ == '__main__':
    unittest.main()
