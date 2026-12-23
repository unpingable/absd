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
    def test_scrolled_screen_preserves_an_interior_blank_row(self):
        last = ['pending', '', 'latest', 'ABSD HALT code=0']
        frames = iter([
            ['ABSD KERNEL BOOT', 'old', 'second', 'pending'],
            ['second', 'pending', '', 'latest'],
            last, last, last, last,
        ])
        screen = types.SimpleNamespace(rows=4, decode=lambda path: next(frames, last))

        def command(text):
            if text.startswith('screendump '):
                Path(text.split(' ', 1)[1]).write_bytes(b'fixture')
            return 'VM status: paused\n(qemu) '

        monitor = types.SimpleNamespace(command=command)
        with tempfile.TemporaryDirectory() as directory, patch.object(m, 'time', FixtureClock()):
            rows, code, gaps, _ = m.capture(monitor, screen, Path(directory), 0.05, 'scroll')
        self.assertEqual((code, gaps), (0, 0))
        self.assertEqual(rows, ['ABSD KERNEL BOOT', 'old', 'second', *last])

    def test_partial_scroll_is_never_decoded_even_when_every_glyph_is_valid(self):
        self.scroll_during_capture(1)

    def test_partial_scroll_held_across_short_resumes_is_never_committed(self):
        # A stopped vCPU can have done no visible work since the last
        # cont. The middle of a top-down repaint can look like valid text.
        for repeats in (2, 3):
            with self.subTest(repeats=repeats):
                self.scroll_during_capture(repeats)

    def scroll_during_capture(self, repeats):
        # Two dumps without an intervening cont would freeze the torn frame.
        frames = [b'boot'] * 4 + [b'splice'] * repeats + [b'scrolled'] * 4 + [b'halt']
        rows = {
            b'boot': ['ABSD KERNEL BOOT', 'one', 'two', 'three'],
            b'splice': ['one', 'two', 'two', 'three'],
            b'scrolled': ['one', 'two', 'three', 'four'],
            b'halt': ['two', 'three', 'four', 'ABSD HALT code=0'],
        }
        index = 0
        decoded = []

        def command(text):
            nonlocal index
            if text == 'cont':
                index = min(index + 1, len(frames) - 1)
            elif text.startswith('screendump '):
                Path(text.split(' ', 1)[1]).write_bytes(frames[index])
            return 'VM status: paused\n(qemu) '

        def decode(path):
            decoded.append(path.read_bytes())
            return rows[decoded[-1]]

        with tempfile.TemporaryDirectory() as directory, patch.object(m, 'time', FixtureClock()):
            result = m.capture(types.SimpleNamespace(command=command), types.SimpleNamespace(rows=4, decode=decode),
                               Path(directory), 0.1, 'scroll')
        self.assertNotIn(b'splice', decoded)
        self.assertIn(b'scrolled', decoded)
        self.assertEqual(result[:3], (['ABSD KERNEL BOOT', 'one', *rows[b'halt']], 0, 0))

    def test_refusal_recognizes_halt_and_excludes_screen_only_advice(self):
        with tempfile.TemporaryDirectory() as directory:
            work, _, _, monitor, launch = self.fixture(directory, halt_code=1)
            args = ['laptop-boot.py', '--iso', 'fixture.iso', '--log', str(work / 'refuse.log'),
                    '--screen', str(work / 'refuse.ppm'), '--timeout', '0.1']
            with patch.object(m.sys, 'argv', args), patch.object(m, 'Monitor', monitor), \
                 patch.object(m, 'profile_args', return_value=[]), patch.object(m.subprocess, 'Popen', side_effect=launch), \
                 patch.object(m, 'time', FixtureClock()):
                self.assertEqual(m.main(), 0)
            self.assertEqual((work / 'refuse.log').read_text().splitlines()[-1], 'ABSD BOOT OK')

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
                    # In normal mode only a forbidden sixth dump differs.
                    content = bytes(bad) if state['dumps'] > 5 or corrupt else good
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
            self.assertEqual(state['dumps'], 5, state['commands'])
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

    def typing_run(self, directory, guest_types, receipt=False, first_row='>', option='--type'):
        """A shell-shaped guest whose screen advances only as whole typed lines arrive.

        receipt: as the kernel does, the first blocked read draws SHELL CONSOLE
        BLOCKED under the prompt, and init's line follows it on the same screen."""
        work = Path(directory)
        prompt = SERIAL + b'absd shell\n> ' + (b'\nSHELL CONSOLE BLOCKED\nINIT SPAWN OK\n' if receipt else b'')
        answered = prompt + b'user-B: hello\n> '
        screens = [frame(prompt, None), frame(answered, None), frame(answered + b'shell: bye\n', 0)]
        lines = [['h', 'e', 'l', 'l', 'o', 'minus', 'b', 'ret'], ['q', 'u', 'i', 't', 'ret']]
        state = dict(paused=False, keys=[], while_paused=0, done=False)

        class Monitor:
            def __init__(self, path):
                pass
            def command(self, text):
                if text == 'stop':
                    state['paused'] = True
                elif text == 'cont':
                    state['paused'] = False
                elif text == 'info status':
                    return 'VM status: paused\n(qemu) '
                elif text.startswith('sendkey '):
                    _, key, hold = text.split(' ')
                    assert hold == str(m.KEY_HOLD_MS)
                    # QEMU drops input sent to a stopped machine.
                    if state['paused']:
                        state['while_paused'] += 1
                    else:
                        state['keys'].append(key)
                elif text.startswith('screendump '):
                    typed = 0
                    if guest_types:
                        for line in lines:
                            if state['keys'][sum(map(len, lines[:typed])):][:len(line)] == line:
                                typed += 1
                    Path(text.split(' ', 1)[1]).write_bytes(screens[typed])
                elif text == 'quit':
                    state['done'] = True
                return '(qemu) '

        def launch(argv, **kwargs):
            monitor = argv[argv.index('-monitor') + 1].split(',', 1)[0].removeprefix('unix:')
            Path(monitor).touch()
            return types.SimpleNamespace(poll=lambda: 0 if state['done'] else None,
                                         wait=lambda **kw: 0, kill=lambda: None)
        args = ['laptop-boot.py', '--iso', 'fixture.iso', '--log', str(work / 'typed.log'), '--timeout', '2',
                option, f'{first_row}=hello-b\\n', option, '>=quit\\n']
        with patch.object(m.sys, 'argv', args), patch.object(m, 'Monitor', Monitor), \
             patch.object(m, 'profile_args', return_value=[]), patch.object(m.subprocess, 'Popen', side_effect=launch), \
             patch.object(m, 'time', FixtureClock()):
            result = m.main()
        return result, state, lines, (work / 'typed.log')

    def test_typing_answers_each_prompt_once_while_the_guest_runs(self):
        with tempfile.TemporaryDirectory() as directory:
            result, state, lines, log = self.typing_run(directory, guest_types=True)
            self.assertEqual(result, 0)
            self.assertEqual(state['keys'], lines[0] + lines[1])
            self.assertEqual(state['while_paused'], 0)
            text = log.read_text().splitlines()
            # The shell does not echo: its output starts on the prompt's row.
            self.assertIn('> user-B: hello', text)
            self.assertEqual(text[-1], '> shell: bye')

    def test_trigger_row_followed_by_other_output_still_fires(self):
        # The receipt is not the newest row (init's line follows it): the step
        # fires on a matching row anywhere since the last step, once.
        with tempfile.TemporaryDirectory() as directory:
            result, state, lines, log = self.typing_run(directory, guest_types=True, receipt=True,
                                                        first_row='SHELL CONSOLE BLOCKED', option='--type-after')
            self.assertEqual(result, 0)
            self.assertEqual(state['keys'], lines[0] + lines[1])
            self.assertEqual(state['while_paused'], 0)

    def test_receipt_row_is_not_newest_for_plain_type(self):
        # --type answers the current prompt only: the receipt, followed by
        # init's line, is never the newest row, so nothing is typed.
        with tempfile.TemporaryDirectory() as directory:
            result, state, lines, log = self.typing_run(directory, guest_types=True, receipt=True,
                                                        first_row='SHELL CONSOLE BLOCKED')
            self.assertEqual(result, 1)
            self.assertEqual(state['keys'], [])

    def test_stale_prompt_does_not_answer_plain_type(self):
        # Codex REJECT finding 8: an old prompt earlier in the transcript,
        # with later non-prompt rows showing, must not fire a first --type step.
        with tempfile.TemporaryDirectory() as directory:
            result, state, lines, log = self.typing_run(directory, guest_types=True, receipt=True)
            self.assertEqual(result, 1)
            self.assertEqual(state['keys'], [])

    def test_row_that_never_appears_types_nothing(self):
        with tempfile.TemporaryDirectory() as directory:
            result, state, lines, log = self.typing_run(directory, guest_types=True, receipt=True,
                                                        first_row='NEVER SHOWN', option='--type-after')
            self.assertEqual(result, 1)
            self.assertEqual(state['keys'], [])

    def test_prompt_that_never_moves_is_typed_at_once_and_fails(self):
        # A keyboard that does not work: the first line goes in, nothing changes, and the still-showing
        # prompt must not be taken for the second step's.
        with tempfile.TemporaryDirectory() as directory:
            result, state, lines, log = self.typing_run(directory, guest_types=False)
            self.assertEqual(result, 1)
            self.assertEqual(state['keys'], lines[0])
            self.assertEqual(state['while_paused'], 0)


if __name__ == '__main__':
    unittest.main()
