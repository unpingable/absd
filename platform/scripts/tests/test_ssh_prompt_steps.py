#!/usr/bin/env python3
"""Drive both native shell drivers over a fresh real PTY, without a VM."""
import ast
import inspect
import textwrap
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import tty
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
spec = importlib.util.spec_from_file_location('ssh_matrix', ROOT / 'scripts/ssh-matrix.py')
matrix = importlib.util.module_from_spec(spec)
spec.loader.exec_module(matrix)
from ssh_absd import AbsdTarget


def producer(mode):
    tty.setraw(0)
    prompt = b'' if mode == 'reference' else b'\x1b[?2004habsd$ '
    os.write(1, prompt)
    for keys, echo in ((b'ech\x03', b'ech^C\r\n'), (b'\x03', b'^C\r\n')):
        if os.read(0, 1024) != keys:
            return 9
        os.write(1, echo + (b'' if mode in ('reference', 'missing-drain') else b'\x1b[?2004l'))
        time.sleep(.05)
        if mode == 'extra':
            os.write(1, b'unexpected')
        if mode != 'missing':
            os.write(1, prompt)
    if os.read(0, 1024) != b'sshtest sleep 1500\r':
        return 10
    os.write(1, b'sshtest sleep 1500\r\n' + (b'' if mode == 'reference' else b'\x1b[?2004l') + b'slept\r\n' + prompt)
    if os.read(0, 1024) != b'status\r':
        return 11
    os.write(1, b'status\r\n' + (b'' if mode == 'reference' else b'\x1b[?2004l') + b'0\r\n' + prompt)
    return 0


class PromptSteps(unittest.TestCase):
    def test_installed_banner_uses_the_served_art_and_release(self):
        target = AbsdTarget.__new__(AbsdTarget)
        target.root = ROOT
        target._release_id = "matrix-test"
        art = (ROOT / "served-core/motd.txt").read_bytes()
        self.assertEqual(target.pty_banner(), art.replace(b"\n", b"\r\n")
                         + b"Release: matrix-test\r\nAuthority is not ambient.\r\n\r\n")

    def test_exit_probe_reads_only_numeric_status(self):
        index = next(i for i, (keys, _) in enumerate(AbsdTarget.pty_shell_steps)
                     if keys == b'sshtest exit 5\r')
        self.assertEqual(AbsdTarget.pty_shell_steps[index + 1],
                         (b'echo $?\r', b'echo $?\r\n\x1b[?2004l5\r\n' + AbsdTarget.pty_prompt))

    def test_command_completion_echo(self):
        # Keep the whole Tab/Ctrl-U batch. The next ambiguous Tab waits
        # for the first bell so the second request must redraw the list.
        steps = AbsdTarget.pty_shell_steps
        start = next(i for i, (keys, _) in enumerate(steps) if keys.startswith(b'ifcX'))
        end = next(i for i, (keys, _) in enumerate(steps) if keys == b'w\x15')
        keys, expected = zip(*steps[start:end + 1])
        with tempfile.TemporaryDirectory() as work:
            binary = Path(work) / 'completion'
            subprocess.run(['rustc', '+1.95.0', '--edition=2024',
                            ROOT / 'scripts/fixtures/ssh_prompt_completion.rs',
                            '-o', binary], check=True)
            actual = subprocess.check_output([binary, *keys], timeout=5)
        self.assertEqual(actual.split(b'\0'), [*expected, b''])
        self.assertEqual(keys, (b'ifcX\x1b[D\t\x15', b'ifc X\x1b[D\x1b[D\t\x15',
                                b'p X\x1b[D\x1b[D\t', b'\t', b'w\x15'))

    def test_native_and_served_matrices_apply_home_policy_without_changing_reference(self):
        spec = importlib.util.spec_from_file_location('served_matrix', ROOT / 'scripts/served-matrix.py')
        served = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(served)
        cases = [
            (matrix, matrix.Matrix, AbsdTarget, '/home/operator'),
            (served.sm, served.ServedMatrix, served.ServedTarget, '/home/operator'),
            (matrix, matrix.Matrix, matrix.LinuxTarget, None),
        ]
        for owner, constructor, backend, expected in cases:
            with self.subTest(backend=backend.__name__):
                # Exercise the actual constructors, without keys or a guest.
                with mock.patch.object(owner, 'keygen', lambda path: path):
                    subject = constructor(backend.__new__(backend), Path('.'))
                self.assertEqual(subject.operator_home, expected)

    def exercise(self, driver, mode):
        subject = matrix.Matrix.__new__(matrix.Matrix)
        target = AbsdTarget.__new__(AbsdTarget)
        target.pty_prompt = b'' if mode == 'reference' else b'\x1b[?2004habsd$ '
        subject.t = target
        subject.check = lambda name, good, detail='': self.assertTrue(good, f'{name}: {detail}')
        term = matrix.Terminal([sys.executable, str(Path(__file__).resolve()), '--producer', mode])
        if driver == 'session-control':
            calls = ast.walk(ast.parse(textwrap.dedent(inspect.getsource(AbsdTarget.check_session_control))))
            prompt_echoes = {ast.literal_eval(call.args[2]): ast.literal_eval(call.args[3])
                            for call in calls if isinstance(call, ast.Call)
                            and isinstance(call.func, ast.Attribute) and call.func.attr == 'step'
                            and len(call.args) >= 4 and isinstance(call.args[2], ast.Constant)
                            and call.args[2].value in (b'ech\x03', b'\x03')}
        else:
            prompt_echoes = dict(AbsdTarget.pty_shell_steps)
            prompt_echoes[b"\x03"] = b"^C\r\n\x1b[?2004l"
        def step(keys, want):
            if mode != 'reference' and keys in (b'ech\x03', b'\x03'):
                want = prompt_echoes[keys]
            if driver == 'session-control':
                target.step(subject, term, keys, want, 'offline shell step', timeout=.3)
            else:
                self.assertTrue(subject.pty_shell_step(term, keys, want, timeout=.3))
        try:
            self.assertTrue(term.wait_raw(timeout=3))
            self.assertTrue(term.expect(target.pty_prompt, timeout=3))
            if mode not in ('exact', 'reference'):
                with self.assertRaises(AssertionError):
                    step(b'ech\x03', b'ech^C\r\n')
                return
            step(b'ech\x03', b'ech^C\r\n')
            step(b'\x03', b'^C\r\n')
            step(b'sshtest sleep 1500\r', b'sshtest sleep 1500\r\n' + (b'' if mode == 'reference' else b'\x1b[?2004l') + b'slept\r\n' + target.pty_prompt)
            step(b'status\r', b'status\r\n' + (b'' if mode == 'reference' else b'\x1b[?2004l') + b'0\r\n' + target.pty_prompt)
            self.assertEqual(term.wait(timeout=3), 0)
            self.assertEqual(term.rest(), b'')
        finally:
            term.close()

    def test_both_drivers_wait_for_each_prompt(self):
        for driver in ('interactive', 'session-control'):
            with self.subTest(driver=driver):
                self.exercise(driver, 'exact')

    def test_both_drivers_refuse_missing_prompt(self):
        for driver in ('interactive', 'session-control'):
            with self.subTest(driver=driver):
                self.exercise(driver, 'missing')

    def test_both_drivers_refuse_unexpected_output(self):
        for driver in ('interactive', 'session-control'):
            with self.subTest(driver=driver):
                self.exercise(driver, 'extra')

    def test_both_drivers_refuse_missing_mode_zero_drain(self):
        for driver in ('interactive', 'session-control'):
            with self.subTest(driver=driver):
                self.exercise(driver, 'missing-drain')

    def test_reference_shell_does_not_require_native_prompt(self):
        self.exercise('interactive', 'reference')


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--producer':
        sys.exit(producer(sys.argv[2]))
    unittest.main()
