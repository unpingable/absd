"""Host controls for actual operator session selection; no SSH or guest.

The foreground substitute is a real owned echo child. Only SSH session/PTY
primitives and their policy clock are controlled; product expiry is separately
covered by the encrypted Connection tests and the later native deck.
"""
import importlib.util
import pathlib
import subprocess
import sys
import types
import unittest
from unittest.mock import patch

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('operator_matrix_idle', HERE / 'operator-matrix.py')
matrix = importlib.util.module_from_spec(spec)
spec.loader.exec_module(matrix)


class IdlePolicy(unittest.TestCase):
    def exercise(self, *, idle_seconds=45, idle_ends=True, prompt=True,
                 foreground_ends=False, echo_after=True):
        self.assertTrue(callable(getattr(matrix.OperatorMatrix, 'idle_sessions', None)),
                        'operator matrix needs distinct idle and foreground checks')
        clock = [0.0]
        trace, children = [], []
        real_popen, real_echo = subprocess.Popen, matrix.echo

        class Child:
            def __init__(self):
                program = ('import os\ncount=0\nwhile data:=os.read(0,4096):\n'
                           ' count+=1\n if count==1 or '+repr(echo_after)+': os.write(1,data)\n')
                self.child = real_popen([sys.executable, '-u', '-c', program],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.PIPE, bufsize=0)
                self.stdin, self.stdout, self.stderr = self.child.stdin, self.child.stdout, self.child.stderr
                children.append(self.child)
            @property
            def returncode(self): return self.child.returncode
            def wait(self, timeout=None):
                if not self.stdin.closed and timeout == 60:
                    trace.append('silent-foreground-bound')
                    if foreground_ends:
                        clock[0] += 45
                        self.child.terminate()
                        return self.child.wait(timeout=3)
                    clock[0] += 60
                    raise subprocess.TimeoutExpired('controlled foreground wait', timeout)
                return self.child.wait(timeout=3)
            def kill(self): self.child.kill()

        def start(argv, **kwargs):
            trace.append(('exec', argv))
            return Child()

        class Terminal:
            def wait_raw(self, timeout=60): return True
            def expect(self, value, timeout=60):
                trace.append(('prompt', value))
                return prompt
            def wait(self, timeout=60):
                trace.append(('idle-bound', timeout))
                clock[0] += idle_seconds if idle_ends else timeout
                return 255 if idle_ends else None
            def close(self): trace.append('terminal-closed')

        class Client:
            def base(self, key): return ['ssh-fixture', str(key)]
            def terminal(self, key):
                trace.append(('shell', str(key)))
                return Terminal()

        def check(name, okay, detail=''):
            trace.append(('check', name, okay))
            if not okay: raise AssertionError(name+': '+str(detail))

        instance = types.SimpleNamespace(client=Client(), op='owned-public-fixture', check=check)
        try:
            with patch.object(matrix.subprocess, 'Popen', side_effect=start), \
                 patch.object(matrix.time, 'monotonic', side_effect=lambda: clock[0]), \
                 patch.object(matrix, 'echo', side_effect=lambda p, token: real_echo(p, token, timeout=1)):
                matrix.OperatorMatrix.idle_sessions(instance)
        finally:
            for child in children:
                if child.poll() is None: child.kill()
                child.wait()
                for pipe in (child.stdin, child.stdout, child.stderr):
                    if not pipe.closed: pipe.close()
        return trace

    def test_idle_prompt_and_live_silent_exec_are_distinct(self):
        trace = self.exercise()
        self.assertIn(('exec', ['ssh-fixture', 'owned-public-fixture', '/bin/cat']), trace)
        self.assertIn(('shell', 'owned-public-fixture'), trace)
        self.assertIn(('prompt', matrix.ssh_absd.AbsdTarget.pty_prompt), trace)
        self.assertIn('silent-foreground-bound', trace)
        self.assertIn('terminal-closed', trace)

    def test_actual_idle_session_must_end_inside_original_window(self):
        for seconds, ends in ((20, True), (101, True), (100, False)):
            with self.subTest(seconds=seconds, ends=ends), self.assertRaises(AssertionError):
                self.exercise(idle_seconds=seconds, idle_ends=ends)

    def test_no_prompt_is_not_idle_evidence(self):
        with self.assertRaises(AssertionError): self.exercise(prompt=False)

    def test_foreground_idle_kill_or_lost_io_fails(self):
        with self.assertRaises(AssertionError): self.exercise(foreground_ends=True)
        with self.assertRaises(AssertionError): self.exercise(echo_after=False)


if __name__ == '__main__':
    unittest.main()
