#!/usr/bin/env python3
"""Exact native interrupt bytes through the real Terminal and owned PTYs."""
import ast
import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import tty
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
spec = importlib.util.spec_from_file_location('interrupt_matrix', ROOT / 'scripts/ssh-matrix.py')
sm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sm)
from ssh_absd import AbsdTarget
trace_spec = importlib.util.spec_from_file_location('interrupt_trace', Path(__file__).with_name('ssh_interrupt_test_trace.py'))
trace_module = importlib.util.module_from_spec(trace_spec)
trace_spec.loader.exec_module(trace_module)
generate = trace_module.generate

PROMPT = b'\x1b[?2004habsd$ '
PAUSE = b'\x1b[?2004h\x1b[?2004l'
RETAINED = b'^C\r\n' + PAUSE + PROMPT


def producer(payload):
    tty.setraw(0)
    os.write(1, b'READY\n')
    if os.read(0, 1) != b'\x03':
        return 7
    os.write(1, payload)
    return 0


class InterruptHandshake(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        configured = os.environ.get('ABSD_INTERRUPT_TRACE_WORK')
        if configured:
            work = Path(configured)
            work.mkdir(parents=True, exist_ok=False)
        else:
            temporary = tempfile.TemporaryDirectory(prefix='absd-interrupt-trace-')
            cls.addClassCleanup(temporary.cleanup)
            work = Path(temporary.name)
        cls.traces = generate(work)
        for trace in cls.traces:
            if trace != RETAINED:
                raise AssertionError(f'actual producer trace differs: {trace!r}')

    def exercise(self, payload, expected):
        target = AbsdTarget.__new__(AbsdTarget)
        term = sm.Terminal([sys.executable, "-B", "-I", str(Path(__file__).resolve()), '--producer', payload.hex()])
        verdicts = []
        matrix = type('Verdict', (), {'check': lambda self, name, ok, detail='': verdicts.append(ok)})()
        try:
            self.assertTrue(term.expect(b'READY\n', timeout=3))
            target.interrupt(matrix, term, 'controlled foreground command')
            self.assertEqual(verdicts, [expected], repr(payload))
            self.assertEqual(term.wait(timeout=3), 0)
            if expected:
                self.assertEqual(term.rest(), b'')
        finally:
            term.close()

    def test_retained_boundary_and_every_chunk_split(self):
        self.exercise(RETAINED, True)
        # Exercise real matching over all possible two-read boundaries too.
        target = AbsdTarget.__new__(AbsdTarget)
        for split in range(len(RETAINED) + 1):
            with self.subTest(split=split):
                term = sm.Terminal.__new__(sm.Terminal)
                term.shown = b'old banner'; term.mark = len(term.shown)
                chunks = iter([RETAINED[:split], RETAINED[split:]])
                def read(timeout):
                    try:
                        term.shown += next(chunks)
                        return True
                    except StopIteration:
                        return False
                term._read = read; term.type = lambda data: self.assertEqual(data, b'\x03')
                verdicts = []
                matrix = type('Verdict', (), {'check': lambda self, name, ok, detail='': verdicts.append(ok)})()
                target.interrupt(matrix, term, 'split sleep')
                self.assertEqual(verdicts, [True])
                self.assertEqual(term.rest(), b'')

    def test_controlled_boundary_refuses_missing_wrong_and_interposed_bytes(self):
        variants = [b'^C\r\n' + PROMPT, RETAINED[:-6], RETAINED.replace(b'absd$', b'other$'),
                    RETAINED.replace(PAUSE, b'\x1b[?2004h'),
                    RETAINED.replace(PAUSE, PAUSE + b'extra'),
                    b'prior' + RETAINED, RETAINED.replace(b'^C\r\n', b'^C\n'),
                    RETAINED.replace(PAUSE, PAUSE + PAUSE), RETAINED + b'extra', RETAINED + PROMPT]
        for payload in variants:
            with self.subTest(payload=payload):
                self.exercise(payload, False)

    def test_all_actual_callsites_consume_the_real_producer_trace(self):
        tree = ast.parse((ROOT/'scripts/ssh_absd.py').read_text())
        calls = sorted([n for n in ast.walk(tree) if isinstance(n, ast.Call)
                        and isinstance(n.func, ast.Attribute) and n.func.attr == 'interrupt'
                        and isinstance(n.func.value, ast.Name) and n.func.value.id == 'self'],
                       key=lambda n: n.lineno)
        self.assertEqual(len(calls), 4)
        for call, trace in zip(calls, self.traces):
            with self.subTest(line=call.lineno):
                term = sm.Terminal.__new__(sm.Terminal)
                term.shown = b''; term.mark = 0
                chunks = iter([trace])
                def read(timeout):
                    try:
                        term.shown += next(chunks)
                        return True
                    except StopIteration:
                        return False
                term._read = read
                term.type = lambda data: self.assertEqual(data, b'\x03')
                verdicts = []
                matrix = type('Verdict', (), {'check': lambda self, name, ok, detail='': verdicts.append(ok)})()
                target = AbsdTarget.__new__(AbsdTarget)
                expression = ast.Expression(body=call)
                eval(compile(ast.fix_missing_locations(expression), str(ROOT/'scripts/ssh_absd.py'), 'eval'),
                     {'self': target, 'matrix': matrix, 'term': term, 'second': term})
                self.assertEqual(verdicts, [True])
                self.assertEqual(term.rest(), b'')


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--producer':
        sys.exit(producer(bytes.fromhex(sys.argv[2])))
    unittest.main()
