"""Use a real pipe-blocked writer and force missing/isolation/stale premises."""
import ast
import importlib.util
from pathlib import Path
import os
import json
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import ssh_absd
spec = importlib.util.spec_from_file_location('ssh_backpressure', SCRIPTS / 'ssh-matrix.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class Backpressure(unittest.TestCase):
    def exercise(self, mode):
        with tempfile.TemporaryDirectory() as directory:
            matrix = m.Matrix.__new__(m.Matrix)
            matrix.work = Path(directory)
            matrix.op = 'fixture'
            matrix.checks = 0
            processes = []
            popen = subprocess.Popen
            size = 1_000_000
            def launch(*args, **kwargs):
                p = popen([sys.executable, '-c', f'import os; os.write(1, bytes({size}))'], **kwargs)
                processes.append(p)
                return p
            def children():
                return {str(p.pid): 'server' for p in processes if p.poll() is None}
            def blocked(matrix, pid, nonce, timeout):
                raw = Path(f'/proc/{pid}/wchan').read_text()
                matrix.work.joinpath(f'blocked-{nonce}.txt').write_text(raw)
                if mode == 'stale':
                    raise m.Indeterminate('INDETERMINATE: stale blocked observation')
                if mode == 'never-blocked':
                    return False
                return raw.strip() == 'pipe_write'
            matrix.t = types.SimpleNamespace(
                proc=types.SimpleNamespace(pid=101, poll=lambda: None), boots=1, settle=0,
                backpressure_bytes=size, large_output=lambda n: 'output',
                backpressure_children=children, output_blocked=blocked,
                check_memory_bound=lambda matrix: None)
            matrix.client = types.SimpleNamespace(base=lambda key: ['fixture'])
            matrix.ssh = lambda *a, **kw: ((1, b'', b'not isolated') if mode == 'no-isolation'
                                         else (0, b'alive\n', b''))
            try:
                with patch.object(m.subprocess, 'Popen', side_effect=launch):
                    if hasattr(matrix, 'slow_reader_isolation'):
                        matrix.slow_reader_isolation(timeout=0.15)
                    else:
                        tree = ast.parse((SCRIPTS / 'ssh-matrix.py').read_text())
                        cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'Matrix')
                        run = next(n for n in cls.body if isinstance(n, ast.FunctionDef) and n.name == 'run')
                        start = next(i for i, n in enumerate(run.body) if isinstance(n, ast.Assign)
                                     and any(isinstance(t, ast.Name) and t.id == 'size' for t in n.targets)
                                     and isinstance(n.value, ast.Attribute) and n.value.attr == 'backpressure_bytes')
                        end = next(i for i in range(start, len(run.body)) if isinstance(run.body[i], ast.Expr)
                                   and isinstance(run.body[i].value, ast.Call)
                                   and isinstance(run.body[i].value.func, ast.Attribute)
                                   and run.body[i].value.func.attr == 'check_memory_bound')
                        exec(compile(ast.Module(body=run.body[start:end + 1], type_ignores=[]), '<old-backpressure>', 'exec'),
                             vars(m), dict(self=matrix, t=matrix.t))
            finally:
                for p in processes:
                    if p.poll() is None:
                        p.kill()
                    p.wait()
                    for stream in (p.stdout, p.stderr):
                        if stream:
                            stream.close()

    def test_pipe_blocked_producer_and_independent_probe(self):
        self.exercise('positive')

    def test_never_blocked_is_indeterminate(self):
        with self.assertRaises(m.Indeterminate):
            self.exercise('never-blocked')

    def test_no_isolation_cannot_pass(self):
        with self.assertRaises(m.Failed):
            self.exercise('no-isolation')

    def test_stale_observation_cannot_pass(self):
        with self.assertRaises(m.Indeterminate):
            self.exercise('stale')


if __name__ == '__main__':
    unittest.main()
