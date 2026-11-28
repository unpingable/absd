"""Force serialized and stale schedules through the real overlap consumer."""
import ast
import importlib.util
import pathlib
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
spec = importlib.util.spec_from_file_location('ssh_matrix_overlap', SCRIPTS / 'ssh-matrix.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def legacy_overlap(matrix):
    """Exercise the pre-repair consumer unchanged for the red run."""
    tree = ast.parse((SCRIPTS / 'ssh-matrix.py').read_text())
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'Matrix')
    run = next(n for n in cls.body if isinstance(n, ast.FunctionDef) and n.name == 'run')
    start = next(i for i, n in enumerate(run.body) if isinstance(n, ast.Assign)
                 and any(isinstance(t, ast.Name) and t.id == 'slow' for t in n.targets))
    end = next(i for i in range(start, len(run.body)) if isinstance(run.body[i], ast.Expr)
               and isinstance(run.body[i].value, ast.Call)
               and any(isinstance(a, ast.Constant) and a.value == 'SSH SESSION OK' for a in run.body[i].value.args))
    code = compile(ast.Module(body=run.body[start:end], type_ignores=[]), '<old-overlap>', 'exec')
    exec(code, vars(m), {'self': matrix, 't': matrix.t})


class Overlap(unittest.TestCase):
    def exercise(self, mode):
        with tempfile.TemporaryDirectory() as directory:
            matrix = m.Matrix.__new__(m.Matrix)
            matrix.work = pathlib.Path(directory)
            matrix.op = 'fixture-key'
            matrix.checks = 0
            # The local process implements the remote cat session. Serialized
            # mode finishes it before serving quick; stale mode echoes old bytes.
            program = ("import sys\nfor line in sys.stdin.buffer:\n"
                       " sys.stdout.buffer.write(line); sys.stdout.buffer.flush()\n")
            if mode == 'stale':
                program = "import sys; sys.stdin.buffer.readline(); print('old-execution', flush=True); sys.stdin.buffer.read()"
            if mode == 'remote-ended':
                remote = "import sys; sys.stdout.buffer.write(sys.stdin.buffer.readline()); sys.stdout.buffer.flush()"
                program = ("import sys, subprocess; "
                           "r=subprocess.Popen([sys.executable, '-c', " + repr(remote) + "], stdin=subprocess.PIPE, stdout=subprocess.PIPE); "
                           "r.stdin.write(sys.stdin.buffer.readline()); r.stdin.close(); "
                           "reply=r.stdout.readline(); r.wait(); "
                           "sys.stdout.buffer.write(reply); sys.stdout.buffer.flush(); sys.stdin.buffer.read()")
            target = types.SimpleNamespace(proc=types.SimpleNamespace(pid=101, poll=lambda: None),
                                           boots=7, cat_stdin='cat', settle=0, sleep_command=lambda n: 'sleep')
            matrix.t = target
            processes = []
            popen = subprocess.Popen

            def launch(*args, **kwargs):
                if not hasattr(matrix, 'concurrent_sessions'):
                    p = popen([sys.executable, '-c', 'pass'], **kwargs)
                else:
                    p = popen([sys.executable, '-c', program], **kwargs)
                processes.append(p)
                return p

            matrix.client = types.SimpleNamespace(base=lambda key: ['fixture'])

            def quick(*args, **kwargs):
                if mode == 'serialized':
                    p = processes[0]
                    if p.stdin:
                        p.stdin.close()
                    p.wait(timeout=2)
                if mode == 'reboot':
                    target.boots += 1
                return 0, b'quick\n', b''

            matrix.ssh = quick
            try:
                with patch.object(m.subprocess, 'Popen', side_effect=launch):
                    if hasattr(matrix, 'concurrent_sessions'):
                        matrix.concurrent_sessions(timeout=0.2)
                    else:
                        legacy_overlap(matrix)
            finally:
                for p in processes:
                    if p.poll() is None:
                        p.kill()
                    p.wait()
                    for stream in (p.stdin, p.stdout, p.stderr):
                        if stream and not stream.closed:
                            stream.close()

    def test_witnessed_overlap(self):
        self.exercise('overlap')

    def test_serialized_server_cannot_pass(self):
        with self.assertRaises(m.Failed):
            self.exercise('serialized')

    def test_stale_challenge_cannot_pass(self):
        with self.assertRaises(m.Failed):
            self.exercise('stale')

    def test_remote_child_ended_with_client_completion_delayed(self):
        with self.assertRaises(m.Failed):
            self.exercise('remote-ended')

    def test_different_boot_cannot_pass(self):
        with self.assertRaises(m.Failed):
            self.exercise('reboot')


if __name__ == '__main__':
    unittest.main()
