"""Bounded actual Linux output_blocked controls; optional source path argument."""
import ast
import hashlib
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest.mock import patch

source = pathlib.Path(sys.argv.pop(1)) if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parents[1] / 'ssh-matrix.py'
text = source.read_text()
node = next(n for n in ast.parse(text).body if isinstance(n, ast.ClassDef) and n.name == 'LinuxTarget')
node.body = [n for n in node.body if isinstance(n, ast.FunctionDef) and n.name == 'output_blocked']
class Indeterminate(Exception):
    pass
ns = dict(pathlib=pathlib, Indeterminate=Indeterminate)
exec(compile(ast.Module(body=[node], type_ignores=[]), str(source), 'exec'), ns)
print('method_sha256=' + hashlib.sha256(ast.unparse(node).encode()).hexdigest(), flush=True)

class BlockedTests(unittest.TestCase):
    def test_vocabulary_and_missing_observation(self):
        target = ns['LinuxTarget'](); target.proc = types.SimpleNamespace(pid=42)
        with tempfile.TemporaryDirectory(prefix='linux-blocked-') as work:
            matrix = types.SimpleNamespace(work=pathlib.Path(work))
            for channel, expected in [('pipe_write', True), ('anon_pipe_write', True), ('pipe_read', False), ('', False), ('0', False), ('new_pipe_write', False)]:
                with self.subTest(channel=channel), patch.object(pathlib.Path, 'read_text', side_effect=['7 (head) S 42', channel]):
                    self.assertEqual(target.output_blocked(matrix, '7', 'sample', 1), expected)
            for stat in ['7 (head) R 42', '7 (head) S 99']:
                with patch.object(pathlib.Path, 'read_text', side_effect=[stat, 'anon_pipe_write']):
                    self.assertFalse(target.output_blocked(matrix, '7', 'sample', 1))
            with patch.object(pathlib.Path, 'read_text', side_effect=FileNotFoundError()):
                self.assertFalse(target.output_blocked(matrix, '7', 'sample', 1))
            for stat in ['', '7 (head S 42', '7 (head)', '7 (head) S', '7 (head) S invalid']:
                with self.subTest(stat=stat), patch.object(pathlib.Path, 'read_text', side_effect=[stat, 'pipe_write']):
                    with self.assertRaises(Indeterminate): target.output_blocked(matrix, '7', 'malformed', 1)
            with patch.object(pathlib.Path, 'read_text', side_effect=['7 (head) S 42', FileNotFoundError()]):
                self.assertFalse(target.output_blocked(matrix, '7', 'vanished-wchan', 1))
            with patch.object(pathlib.Path, 'read_text', side_effect=PermissionError('unavailable')):
                with self.assertRaises(Indeterminate): target.output_blocked(matrix, '7', 'sample', 1)

    def test_real_owned_writer_and_draining(self):
        target = ns['LinuxTarget'](); target.proc = types.SimpleNamespace(pid=os.getpid())
        with tempfile.TemporaryDirectory(prefix='linux-blocked-') as work:
            matrix = types.SimpleNamespace(work=pathlib.Path(work))
            child = subprocess.Popen(['head', '-c', '8000000', '/dev/zero'], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    channel = pathlib.Path(f'/proc/{child.pid}/wchan').read_text().strip()
                    if channel in ('pipe_write', 'anon_pipe_write'): break
                    time.sleep(.01)
                print('kernel=' + os.uname().release + ' wchan=' + channel, flush=True)
                self.assertIn(channel, ('pipe_write', 'anon_pipe_write'))
                self.assertTrue(target.output_blocked(matrix, str(child.pid), 'real', 1))
                data, err = child.communicate(timeout=10)
                self.assertEqual((child.returncode, len(data), err), (0, 8000000, b''))
                self.assertFalse(target.output_blocked(matrix, str(child.pid), 'cleared', 1))
            finally:
                if child.poll() is None:
                    child.stdout.close(); child.stderr.close(); child.wait(timeout=10)
                print('owned producer reaped; temporary witness directory removed on exit', flush=True)

if __name__ == '__main__':
    unittest.main(verbosity=2)
