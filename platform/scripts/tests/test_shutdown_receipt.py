"""The shutdown consumer must wait for guest-accepted bytes, never a sleep."""
import ast
import importlib.util
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
spec = importlib.util.spec_from_file_location('served_receipt', SCRIPTS / 'served-matrix.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class Receipt(unittest.TestCase):
    def run_receipt(self, samples, change_boot=False, missing=False, late=False):
        with tempfile.TemporaryDirectory() as directory:
            matrix = m.ServedMatrix.__new__(m.ServedMatrix)
            matrix.work = Path(directory)
            matrix.t = types.SimpleNamespace(proc=types.SimpleNamespace(pid=7, poll=lambda: None), boots=3)
            calls = []
            state = dict(exists=not missing, initial_ack=False, clock=0.0)
            values = iter(samples)
            def ssh(command, **kw):
                calls.append(command)
                if change_boot:
                    matrix.t.boots += 1
                if late:
                    state['clock'] = 0.2
                if command.startswith('cat > '):
                    state.update(exists=True, initial_ack=True)
                    return 0, b'', b''
                if not state['exists']:
                    return 1, b'', b'cat: not found'
                if state['initial_ack']:
                    state['initial_ack'] = False
                    return 0, b'', b''
                return 0, next(values), b''
            matrix.ssh = ssh
            if missing and hasattr(matrix, 'prepare_writer_path'):
                matrix.prepare_writer_path('inflight-current.txt', timeout=0.1)
            if late:
                with patch.object(m.time, 'monotonic', side_effect=lambda: state['clock']):
                    matrix.await_writer_receipt('inflight-current.txt', b'current-payload', timeout=0.1)
                return calls
            if hasattr(matrix, 'await_writer_receipt'):
                matrix.await_writer_receipt('inflight-current.txt', b'current-payload', timeout=0.1)
            else:
                # Execute the unchanged old acquisition boundary (sleep),
                # with virtual time; no guest receipt is consulted.
                tree = ast.parse((SCRIPTS / 'served-matrix.py').read_text())
                boundary = next(n for n in ast.walk(tree) if isinstance(n, ast.Expr)
                                and isinstance(n.value, ast.Call)
                                and isinstance(n.value.func, ast.Attribute)
                                and n.value.func.attr == 'sleep'
                                and n.lineno > 310 and n.lineno < 330)
                with patch.object(m.time, 'sleep'):
                    exec(compile(ast.Module(body=[boundary], type_ignores=[]), '<old-boundary>', 'exec'), vars(m))
            if hasattr(matrix, 'await_writer_receipt'):
                self.assertEqual(len(list(matrix.work.glob('*.stdout'))), len(calls))
            return calls

    def test_delayed_guest_acceptance(self):
        self.assertEqual(len(self.run_receipt([b'', b'current-', b'current-payload'])), 3)

    def test_missing_path_is_created_and_acknowledged_before_writer(self):
        self.run_receipt([b'current-payload'], missing=True)

    def test_receipt_after_deadline_is_indeterminate(self):
        with self.assertRaises(m.sm.Indeterminate):
            self.run_receipt([b'current-payload'], late=True)

    def test_stale_file_is_rejected(self):
        with self.assertRaises(m.sm.Failed):
            self.run_receipt([b'old-payload'])

    def test_reboot_during_receipt_is_rejected(self):
        with self.assertRaises(m.sm.Failed):
            self.run_receipt([b'current-payload'], change_boot=True)

    def test_incomplete_input_has_no_verdict(self):
        with self.assertRaises(m.sm.Indeterminate):
            self.run_receipt([b''] * 100)


if __name__ == '__main__':
    unittest.main()
