"""Force SSH projection to lag an unrelated successful FSD sync."""
import importlib.util
from pathlib import Path
import subprocess
import sys
import os
import ast
import tempfile
import types
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import sshd_projection
sys.path.insert(0, str(Path(__file__).resolve().parent))
from projection_completion_fixture import completion
spec = importlib.util.spec_from_file_location('recovery_projection', SCRIPTS / 'survival-recovery.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
if os.environ.get('PROJECTION_OLD_CONSUMER'):
    old = subprocess.check_output(['git','show','a9a3b80b:scripts/survival-recovery.py'],text=True)
    fn=next(n for n in ast.parse(old).body if isinstance(n,ast.FunctionDef) and n.name=='serve_and_check')
    scope={}
    exec(compile(ast.Module(body=[fn],type_ignores=[]),'<original-recovery>','exec'),vars(m),scope)
    m.serve_and_check=scope['serve_and_check']
BOOT = '1' * 32
MARKER = bytes(range(32))
EXPORT = f'J1 {BOOT} 7 0 6 service.sshd 0 0 pid=5 stream=stdout SSH RECOVERY streak=0\\x0a\n'.encode()


class Projection(unittest.TestCase):
    def run_consumer(self, disposition='covered', stale=False):
        with tempfile.TemporaryDirectory() as directory:
            state = dict(covered=False, reads=0)
            now = [0.0]
            capacity = f'FSD CAPACITY boot={BOOT} settled_releases=0 fs_objects=1 rotated_logs=0 bound=0 opens=0 logger_opens=0 draining=0 heap_pages_peak=1 heap_free_pages=0\n'
            def console():
                return capacity + (f'LOGD COLLECTED boot={BOOT} written=7 flushed=7\n' if state['covered'] else '')
            def wait(amount):
                now[0] += 30
                if disposition == 'covered': state['covered'] = True
            target = types.SimpleNamespace(work=Path(directory), proc=types.SimpleNamespace(pid=3, poll=lambda: None), serial=console)
            def ssh(client, key, command, **kw):
                if '-u logd ' in command:return subprocess.CompletedProcess([],0,completion(BOOT,through=7 if state['covered'] else 0),b'')
                if 'logs ' in command:
                    out = EXPORT.replace(BOOT.encode(), b'2' * 32) if stale else EXPORT
                    if disposition == 'error': out = b'malformed\n'
                    return subprocess.CompletedProcess([], 0, out, b'')
                if 'write /home/operator/' in command:
                    return subprocess.CompletedProcess([], 0, b'write: 32 bytes', b'')
                if command == '/bin/cat /var/state/recovery':
                    return subprocess.CompletedProcess([], 1, b'', b'refused')
                return subprocess.CompletedProcess([], 0, b'read: motd', b'')
            def tree(target):
                state['reads'] += 1
                # This snapshot is authoritative but logd is allowed to lag
                # the independently completed marker write until its barrier.
                return {'/home/operator/recovery-marker': MARKER,
                        '/var/state/recovery': f' boot={BOOT} streak=0 '.encode(),
                        '/var/log/fsd': b'FSD RECOVERY seq=1 streak=0 previous=none',
                        '/var/log/sshd': b'SSH RECOVERY streak=0' if state['covered'] else b''}
            with patch.object(m, 'ready', return_value=(BOOT, '', '')), \
                 patch.object(m, 'current_boot', return_value=('', '')), \
                 patch.object(m, 'no_stale', return_value=[]), patch.object(m, 'recovery_lines'), \
                 patch.object(m, 'ssh', side_effect=ssh), patch.object(m, 'committed_tree', side_effect=tree), \
                 patch.object(sshd_projection.time, 'monotonic', side_effect=lambda: now[0]), \
                 patch.object(sshd_projection.time, 'sleep', side_effect=wait):
                try:
                    m.serve_and_check(target, object(), 'key', 0, 3, MARKER,
                                      types.SimpleNamespace(recovery_lines=True), 0, 'none')
                except RuntimeError:
                    if disposition != 'covered' or stale:
                        self.assertEqual(state['reads'], 0, 'No disk verdict is allowed without covering acknowledgement')
                    raise
            return state

    def test_sync_does_not_precede_ssh_projection_barrier(self):
        state = self.run_consumer()
        self.assertTrue(state['covered'])
        self.assertEqual(state['reads'], 1)

    def test_timeout_has_no_disk_verdict(self):
        with self.assertRaises(RuntimeError):
            self.run_consumer('timeout')

    def test_error_has_no_disk_verdict(self):
        with self.assertRaises(RuntimeError):
            self.run_consumer('error')

    def test_stale_boot_cannot_cover_current_projection(self):
        with self.assertRaises(RuntimeError):
            self.run_consumer(stale=True)


if __name__ == '__main__':
    unittest.main()
