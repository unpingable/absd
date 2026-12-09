from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
import importlib.util
import sys
import ast
import os
import subprocess
import tempfile
import unittest
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'scripts'))
import ssh_absd
import sshd_projection
sys.path.insert(0, str(Path(__file__).resolve().parent))
from projection_completion_fixture import completion

class OperatorJournalReadiness(unittest.TestCase):
    def exercise_host_key(self, projected, completion_only=False):
        import base64
        import hashlib
        import subprocess
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        spec = importlib.util.spec_from_file_location('operator_journal_oracle', ROOT / 'scripts/operator-matrix.py')
        operator = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(operator)
        if os.environ.get('PROJECTION_OLD_CONSUMER'):
            old = subprocess.check_output(['git','show','a9a3b80b:scripts/operator-matrix.py'], text=True)
            tree = ast.parse(old)
            cls = next(n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=='OperatorMatrix')
            fn = next(n for n in cls.body if isinstance(n,ast.FunctionDef) and n.name=='host_key')
            scope = {}
            exec(compile(ast.Module(body=[fn],type_ignores=[]),'<original-host-key>','exec'),vars(operator),scope)
            operator.OperatorMatrix.host_key=scope['host_key']
        seed = bytes(range(32))
        public = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
            serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
        blob = base64.b64decode(public.split()[1])
        fingerprint = 'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')
        target = f'sshd: host key 256 {fingerprint} (ED25519)'
        stamped = f'2026-11-14T02:23:31Z {target}\n'.encode()
        release = b'2026-11-14T02:23:31Z sshd: SSH RELEASE OK release=dev fsd_protocol=3\n'
        retained_record = (f'J1 {"00" * 16} 1 1 6 service.sshd 0 1 pid=5 stream=stdout '
                           f'{target}\\x0a').encode()

        matrix = operator.OperatorMatrix.__new__(operator.OperatorMatrix)
        matrix.checks = 0
        matrix.passed = []
        matrix.port = 2200
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        matrix.work = Path(self.scratch.name)
        matrix.out = matrix.work
        matrix.boot = SimpleNamespace(
            await_text=Mock(return_value=[f'256 {fingerprint} (ED25519)']),
            text=lambda: capacity + f'sshd: host key 256 {fingerprint} (ED25519)\nsshd: host key {public}\n' + (f'LOGD COLLECTED boot={boot} written=1 flushed=1\n' if state['stage']==3 and not completion_only else ''),
            proc=SimpleNamespace(pid=123,poll=lambda:None))
        matrix.client = SimpleNamespace(trust=Mock())
        boot='00'*16
        capacity=f'FSD CAPACITY boot={boot} settled_releases=0 fs_objects=1 rotated_logs=0 bound=0 opens=0 logger_opens=0 draining=0 heap_pages_peak=1 heap_free_pages=0\n'
        state = {'stage':0}
        now=[0.0]
        def wait(amount):
            now[0]+=amount
            if state['stage']==2: state['stage']=3
        calls = []
        legacy_reads=[0]

        def ssh(command, **kwargs):
            calls.append(command)
            if '-u logd ' in command:return 0,completion(boot,through=1 if state['stage']==3 else 0),b''
            if command == f'/bin/logs -u sshd -b {boot} --export':
                if state['stage']==0:
                    state['stage']=1
                    return 0,b'',b''
                if state['stage']==1:state['stage']=2
                return 0, retained_record+b'\n', b''
            if command == 'cat /var/log/sshd':
                self.assertEqual(state['stage'],3,'legacy read before projection attempt and covering sync')
                legacy_reads[0]+=1
                return 0, stamped if projected or legacy_reads[0]>1 else release, b''
            raise AssertionError(command)

        matrix.ssh = ssh

        def run(argv, **kwargs):
            if argv[0] == operator.KEYSCAN:
                return subprocess.CompletedProcess(argv, 0, stdout=b'keyscan', stderr=b'')
            if argv[0] == operator.KEYGEN:
                return subprocess.CompletedProcess(
                    argv, 0, stdout=f'256 {fingerprint} [127.0.0.1]:2200 (ED25519)\n'.encode(), stderr=b'')
            raise AssertionError(argv)

        with patch.object(operator.oi, 'tree', return_value={ssh_absd.SEED_PATH: seed}), \
             patch.object(operator.subprocess, 'run', side_effect=run), \
             patch.object(operator.time, 'sleep', side_effect=wait), \
             patch.object(operator.time, 'monotonic', side_effect=lambda:now[0]):
            if projected:
                try:
                    result = matrix.host_key()
                except operator.sm.Failed as error:
                    self.fail(f'legacy log was read before retained persistence: {error}')
                self.assertEqual(result, fingerprint)
            else:
                with self.assertRaisesRegex(operator.sm.Failed, '/var/log/sshd has the fingerprint line'):
                    matrix.host_key()
        return calls

    def test_host_key_uses_retained_completion_when_console_credit_does_not_advance(self):
        self.exercise_host_key(projected=True,completion_only=True)

    def test_completion_only_does_not_hide_missing_legacy_projection(self):
        self.exercise_host_key(projected=False,completion_only=True)

    def test_host_key_waits_for_target_retention_before_reading_legacy_projection(self):
        calls = self.exercise_host_key(projected=True)
        self.assertEqual(calls[-1], 'cat /var/log/sshd')
        self.assertEqual(calls.count('cat /var/log/sshd'),1)

    def test_host_key_still_requires_legacy_line_after_target_retention(self):
        calls = self.exercise_host_key(projected=False)
        self.assertEqual(calls[-1], 'cat /var/log/sshd')
        self.assertEqual(calls.count('cat /var/log/sshd'),1)



class OperatorLogConsumers(unittest.TestCase):
    def exercise(self, consumer, projected=True, read_rc=0, restart=False):
        spec=importlib.util.spec_from_file_location('operator_tail_oracle',ROOT/'scripts/operator-matrix.py')
        operator=importlib.util.module_from_spec(spec);spec.loader.exec_module(operator)
        original=bool(os.environ.get('PROJECTION_OLD_CONSUMER'))
        source=subprocess.check_output(['git','show','a9a3b80b:scripts/operator-matrix.py'],text=True) if original else (ROOT/'scripts/operator-matrix.py').read_text()
        cls=next(n for n in ast.parse(source).body if isinstance(n,ast.ClassDef) and n.name=='OperatorMatrix')
        fn=next(n for n in cls.body if isinstance(n,ast.FunctionDef) and n.name==consumer)
        if consumer=='etc_config':
            # Execute the real method suffix after idle-process completion.
            start=next(i for i,n in enumerate(fn.body) if
                (isinstance(n,(ast.Expr,ast.Assign)) and isinstance(n.value,ast.Call) and isinstance(n.value.func,ast.Attribute) and n.value.func.attr=='projection_barrier') or
                (isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='log' for t in n.targets)))
            fn.body=fn.body[start:]
        scope={};exec(compile(ast.Module(body=[fn],type_ignores=[]),'<actual-log-consumer>','exec'),vars(operator),scope)
        with tempfile.TemporaryDirectory() as tmp:
            boot='a'*32;now=[0.0];state={'ack':False,'legacy':0,'tail':0,'restarted':False,'replacement_covered':False}
            capacity=f'FSD CAPACITY boot={boot} settled_releases=0 fs_objects=1 rotated_logs=0 bound=0 opens=0 logger_opens=0 draining=0 heap_pages_peak=1 heap_free_pages=0\n'
            lines=['sshd: conn 1: end: authentication timeout','sshd: conn 2: end: idle timeout','sshd: conn 3: end: 4 authentication failures']
            export=''.join(f'J1 {boot} {i} 0 6 service.sshd 0 0 pid=5 stream=stdout {line}\\x0a\n' for i,line in enumerate(lines,1)).encode()
            replacement = f'J1 {boot} 5 0 6 service.sshd 0 0 pid=5 stream=stdout sshd: conn 4: end: exit\\x0a\n'.encode()
            legacy=''.join('2026-11-14T00:00:00Z '+line+'\n' for line in lines).encode()
            fsd=(f'2026-11-14T00:00:00Z fsd: started: boot {boot}, uptime 0 ms\n2026-11-14T00:00:00Z fsd: FSD BIND slot=1\n2026-11-14T00:00:00Z fsd: FSD READY\n').encode()
            matrix=operator.OperatorMatrix.__new__(operator.OperatorMatrix);matrix.work=Path(tmp);matrix.checks=0;matrix.passed=[]
            matrix.boot=SimpleNamespace(text=lambda:capacity+(f'LOGD COLLECTED boot={boot} written=3 flushed=3\n' if state['ack'] else ''),proc=SimpleNamespace(pid=1,poll=lambda:None))
            def ssh(command,**kwargs):
                if '-u logd ' in command:
                    if restart and state['legacy'] and not state['tail']:
                        if not state['restarted']:
                            state['restarted'] = True
                            return 0, completion(boot, after=3, through=4, pid=4), b''
                        state['replacement_covered'] = True
                        return 0, completion(boot, after=3, through=5, pid=4), b''
                    return 0, completion(boot, through=3 if state['ack'] else 0), b''
                if ' --export' in command:
                    return 0, export + replacement if state['restarted'] else export, b''
                if command=='ls /var/log':return 0,b' '.join(operator.VAR_LOG),b''
                if command=='cat /var/log/network-status':return 0,b'0'*512,b''
                if command=='cat /var/log/fsd':return 0,fsd,b''
                if command in ('cat /var/log/sshd','tail -n 2 /var/log/sshd'):
                    self.assertTrue(state['ack'],'projection read before covering collector ack')
                    if restart and command.startswith('tail'):
                        self.assertTrue(state['replacement_covered'], 'tail ran before replacement coverage')
                    key='tail' if command.startswith('tail') else 'legacy';state[key]+=1
                    data=legacy if projected or state[key]>1 else b''
                    return read_rc if key=='legacy' else 0,b''.join(data.splitlines(keepends=True)[-2:]) if key=='tail' else data,b'read failed' if read_rc else b''
                return 1,b'',b'read-only'
            matrix.ssh=ssh
            def wait(amount):now[0]+=amount;state['ack']=True
            with patch.object(operator.time,'sleep',side_effect=wait),patch.object(operator.time,'monotonic',side_effect=lambda:now[0]):
                if projected and read_rc==0:scope[consumer](matrix,*([[boot]] if consumer=='logs' else []))
                else:
                    with self.assertRaises(operator.sm.Failed):scope[consumer](matrix,*([[boot]] if consumer=='logs' else []))
            # Successful logs now verifies tail against a subsequent cat.
            expected_reads = 2 if consumer == 'logs' and projected and read_rc == 0 and not original else 1
            self.assertEqual(state['legacy'], expected_reads)
            if consumer=='logs' and projected:self.assertEqual(state['tail'],1)
            if restart:
                self.assertIn([f'boot={boot} target_sequence={n}' for n in (3, 5)],
                              [p.read_text().splitlines() for p in matrix.work.glob('projection-target-*.identity')
                               if p.name.count('-') == 2])
    def test_configuration_projection_waits_for_ack(self):self.exercise('etc_config')
    def test_configuration_nonzero_read_with_valid_contents_fails_once(self):self.exercise('etc_config',True,1)
    def test_configuration_bad_projection_fails_once(self):self.exercise('etc_config',False)
    def test_post_reboot_logs_and_tail_wait_for_ack(self):self.exercise('logs')
    def test_post_reboot_tail_reacquires_a_connection_after_collector_restart(self):
        self.exercise('logs', restart=True)

    def test_post_reboot_bad_projection_fails_once(self):self.exercise('logs',False)

if __name__=='__main__':unittest.main()
