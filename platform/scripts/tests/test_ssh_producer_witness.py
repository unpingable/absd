"""Run the actual Matrix consumer and Rust producer with local transport."""
import importlib.util
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

SCRIPTS=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(SCRIPTS))
spec=importlib.util.spec_from_file_location('ssh_matrix_witness',os.environ.get('SSH_MATRIX_SOURCE',str(SCRIPTS/'ssh-matrix.py')))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Consumer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scratch=tempfile.TemporaryDirectory()
        cls.binary=Path(cls.scratch.name)/'producer'
        subprocess.run(['rustc','--edition=2021',str(SCRIPTS/'fixtures/backpressure-witness/src/main.rs'),'-o',str(cls.binary)],check=True)
    @classmethod
    def tearDownClass(cls):cls.scratch.cleanup()
    def exercise(self,mode):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);processes=[];real_popen=subprocess.Popen;probes=[]
            matrix=m.Matrix.__new__(m.Matrix);matrix.work=root;matrix.op='fixture';matrix.checks=0
            def local(path):return root/Path(path).name
            def launch(argv,**kwargs):
                parts=shlex.split(argv[-1])
                if parts[0]=='old':
                    p=real_popen([sys.executable,'-c','import os; os.write(1,bytes(4000000))'],**kwargs)
                    processes.append(p);return p
                assert parts[0]=='/bin/backpressure-witness'
                parts[0]=str(self.binary);parts[3]=str(local(parts[3]));parts[4]=str(local(parts[4]))
                p=real_popen(parts,**kwargs);processes.append(p);return p
            def children():return {str(p.pid):'server' for p in processes if p.poll() is None}
            def ssh(command,stdin=b'',timeout=None):
                if command=='echo alive':
                    probes.append(command)
                    if mode=='probe-failure':return 1,b'',b'failed probe'
                    p=real_popen(['printf','alive\n'],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
                    out,err=p.communicate(timeout=timeout);return p.returncode,out,err
                if command.startswith('cat > '):local(command[6:]).write_bytes(stdin);return 0,b'',b''
                if command.startswith('cat '):
                    data=local(command[4:]).read_bytes()
                    if mode=='stale' and data.endswith(b'\n'):data=data.replace(b'"boot":"'+b'a'*32+b'"',b'"boot":"'+b'b'*32+b'"')
                    return 0,data,b''
                raise AssertionError(command)
            def no_diagnostics(*args):raise m.Indeterminate('Diagnostics unavailable')
            serial_reads=[]
            sample='FSD CAPACITY boot='+('a'*32)+' settled_releases=0 fs_objects=1 rotated_logs=0 bound=0 opens=0 draining=0 heap_pages_peak=1\n'
            capture=(SCRIPTS/'tests/fixtures/ssh-current-boot-capacity.log').read_text().replace('7499ea1585fcbc1f0c27da8571a0039d','a'*32)
            def serial():
                serial_reads.append(True)
                if mode=='trailing-fragment':return capture
                if mode=='boot-change' and len(serial_reads)>5:return sample+sample.replace('a'*32,'b'*32)
                return sample
            matrix.t=types.SimpleNamespace(producer_witness=True,backpressure_fixture=str(self.binary),
                proc=types.SimpleNamespace(pid=100,poll=lambda:None),boots=1,
                serial=serial,
                backpressure_children=children,backpressure_bytes=4000000,
                output_blocked=no_diagnostics,large_output=lambda size:'old zeros',
                check_memory_bound=lambda matrix:None)
            matrix.ssh=ssh;matrix.client=types.SimpleNamespace(base=lambda key:['local-transport'])
            try:
                with patch.object(m.subprocess,'Popen',side_effect=launch):matrix.slow_reader_isolation(timeout=3)
                self.assertEqual(probes,['echo alive'])
                self.assertEqual(matrix.checks,2)
                if mode=='trailing-fragment':self.assertGreater(len(serial_reads),3)
            finally:
                for p in processes:
                    if p.poll() is None:p.kill()
                    p.communicate()
    def test_actual_consumer_and_producer_without_diagnostics(self):self.exercise('positive')
    def test_actual_live_reads_survive_trailing_capacity_fragment(self):self.exercise('trailing-fragment')
    def test_actual_live_reads_refuse_a_complete_new_boot(self):
        with self.assertRaises(m.Indeterminate):self.exercise('boot-change')
    def test_failed_management_request_never_passes(self):
        with self.assertRaises(m.Failed):self.exercise('probe-failure')
    def test_stale_marker_never_passes(self):
        with self.assertRaises(m.Failed):self.exercise('stale')

if __name__=='__main__':unittest.main()
