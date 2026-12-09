#!/usr/bin/env python3
"""Compile the unchanged real sysinfo main; feed actual stdout to shared reader."""
from pathlib import Path
import hashlib
import os
import re
import subprocess
import sys
import tempfile
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
import sysinfo_text as info
ROOT=Path(__file__).resolve().parents[1]

class Producer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory(prefix='absd-sysinfo-producer-')
        cls.work=Path(cls.temp.name)
        env=dict(os.environ,RUSTC_BOOTSTRAP='1')
        runtime=cls.work/'libabsd_runtime.rlib'
        subprocess.run(['rustc','--edition=2024','--crate-name','absd_runtime','--crate-type=rlib',str(ROOT/'tests/fixtures/sysinfo_mock_runtime.rs'),'-o',str(runtime)],env=env,check=True)
        # Sysinfo uses only these two release constants. Copy their actual
        # declarations; release negotiation remains the FSD transport boundary.
        release=(ROOT/'release/src/lib.rs').read_text()
        declarations=[]
        for name in ('KERNEL_ABI','APP_ABI'):
            rows=re.findall(r'^pub const '+name+r': u32 = [0-9]+;$',release,re.M)
            assert len(rows)==1
            declarations.extend(rows)
        (cls.work/'release.rs').write_text('\n'.join(declarations))
        library=cls.work/'libabsd_release.rlib'
        subprocess.run(['rustc','--crate-name','absd_release','--crate-type=rlib',str(cls.work/'release.rs'),'-o',str(library)],env=env,check=True)
        subprocess.run(['rustc','--edition=2024',str(ROOT/'src/bin/sysinfo.rs'),'--extern','absd_runtime='+str(runtime),'--extern','absd_release='+str(library),'-o',str(cls.work/'sysinfo')],env=env,check=True)
    @classmethod
    def tearDownClass(cls):cls.temp.cleanup()
    def run_cli(self,scenario,*args):
        return subprocess.run([str(self.work/'sysinfo'),*args],env=dict(os.environ,SYSINFO_MOCK=scenario),capture_output=True,check=False)
    def test_memory_only_and_help(self):
        snapshot = self.run_cli('granted')
        memory = next(line for line in snapshot.stdout.splitlines() if line.startswith(b'memory:'))
        for scenario in ('granted', 'denied', 'nofs'):
            result = self.run_cli(scenario, '--memory')
            self.assertEqual((result.returncode, result.stdout, result.stderr),
                             (0, memory + b'\n', b''))
        result = self.run_cli('memory-refused', '--memory')
        self.assertEqual((result.returncode, result.stdout, result.stderr),
                         (1, b'memory: unknown (the kernel refused: -13)\n', b''))
        result = self.run_cli('granted', '--help')
        self.assertEqual(result.returncode, 0)
        self.assertIn(b'--memory', result.stdout)
        self.assertEqual(self.run_cli('granted', '--memory', '--frame-peak').returncode, 2)

    def test_real_granted_and_net_fsd_refused(self):
        for scenario,status in [('granted',0),('denied',1)]:
            p=self.run_cli(scenario)
            self.assertEqual(p.returncode,status,p.stderr)
            row=info.read(p.returncode,p.stdout,p.stderr)
            self.assertIsNotNone(row,p.stdout)
            self.assertEqual(row['memory']['allocated_frames'],100)
            self.assertEqual(row['kernel']['handles'],40)
            self.assertEqual(row['boot']['id'],'ab'*16)
            self.assertEqual(info.read(status,b'future: ready\n'+p.stdout,b''),row)
            print('SYSINFO REAL PRODUCER',scenario,'source_sha256='+hashlib.sha256((ROOT/'src/bin/sysinfo.rs').read_bytes()).hexdigest(),p.stdout.decode(),sep='\n')
    def test_other_refusal_is_not_admitted(self):
        p=self.run_cli('other-refusal')
        self.assertEqual(p.returncode,1)
        self.assertIsNone(info.read(p.returncode,p.stdout,p.stderr))
    def test_nofs_is_explicit(self):
        p=self.run_cli('nofs')
        self.assertEqual(p.returncode,1)
        self.assertIsNotNone(info.read(p.returncode,p.stdout,p.stderr,file_server=False))
        self.assertIsNone(info.read(p.returncode,p.stdout,p.stderr))

if __name__=='__main__':unittest.main()
