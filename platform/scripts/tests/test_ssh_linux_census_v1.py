#!/usr/bin/env python3
"""Version 1: Linux matrix census contract. Usage: SCRIPT ssh-matrix.py."""
import ast
import ctypes
import contextlib
import io
import os
import pathlib
import re
import subprocess
import sys
import time
import types
import unittest
from unittest.mock import patch

SOURCE = pathlib.Path(sys.argv.pop(1))
namespace = dict(os=os, subprocess=subprocess, time=time, pathlib=pathlib, re=re)
tree = ast.parse(SOURCE.read_text())
nodes = [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name in ('Failed', 'Indeterminate', 'LinuxTarget')]
exec(compile(ast.Module(body=nodes, type_ignores=[]), str(SOURCE), 'exec'), namespace)
Target = namespace['LinuxTarget']
Indeterminate = namespace['Indeterminate']
WORKER = r'''
import os,sys
for line in sys.stdin:
 if line.strip()=='spawn':
  gate_r,gate_w=os.pipe()
  id_r,id_w=os.pipe()
  leader=os.fork()
  if leader==0:
   os.close(id_r)
   child=os.fork()
   if child==0:
    os.close(id_w);os.close(gate_w)
    os.read(gate_r,1)
    os._exit(0)
   os.write(id_w,str(child).encode());os._exit(0)
  os.close(id_w);os.close(gate_r)
  child=int(os.read(id_r,64));os.close(id_r)
  os.waitpid(leader,0)
  print(child,flush=True)
 elif line.strip()=='end':
  os.close(gate_w);print('ended',flush=True)
 elif line.strip()=='quit': break
'''

class CensusTests(unittest.TestCase):
    def target(self):
        t = Target.__new__(Target)
        t.proc = types.SimpleNamespace(pid=4321)
        return t

    def observe(self, result=None, error=None):
        runner = lambda *a, **kw: (_ for _ in ()).throw(error) if error else result
        return patch.dict(namespace, subprocess=types.SimpleNamespace(run=runner, SubprocessError=subprocess.SubprocessError))

    def test_owned_reaped_leader_live_grandchild_then_zombie(self):
        # prctl applies only to this isolated test process and its descendants.
        self.assertEqual(ctypes.CDLL(None).prctl(36, 1, 0, 0, 0), 0)
        listener = subprocess.Popen([sys.executable, '-I', '-c', WORKER],
                                    stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    text=True, start_new_session=True)
        t = Target.__new__(Target)
        t.proc = listener
        child = None
        ended = False
        try:
            baseline = t.all_images()
            self.assertEqual(baseline, 1)
            listener.stdin.write('spawn\n'); listener.stdin.flush()
            child = int(listener.stdout.readline())
            self.assertEqual(t.session_census(), 0)  # leader is reaped
            self.assertEqual(t.all_images(), baseline + 1)  # live orphan still fails cleanup
            print('CONTROL live grandchild after leader reap:', t.census_detail(), flush=True)
            listener.stdin.write('end\n'); listener.stdin.flush()
            self.assertEqual(listener.stdout.readline().strip(), 'ended'); ended = True
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                stat = pathlib.Path(f'/proc/{child}/stat').read_text().rsplit(')', 1)[1].split()
                if stat[0] == 'Z': break
                time.sleep(.01)
            self.assertEqual(stat[0], 'Z')
            print('CONTROL dead adopted grandchild:', t.census_detail(), flush=True)
            self.assertEqual(t.all_images(), baseline, 'dead zombie must not fail live cleanup')
            detail = t.census_detail()
            self.assertIn('zombies=1', detail)
            self.assertEqual(t.session_census(), 0)
        finally:
            if child is not None:
                if not ended:
                    listener.stdin.write('end\n'); listener.stdin.flush(); listener.stdout.readline()
                self.assertEqual(os.waitpid(child, 0)[0], child)
            listener.stdin.write('quit\n'); listener.stdin.flush()
            listener.wait(timeout=5)
            listener.stdin.close(); listener.stdout.close()
            print('CLEANUP owned listener and adopted grandchild reaped', flush=True)

    def test_observer_failures_are_indeterminate(self):
        t = self.target()
        bad = ['', '4321 1 4321 4321\n', '4321 1 4321 4321 BAD\n',
               '4321 1 4321 4321 S extra\n', '4321 1 4321 999 S\n',
               '4321 1 4321 4321 S\n4321 1 4321 4321 S\n',
               '999 1 999 4321 S\n', '4321 1 4321 4321 Z\n']
        with patch.dict(namespace, os=types.SimpleNamespace(getsid=lambda pid: 4321)):
            for stdout in bad:
                with self.subTest(stdout=stdout), self.observe(subprocess.CompletedProcess([], 0, stdout, '')):
                    with self.assertRaises(Indeterminate): t.all_images()
            with self.observe(subprocess.CompletedProcess([], 0, '4321 1 4321 4321 S\n', 'warning')):
                with self.assertRaises(Indeterminate): t.all_images()
            for rc in (1, 2, -9):
                with self.subTest(rc=rc), self.observe(subprocess.CompletedProcess([], rc, '', 'failure')):
                    with self.assertRaises(Indeterminate): t.session_census()
            for error in (FileNotFoundError('ps missing'), subprocess.TimeoutExpired('ps', 3)):
                with self.subTest(error=str(error)), self.observe(error=error):
                    with self.assertRaises(Indeterminate): t.all_images()
        with patch.dict(namespace, os=types.SimpleNamespace(getsid=lambda pid: (_ for _ in ()).throw(ProcessLookupError()))):
            with self.assertRaises(Indeterminate): t.all_images()

    def test_snapshot_command_and_direct_zombie_child(self):
        t = self.target()
        calls = []
        def run(argv, **kw):
            calls.append((argv, kw))
            return subprocess.CompletedProcess(argv, 0, '4321 1 4321 4321 Ss\n4322 4321 4322 4321 Z\n', '')
        with patch.dict(namespace, os=types.SimpleNamespace(getsid=lambda pid: 4321), subprocess=types.SimpleNamespace(run=run, SubprocessError=subprocess.SubprocessError)):
            self.assertEqual(t.session_census(), 1, 'unreaped direct zombie must fail child reclamation')
            self.assertEqual(t.all_images(), 1)
            self.assertIn('zombies=1', t.census_detail())
        for argv, kw in calls:
            self.assertIn(argv, [
                ['ps', '--sid', '4321', '-o', 'pid=,ppid=,pgid=,sid=,stat='],
                ['ps', '--pid', '4321', '--ppid', '4321', '-o', 'pid=,ppid=,pgid=,sid=,stat=']])
            self.assertEqual(kw['timeout'], 3)

    def test_success_records_live_and_zombie_identities(self):
        t = self.target()
        result = subprocess.CompletedProcess([], 0, '4321 1 4321 4321 Ss\n4322 7 4322 4321 Z\n', '')
        output = io.StringIO()
        with patch.dict(namespace, os=types.SimpleNamespace(getsid=lambda pid: 4321)), self.observe(result), contextlib.redirect_stdout(output):
            self.assertEqual(t.all_images(), 1)
        self.assertIn('LINUX PROCESS SNAPSHOT sid=4321 scope=session live=1 zombies=1', output.getvalue())
        self.assertIn('4322:7,4322,4321,Z', output.getvalue())

    def test_direct_child_in_another_sid_still_requires_reaping(self):
        t = self.target()
        result = subprocess.CompletedProcess([], 0, '4321 1 4321 4321 Ss\n4322 4321 4322 4322 Z\n', '')
        with patch.dict(namespace, os=types.SimpleNamespace(getsid=lambda pid: 4321)), self.observe(result):
            self.assertEqual(t.session_census(), 1)

if __name__ == '__main__':
    unittest.main(verbosity=2)
