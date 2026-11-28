#!/usr/bin/env python3
"""Shared sysinfo text contract and ordinary matrix consumer controls."""
from pathlib import Path
import importlib.util
import sys
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parent))
import sysinfo_text as info

BOOT = 'ab'*16
LINES = [
 'release: dev (kernel_abi 2, fsd_protocol 3, fs_format 2, app_abi 1)',
 f'boot: {BOOT}, up 0 days 00:01:00 (60000 ticks)',
 'memory: 4000 KiB free, 400 KiB allocated (1000 + 100 frames of 4096 bytes)',
 'kernel: 6 process slots, 40 handles, 12 pipes, 2 cells',
 'limits: 64 processes, 128 handles/process, 64 spawn transfers, 512 pipes, 16 cells',
 'filesystem: absd:0000000000001234, 400 KiB, 100 KiB used (25%), 300 KiB free, commit 8',
]

def reply(lines=LINES): return ('\n'.join(lines)+'\n').encode()

class Contract(unittest.TestCase):
    def test_valid_and_exact_diagnostics_refusal(self):
        parsed = info.read(0, reply(), b'')
        self.assertEqual(parsed['memory']['allocated_frames'], 100)
        self.assertEqual(parsed['kernel']['handles'], 40)
        self.assertEqual(parsed['boot']['id'], BOOT)
        self.assertEqual(parsed['release']['id'], 'dev')
        lines = list(LINES); lines[4] = info.CAPACITY_REFUSED
        self.assertIsNotNone(info.read(1, reply(lines), b''))
        self.assertIsNone(info.read(0, reply(lines), b''))
        self.assertIsNone(info.read(1, reply(), b''))

    def test_unknown_extra_and_reordered_lines(self):
        self.assertEqual(info.read(0, reply(['future: ready'] + LINES), b''), info.read(0, reply(), b''))
        self.assertEqual(info.read(0, reply(list(reversed(LINES))), b''), info.read(0, reply(), b''))

    def test_missing_malformed_duplicate_other_refusal(self):
        for lines in [LINES[:2]+LINES[3:], LINES+[LINES[2]], LINES+['future: one', 'future: two'],
                      [x.replace('400 KiB allocated', 'oops KiB allocated') for x in LINES],
                      [x.replace('release: dev', 'release: unknown') for x in LINES],
                      [x.replace(LINES[4], 'limits: unknown (kernel capacity query refused: -38)') for x in LINES]]:
            self.assertIsNone(info.read(0, reply(lines), b''))
            self.assertIsNone(info.read(1, reply(lines), b''))
        self.assertIsNone(info.read(0, reply(), b'error'))
        self.assertIsNone(info.read(0, reply()[:-1], b''))
        self.assertIsNone(info.read(0, b'\xff\n', b''))

    def test_nofs_preserves_only_its_documented_refusals(self):
        lines = list(LINES);lines[0]='release: no file server serves this process';lines[-1]='filesystem: no file server channel'
        self.assertIsNotNone(info.read(1, reply(lines), b'', file_server=False))
        self.assertIsNone(info.read(1, reply(lines), b''))
        self.assertIsNone(info.read(0, reply(lines), b'', file_server=False))
        lines[4]='limits: unknown (kernel capacity query refused: -38)'
        self.assertIsNone(info.read(1, reply(lines), b'', file_server=False))

    def test_nofs_rejects_valid_or_garbage_release_at_status_one(self):
        lines=list(LINES);lines[-1]='filesystem: no file server channel'
        for release in (LINES[0],'release: garbage'):
            with self.subTest(release=release):
                lines[0]=release
                self.assertIsNone(info.read(1,reply(lines),b'',file_server=False))

    def test_census_line_helpers(self):
        self.assertEqual(info.memory(LINES[2])['allocated_frames'], 100)
        self.assertEqual(info.kernel(LINES[3])['handles'], 40)
        self.assertEqual(info.mask_handles(LINES[3]), 'kernel: 6 process slots, , 12 pipes, 2 cells')
        self.assertIsNone(info.memory('memory: malformed'))
        self.assertIsNone(info.kernel('kernel: malformed'))

def load(name):
    spec=importlib.util.spec_from_file_location(name.replace('-', '_'),Path(__file__).with_name(name+'.py'))
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

class Consumers(unittest.TestCase):
    def test_c_kit_uses_shared_contract(self):
        ck=load('c-kit-matrix')
        self.assertEqual(ck.net_fsd_sysinfo(0,reply(['future: ready']+LINES),b''),(LINES[2],LINES[3]))
        self.assertEqual(ck.KitMatrix.allocated(LINES[2].replace('bytes)', 'bytes, allocation limit 512)')),100)

    def test_cports_warmup_accepts_exact_refusal(self):
        from types import SimpleNamespace
        cm=load('cports-matrix');m=cm.CportsMatrix.__new__(cm.CportsMatrix)
        before=dict(images=0,kernel=LINES[3],objects=[],fsd=10,memory=LINES[2])
        m.stable=lambda *a:dict(before)
        m.rest_kernel=lambda *a:None;m.rest_opens=lambda *a:None;m.steps=0
        m.t=SimpleNamespace(spawn_count=lambda:0,await_spawns=lambda *a:None,all_images=lambda:0)
        m.hold=lambda *a:SimpleNamespace(communicate=lambda *a,**kw:(b'',b''),returncode=0)
        lines=list(LINES);lines[4]=info.CAPACITY_REFUSED
        m.ssh=lambda *a:(1,reply(['future: ready']+lines),b'')
        def check(label,ok,*detail):
            if not ok:raise AssertionError(label)
        m.check=check
        m.frames_warmup(rehearsal=True)
        lines[4]='limits: unknown (kernel capacity query refused: -38)'
        with self.assertRaisesRegex(AssertionError,'sysinfo answers'):m.frames_warmup(rehearsal=True)

    def test_cmds_interactive_sysinfo_uses_same_reader(self):
        from types import SimpleNamespace
        cm=load('cmds-matrix');m=cm.CmdsMatrix.__new__(cm.CmdsMatrix)
        def check(label,ok,*detail):
            if not ok:raise AssertionError(label)
        m.check=check
        lines=list(LINES);lines[4]=info.CAPACITY_REFUSED
        shell=SimpleNamespace(run=lambda command:reply(['future: ready']+lines)+b'absd-sh: sysinfo: exit status 1\n')
        self.assertEqual(m.expect_sysinfo(shell)['kernel']['handles'],40)
        lines.append(LINES[2])
        with self.assertRaises(AssertionError):m.expect_sysinfo(shell)

    def test_cmds_interactive_rejects_merged_diagnostics(self):
        from types import SimpleNamespace
        cm=load('cmds-matrix');m=cm.CmdsMatrix.__new__(cm.CmdsMatrix)
        def check(label,ok,*detail):
            if not ok:raise AssertionError(label)
        m.check=check
        lines=list(LINES);lines[4]=info.CAPACITY_REFUSED
        for diagnostic in ('sysinfo: warning: fixture diagnostic','absd-sh: fixture notice','  sysinfo : warning: indented diagnostic'):
            for position in (0,3,len(lines)):
                with self.subTest(diagnostic=diagnostic,position=position):
                    shown=list(lines);shown.insert(position,diagnostic)
                    shell=SimpleNamespace(run=lambda command:reply(shown)+b'absd-sh: sysinfo: exit status 1\n')
                    with self.assertRaises(AssertionError):m.expect_sysinfo(shell)

if __name__ == '__main__': unittest.main()
