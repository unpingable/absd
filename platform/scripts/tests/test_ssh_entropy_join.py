"""Actual negative_controls predicate on recorded refusal output; no QEMU."""
from pathlib import Path
import os
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import ssh_absd

FIXTURE=Path(__file__).with_name('fixtures')/'ssh-entropy-split.serial'
# The kernel's records the rule also requires (ssh_absd.entropy_refusal):
# the file server exited 3 and sshd's runtime refused it (status 104).
IDENTITY=(b'SPAWN OK pid=2 parent=1 program=file-server\nSPAWN OK pid=3 parent=1 program=external-workload\n'
          b'USER EXIT pid=2 status=3\nUSER EXIT pid=3 status=104\n')
# sshd's own refusal ends it with status 1.
SSHD=b'SPAWN OK pid=3 parent=1 program=external-workload\nUSER EXIT pid=3 status=1\n'

class Entropy(unittest.TestCase):
    def exercise(self,raw,*,status='7',changed=False,context=IDENTITY):
        raw=context+raw
        with tempfile.TemporaryDirectory() as tmp:
            work=Path(tmp);log=work/'sshd-001-no-rdrand.serial.log';digests=iter(('before','after' if changed else 'before'));marks=[];checks=[]
            target=SimpleNamespace(work=work,kernel=Path('/no-kernel'),image=Path('/no-image'),qemu='qemu -m 512M',boots=0,
                                   sshd_iso=lambda:'/no-iso',system_digest=lambda:next(digests))
            def check(label,ok,detail):
                checks.append(bool(ok))
                if not ok:raise AssertionError(label)  # Do not echo private raw payloads.
            matrix=SimpleNamespace(check=check,mark=marks.append)
            real_read=Path.read_bytes
            def read(path):return raw if path==log else real_read(path)
            with patch.object(ssh_absd.subprocess,'run',return_value=SimpleNamespace(stdout=status)),patch.object(Path,'read_bytes',read),patch.dict(os.environ,{},clear=True):
                ssh_absd.AbsdTarget.negative_controls(target,matrix)
            self.assertEqual(checks,[True]);self.assertEqual(marks,['ENTROPY NEGATIVE CONTROL OK'])
    def test_exact_minimal_native_split(self):self.exercise(FIXTURE.read_bytes())
    def test_complete_failure_record_also_works(self):
        frames=b''.join(line for line in FIXTURE.read_bytes().splitlines(keepends=True) if line.startswith(b'EXTERNAL OUTPUT CHUNK '))
        raw=frames+b'FSD FAILED boot identity: -38\n'
        self.exercise(raw)
    def test_absent_different_and_unfinished_record_refuse(self):
        raw=FIXTURE.read_bytes()
        frames=b''.join(line for line in raw.splitlines(keepends=True) if line.startswith(b'EXTERNAL OUTPUT CHUNK '))
        variants=[frames+b'FSD FAILED boot identity: -381\n',frames+b'FSD FAILED boot identity: -38',
                  frames+b'FSD FAILED boot identity: -38 [console partial]\n\n',b''.join(line for line in raw.splitlines(keepends=True) if b'FSD FAILED' not in line and not line.startswith(b'boot identity:')),
                  raw.replace(b'boot identity: -38',b'boot identity: -5'),
                  raw.replace(b'boot identity: -38',b'boot identity: -381'),
                  raw.replace(b'boot identity: -38\n',b'boot identity: -38')]
        for value in variants:
            with self.subTest(case=variants.index(value)):
                with self.assertRaises(AssertionError):self.exercise(value)
    def test_numeric_cut_ignores_blank_and_refuses_ambiguous_tails(self):
        frames=b''.join(line for line in FIXTURE.read_bytes().splitlines(keepends=True) if line.startswith(b'EXTERNAL OUTPUT CHUNK '))
        head=b'FSD FAILED boot identity: -3 [console partial]\n'
        self.exercise(frames+head+b'\n8\n')
        with self.assertRaises(AssertionError):self.exercise(frames+head+b'8\n9\n')

    def test_status_and_unchanged_device_still_required(self):
        for options in (dict(status='3'),dict(changed=True)):
            with self.subTest(options=options):
                with self.assertRaises(AssertionError):self.exercise(FIXTURE.read_bytes(),**options)
    def test_original_sshd_entropy_refusal_branch(self):
        text=b'sshd: entropy: refused\n';raw=b'EXTERNAL OUTPUT CHUNK offset=0000000000000000 data='+text.hex().encode()+b'\n'
        # The kernel's end-of-boot summary: no process outlived init.
        self.exercise(raw+b'DURABLE status=99 frames=0 processes=0\n',context=SSHD)

if __name__=='__main__':unittest.main()
