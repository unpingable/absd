#!/usr/bin/env python3
"""Compile the real dmesg against deterministic transport; never launch a VM."""
import json
import os
import selectors
import shutil
import sys
from pathlib import Path
import subprocess
import tempfile
import unittest
ROOT=Path(os.environ.get('DMESG_ROOT') or Path(__file__).resolve().parent.parent)
class Dmesg(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory(prefix='absd-dmesg-')
        out=Path(cls.temp.name)
        env=dict(os.environ,RUSTC_BOOTSTRAP='1')
        subprocess.run(['rustc','--edition=2024','--crate-name','absd_runtime','--crate-type','rlib',str(ROOT/'tests/fixtures/kernel_log_mock_runtime.rs'),'-o',str(out/'libabsd_runtime.rlib')],check=True,env=env)
        cls.exe=out/'dmesg'
        subprocess.run(['rustc','--edition=2024',str(ROOT/'src/bin/dmesg.rs'),'--extern',f'absd_runtime={out}/libabsd_runtime.rlib','-o',str(cls.exe)],check=True,env=env)
    @classmethod
    def tearDownClass(cls):cls.temp.cleanup()
    def run_cmd(self,*args,**env):return subprocess.run([str(self.exe),*args],capture_output=True,env=dict(os.environ,**env),timeout=5)
    def test_snapshot_and_hostile_text(self):
        r=self.run_cmd();self.assertEqual(r.returncode,0);self.assertIn(b'early marker',r.stdout)
        self.assertIn(b'bad\\x1b[2J\\x0atext',r.stdout);self.assertNotIn(b'\x1b',r.stdout)
        self.assertEqual(len(r.stdout.splitlines()),3)
    def test_inferred_boot_text_and_diagnostic_metadata(self):
        self.assertIn(b'early marker',self.run_cmd(PLAIN_BOOT='1').stdout.splitlines())
        for args in [('-v',),('--trace',),('--source','nic'),('--level','info')]:
            self.assertIn(b'nic inferred: early marker',self.run_cmd(*args,PLAIN_BOOT='1').stdout)

    def test_operational_and_trace_histories(self):
        self.assertNotIn(b'ticks=',self.run_cmd().stdout)
        self.assertIn(b'ticks=',self.run_cmd('-v').stdout)
        self.assertEqual(self.run_cmd(EVENTS_DENIED='1').returncode,1)
        self.assertEqual(self.run_cmd('--verbose',EVENTS_DENIED='1').returncode,1)
        self.assertIn(b'ticks=',self.run_cmd('--trace',EVENTS_DENIED='1').stdout)
        self.assertEqual(self.run_cmd('--frames','--trace').returncode,2)
    def test_filters_and_since(self):
        r=self.run_cmd('--level','warn');self.assertEqual(r.returncode,0);self.assertNotIn(b'early marker',r.stdout);self.assertIn(b'bad',r.stdout)
        r=self.run_cmd('--source','nic');self.assertIn(b'early marker',r.stdout);self.assertNotIn(b'bad',r.stdout)
        r=self.run_cmd('--since','2');self.assertNotIn(b'early marker',r.stdout);self.assertIn(b'bad',r.stdout)
    def test_denied_and_clear_options(self):
        self.assertEqual(self.run_cmd(LOG_MOCK_DENIED='1').returncode,1)
        self.assertEqual(self.run_cmd('--clear').returncode,2)
        self.assertEqual(self.run_cmd('--level','bogus').returncode,2)
    def test_snapshot_freezes_first_end_while_later_records_arrive(self):
        r=self.run_cmd(LOG_MOCK_SCENARIO='growth')
        self.assertEqual(r.returncode,0);self.assertIn(b'early marker',r.stdout);self.assertIn(b'bad',r.stdout)
        self.assertNotIn(b'later carrier up',r.stdout)
    def test_wrap_gap_producer_drops_and_inferred_flags_are_visible(self):
        r=self.run_cmd(LOG_MOCK_SCENARIO='loss')
        self.assertEqual(r.returncode,0)
        for notice in [b'history begins at sequence 20',b'lost 1 overwritten records',b'producer contention drops=1',b'producer contention drops=3',b'inferred damaged',b'after gap']:
            self.assertIn(notice,r.stdout)
        self.assertNotIn(b'later carrier up',r.stdout)
    def test_follow_observes_later_record(self):
        process=subprocess.Popen([str(self.exe),'--follow'],stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=dict(os.environ,LOG_MOCK_FOLLOW='1'))
        try:
            selector=selectors.DefaultSelector()
            selector.register(process.stdout,selectors.EVENT_READ)
            data=b''
            for _ in range(8):
                self.assertTrue(selector.select(2),'follow did not produce a later record')
                data+=os.read(process.stdout.fileno(),4096)
                if b'later carrier up' in data:break
            selector.close()
            self.assertIn(b'later carrier up',data)
        finally:
            process.terminate();process.communicate(timeout=5)
    def test_damaged_record_survives_severity_filter(self):
        r=self.run_cmd('--level','err',LOG_MOCK_SCENARIO='loss')
        self.assertEqual(r.returncode,0)
        self.assertIn(b'inferred damaged',r.stdout)
    def frames(self,*args,**env):
        r=self.run_cmd('--frames',*args,**env)
        return r,[json.loads(line) for line in r.stdout.decode('ascii').splitlines()]
    def accounted(self,frames,first):
        """Every sequence from first is named exactly once, by an entry or a gap."""
        seen=[]
        for f in frames:
            if f['type']=='entry':seen.append(f['seq'])
            elif f['type']=='gap':
                self.assertEqual(f['count'],f['last']-f['first']+1);seen.extend(range(f['first'],f['last']+1))
        self.assertEqual(seen,list(range(first,first+len(seen))),'no duplicate and no omission')
        return seen
    def test_frames_header_trailer_and_lossless_text(self):
        r,f=self.frames();self.assertEqual(r.returncode,0)
        self.assertEqual(f[0],{'type':'header','format':'absd-klog-frames','version':1,'boot':'01'*16,'mode':'snapshot','since':0,'dropped_total':None})
        self.assertEqual(f[-1],{'type':'end','next':3,'dropped':0})
        self.assertEqual(f[2]['text'].encode('latin-1'),b'bad\x1b[2J\ntext');self.assertNotIn(b'\x1b',r.stdout)
        self.assertEqual([x['seq'] for x in f if x['type']=='entry'],[1,2])
    def test_frames_round_trip_every_byte_value(self):
        r,f=self.frames(LOG_MOCK_SCENARIO='bytes');self.assertEqual(r.returncode,0)
        [entry]=[x for x in f if x['type']=='entry'];self.assertEqual(entry['text'].encode('latin-1'),bytes(range(256)))
    def test_frames_forced_overflow_gives_exact_gaps(self):
        r,f=self.frames(LOG_MOCK_SCENARIO='overflow');self.assertEqual(r.returncode,0)
        gaps=[x for x in f if x['type']=='gap']
        self.assertEqual(gaps,[{'type':'gap','reason':'overwritten','first':1,'last':172,'count':172}])
        self.assertEqual(self.accounted(f,1)[-1],300);self.assertEqual(f[-1],{'type':'end','next':301,'dropped':0})
        r,f=self.frames('--since','5',LOG_MOCK_SCENARIO='overflow')
        self.assertEqual([x for x in f if x['type']=='gap'],[{'type':'gap','reason':'overwritten','first':5,'last':172,'count':168}])
        self.assertEqual(self.accounted(f,5)[-1],300)
    def test_frames_resume_from_a_sequence_has_no_duplicates_or_omissions(self):
        _,whole=self.frames(LOG_MOCK_SCENARIO='overflow')
        head=[x for x in whole if x['type'] in ('gap','entry') and x.get('seq',x.get('first'))<250]
        r,tail=self.frames('--since','250',LOG_MOCK_SCENARIO='overflow');self.assertEqual(r.returncode,0)
        self.assertEqual(next(x for x in tail if x['type']=='entry')['seq'],250)
        self.assertFalse([x for x in tail if x['type']=='gap'])
        self.assertEqual(self.accounted(head+tail,1)[-1],300)
    def test_frames_producer_drops_are_explicit(self):
        r,f=self.frames(LOG_MOCK_SCENARIO='loss');self.assertEqual(r.returncode,0)
        self.assertEqual([(x['count'],x['total']) for x in f if x['type']=='drop'],[(1,1),(2,3)])
        self.assertEqual([(x['first'],x['last']) for x in f if x['type']=='gap'],[(1,19),(21,21)])
        self.assertEqual(next(x for x in f if x['type']=='entry' and x['seq']==22)['flag_names'],['inferred','damaged'])
    def test_frames_resume_with_the_drop_total_repeats_no_drop(self):
        # The loss mock's counter is 3 for any read past the first.
        boot='01'*16
        r,f=self.frames('--since','22','--boot',boot,'--dropped-total','3',LOG_MOCK_SCENARIO='loss');self.assertEqual(r.returncode,0)
        self.assertEqual(f[0]['dropped_total'],3);self.assertFalse([x for x in f if x['type']=='drop'])
        r,f=self.frames('--since','22','--boot',boot,'--dropped-total','1',LOG_MOCK_SCENARIO='loss');self.assertEqual(r.returncode,0)
        self.assertEqual([(x['count'],x['total'],x['after_end']) for x in f if x['type']=='drop'],[(2,3,None)])
        r,_=self.frames('--since','22','--boot',boot,'--dropped-total','9',LOG_MOCK_SCENARIO='loss');self.assertEqual(r.returncode,1);self.assertIn(b'contradiction',r.stderr)
        self.assertEqual(self.run_cmd('--dropped-total','3').returncode,2,'the resume total belongs to --frames')
        # A stale total from another boot could hide drops: it needs its boot, and the boot must match.
        r,_=self.frames('--since','22','--boot','02'*16,'--dropped-total','3',LOG_MOCK_SCENARIO='loss');self.assertEqual(r.returncode,1);self.assertIn(b'not this boot',r.stderr)
        self.assertEqual(self.frames('--since','22','--dropped-total','3',LOG_MOCK_SCENARIO='loss')[0].returncode,2)
        self.assertEqual(self.frames('--since','22','--boot',boot,LOG_MOCK_SCENARIO='loss')[0].returncode,2)
    def test_frames_refuse_a_lying_kernel_and_any_filter(self):
        r,_=self.frames('--since','5',LOG_MOCK_SCENARIO='lie');self.assertEqual(r.returncode,1);self.assertIn(b'contradiction',r.stderr)
        self.assertEqual(self.run_cmd('--frames','--level','warn').returncode,2)
        self.assertEqual(self.run_cmd('--frames','--source','nic').returncode,2)
    def test_frames_follow_marks_caught_up_then_delivers_later_records(self):
        process=subprocess.Popen([str(self.exe),'--frames','--follow'],stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=dict(os.environ,LOG_MOCK_FOLLOW='1'))
        try:
            selector=selectors.DefaultSelector();selector.register(process.stdout,selectors.EVENT_READ);data=b''
            for _ in range(8):
                self.assertTrue(selector.select(2),'follow did not produce a later record')
                data+=os.read(process.stdout.fileno(),4096)
                if b'later carrier up' in data:break
            selector.close()
            f=[json.loads(line) for line in data.split(b'\n')[:-1]]
            kinds=[x['type'] for x in f]
            self.assertEqual(kinds[:4],['header','entry','entry','caught_up']);self.assertEqual(f[3]['next'],3)
            self.assertEqual(f[4]['seq'],3)
        finally:
            process.terminate();process.communicate(timeout=5)
    def test_frames_unit_suite(self):
        exe=Path(self.temp.name)/'frames-test'
        subprocess.run(['rustc','--edition=2024','--test',str(ROOT/'src/dmesg_frames.rs'),'-o',str(exe)],check=True)
        r=subprocess.run([str(exe)],capture_output=True,timeout=60);self.assertEqual(r.returncode,0,r.stdout.decode()[-2000:])
FILES=['src/bin/dmesg.rs','src/dmesg_format.rs','src/dmesg_frames.rs','runtime/src/kernel_log_wire.rs','tests/fixtures/kernel_log_mock_runtime.rs']
MUTANTS=[
    ('escape-lossy','src/dmesg_frames.rs','                let _ = write!(out, "\\\\u{:04x}", b);','                out.push(\'?\');'),
    ('escape-quote-raw','src/dmesg_frames.rs','            b\'"\' => out.push_str("\\\\\\""),\n',''),
    ('gap-silent','src/dmesg_frames.rs','                if last >= self.expected {','                if false && last >= self.expected {'),
    ('gap-off-by-one','src/dmesg_frames.rs','let last = record.sequence.min(boundary) - 1;','let last = record.sequence.min(boundary);'),
    ('kernel-lost-unchecked','src/dmesg_frames.rs','                    read.lost == skipped','                    true'),
    ('drop-silent','src/dmesg_frames.rs','        if new_drops != 0 {','        if false && new_drops != 0 {'),
    ('resume-skips-one','src/bin/dmesg.rs','cursor = Cursor::at(exporter.next());','cursor = Cursor::at(exporter.next() + 1);'),
    ('resume-repeats','src/dmesg_frames.rs','                    self.expected = record.sequence + 1;','                    self.expected = record.sequence;'),
    ('snapshot-boundary-drops-gap','src/dmesg_frames.rs','let last = record.sequence.min(boundary) - 1;','let last = (if record.sequence >= boundary { 0 } else { record.sequence }).saturating_sub(1);'),
    ('caught-up-silent','src/dmesg_frames.rs','        } else if self.follow && read.next >= read.end && !self.caught_up {','        } else if false {'),
    ('resume-drops-repeated','src/dmesg_frames.rs','            dropped: dropped_total,','            dropped: None,'),
    ('sequence-regression-unchecked','src/dmesg_frames.rs','                if record.sequence < self.expected {\n                    return Err(','                if false && record.sequence < self.expected {\n                    return Err('),
    ('cursor-zero-unchecked','src/dmesg_frames.rs','                    read.lost == 0 && record.sequence == read.oldest','                    true'),
    ('resume-total-ignored-by-cli','src/bin/dmesg.rs','export_frames(boot_id.as_deref(), follow, cursor, dropped_total);','export_frames(boot_id.as_deref(), follow, cursor, None);'),
    ('resume-boot-unchecked','src/bin/dmesg.rs','if resume_boot.is_some() && resume_boot != boot_id {','if false && resume_boot != boot_id {'),
    ('filters-allowed','src/bin/dmesg.rs','        if filtered || dropped_total.is_some() != resume_boot.is_some() {','        if false && filtered || dropped_total.is_some() != resume_boot.is_some() {'),
]
def mutants():
    failed=False
    for name,path,old,new in MUTANTS:
        with tempfile.TemporaryDirectory(prefix='absd-dmesg-mutant-') as tree:
            for f in FILES:(Path(tree)/f).parent.mkdir(parents=True,exist_ok=True);shutil.copy(ROOT/f,Path(tree)/f)
            text=(Path(tree)/path).read_text();assert text.count(old)==1,(name,text.count(old))
            (Path(tree)/path).write_text(text.replace(old,new))
            r=subprocess.run([sys.executable,'-I',__file__],env=dict(os.environ,DMESG_ROOT=tree),capture_output=True,text=True,timeout=600)
            red=r.returncode!=0;failed|=not red
            reason=next((l for l in r.stderr.splitlines() if l.startswith(('FAIL:','ERROR:'))),'')
            print(('RED ' if red else 'SURVIVED ')+name+(': '+reason if reason else ''),flush=True)
    print('DMESG FRAMES MUTANTS '+('FAILED' if failed else 'OK'));return 1 if failed else 0
if __name__=='__main__':
    if sys.argv[1:]==['--mutants']:sys.exit(mutants())
    unittest.main()
