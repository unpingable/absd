"""Boot identity is stable across incomplete samples; counter latest stays strict."""
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import fsd_capacity as capacity

BOOT='a'*32
LINE='FSD CAPACITY boot='+BOOT+' settled_releases=1 fs_objects=2 rotated_logs=0 bound=1 opens=1 logger_opens=1 draining=0 heap_pages_peak=20 heap_free_pages=4'
MARK=' [console partial]\n'

class Identity(unittest.TestCase):
    def test_exact_minimal_native_capture(self):
        text=Path(__file__).with_name('fixtures').joinpath('ssh-current-boot-capacity.log').read_text()
        self.assertEqual(capacity.boot_identity(text),'7499ea1585fcbc1f0c27da8571a0039d')
        self.assertIsNone(capacity.latest(text))
    def test_complete_identity_is_independent_of_a_later_fragment(self):
        for fragment in (LINE[:12],LINE[:80],LINE[:-8],LINE.replace(BOOT,'b'*32)[:80]):
            with self.subTest(fragment=fragment):
                text=LINE+'\n'+fragment+MARK
                self.assertEqual(capacity.boot_identity(text),BOOT)
                self.assertIsNone(capacity.latest(text))
    def test_unique_rejoined_record_and_unknown_fields(self):
        fields=LINE.split()[2:];fields.reverse()
        line='FSD CAPACITY '+' '.join(fields)+' future_counter=opaque'
        for text in (line+'\n',line[:80]+MARK+'unrelated output\n'+line[80:]+'\n'):
            with self.subTest(text=text):self.assertEqual(capacity.boot_identity(text),BOOT)
    def test_none_complete_and_inflight_eof_fail_closed(self):
        for text in ('',LINE[:80]+MARK,LINE,'FSD CAPACITY boot='+BOOT+MARK):
            with self.subTest(text=text):
                with self.assertRaises(ValueError):capacity.boot_identity(text)
    def test_disagreeing_complete_identities_are_refused(self):
        with self.assertRaises(ValueError):capacity.boot_identity(LINE+'\n'+LINE.replace(BOOT,'b'*32)+'\n')
    def test_every_complete_identity_must_be_well_formed(self):
        for old,new in (('boot='+BOOT,'boot=malformed'),('boot='+BOOT,'boot='+BOOT[:-1]),('boot='+BOOT,''),('boot='+BOOT,'boot='+BOOT+' boot='+BOOT)):
            for text in (LINE.replace(old,new)+'\n'+LINE+'\n',LINE+'\n'+LINE.replace(old,new)+'\n'):
                with self.subTest(text=text):
                    with self.assertRaises(ValueError):capacity.boot_identity(text)
    def test_only_end_cut_record_waits_for_a_later_complete_record(self):
        end_cut=LINE+MARK+'\n'
        self.assertIsNone(capacity.latest(end_cut))
        with self.assertRaises(ValueError):capacity.boot_identity(end_cut)
        self.assertEqual(capacity.boot_identity(end_cut+LINE+'\n'),BOOT)

    def test_new_identity_only_becomes_authoritative_when_complete(self):
        changed=LINE.replace(BOOT,'b'*32)
        self.assertEqual(capacity.boot_identity(LINE+'\n'+changed),BOOT)
        with self.assertRaises(ValueError):capacity.boot_identity(LINE+'\n'+changed+'\n')

if __name__=='__main__':unittest.main()
