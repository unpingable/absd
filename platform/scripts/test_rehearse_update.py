import argparse
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rehearse_update as r


class Trial(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.disk = root/'original.raw'
        self.disk.write_bytes(b'A')
        self.adapter = root/'check'
        self.args = argparse.Namespace(disk=self.disk, boot_check=self.adapter)
        self.calls = []
        self.witness()

    def witness(self, **changes):
        obs = dict.fromkeys(['isolated','configuration','authority','application','data','shutdown'], True)
        obs.update(changes)
        self.adapter.write_text("""#!/usr/bin/env python3
import sys,json,pathlib
disk, expected, output=sys.argv[1:]
actual=pathlib.Path(disk).read_text()
assert actual==expected
receipt=json.loads(%r)
receipt.setdefault('release',actual)
pathlib.Path(output).write_text(json.dumps(receipt))
""" % json.dumps(obs))
        self.adapter.chmod(0o700)

    def publish(self, args):
        self.calls.append(args.action)
        self.assertFalse(args.disk.samefile(self.disk))
        self.assertEqual(self.disk.read_bytes(), b'A')
        if args.action=='check':
            return 'verified '+args.disk.read_text()+' installation=test'
        args.disk.write_text('B' if args.action=='activate' else 'A')

    def run_trial(self, publish=None):
        before = self.disk.stat()
        try:
            r.rehearse(self.args,publish or self.publish,['A','B'])
        finally:
            self.assertEqual(before.st_ctime_ns,self.disk.stat().st_ctime_ns)
            self.assertEqual(self.disk.read_bytes(),b'A')
            self.assertEqual(set(self.disk.parent.iterdir()),{self.disk,self.adapter})

    def test_roundtrip(self):
        self.run_trial()
        self.assertEqual(self.calls, ['stage','check','activate','check','check','rollback','check','check'])

    def test_refusals(self):
        for k,v in [('configuration',False),('application',False),('release','A'),
                    ('shutdown',1),('authority',None),('data',False),('isolated',False)]:
            with self.subTest(k=k):
                self.witness(**{k:v})
                with self.assertRaisesRegex(ValueError,k):
                    self.run_trial()
                self.assertNotIn('rollback',self.calls)

    def test_interrupted(self):
        def interrupt(args):
            result = self.publish(args)
            if args.action=='activate':
                raise KeyboardInterrupt
            return result
        with self.assertRaises(KeyboardInterrupt):
            self.run_trial(interrupt)

    def test_detect_independent_source_change(self):
        def change(args):
            self.disk.write_bytes(b'X')
            raise RuntimeError
        with self.assertRaisesRegex(ValueError,'original changed'):
            r.rehearse(self.args,change,['A','B'])
        self.assertEqual(self.disk.read_bytes(),b'X')


if __name__=='__main__':
    unittest.main()
