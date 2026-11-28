import importlib.util
import json
import pathlib
import unittest

P=pathlib.Path(__file__).resolve().parents[1]/'backpressure_records.py'
spec=importlib.util.spec_from_file_location('backpressure_records',P)
module=importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

class RecordTests(unittest.TestCase):
    def record(self, **changes):
        r=dict(schema=1,boot='boot',nonce='nonce',pid=42,sequence=1,challenge='',state='blocked',offset=256,total=4000000,timeout=-110,start=20,end=25)
        r.update(changes)
        return json.dumps(r).encode()+b'\n'
    def validate(self, data, **changes):
        identity=dict(boot='boot',nonce='nonce',pid=42,sequence=1,challenge='',total=4000000,minimum_offset=0)
        identity.update(changes)
        return module.validate(data, **identity)
    def test_valid(self): self.assertEqual(self.validate(self.record())['offset'],256)
    def test_pending_empty_or_partial(self):
        for data in (b'',b'{"schema":1'):
            self.assertIsNone(self.validate(data))
    def test_stale_identity_and_sequence(self):
        for key,value in [('boot','old'),('nonce','old'),('pid',41),('sequence',2),('challenge','old')]:
            with self.subTest(key=key), self.assertRaises(module.Invalid): self.validate(self.record(**{key:value}))
    def test_unblocked_is_indeterminate(self):
        with self.assertRaises(module.Unwitnessed): self.validate(self.record(state='unblocked_complete',offset=4000000,timeout=0))
    def test_wrong_timeout_no_remaining_bytes_or_time(self):
        for changes in [dict(timeout=0),dict(offset=4000000),dict(offset=-1),dict(start=30,end=25),dict(pid=True),dict(offset=1.5)]:
            with self.subTest(changes=changes), self.assertRaises(module.Invalid):self.validate(self.record(**changes))
    def test_second_requires_same_process_new_challenge_and_no_offset_regression(self):
        data=self.record(sequence=2,challenge='new',offset=512)
        self.validate(data,sequence=2,challenge='new',minimum_offset=256)
        with self.assertRaises(module.Invalid):self.validate(data,sequence=2,challenge='new',minimum_offset=1024)
    def test_malformed_committed_record_is_final(self):
        for data in (b'bad\n', b'{}\n',self.record()+self.record()):
            with self.subTest(data=data),self.assertRaises(module.Invalid):self.validate(data)
    def test_duplicate_fields_rejected(self):
        with self.assertRaises(module.Invalid):self.validate(self.record().replace(b'"schema": 1',b'"schema": 0, "schema": 1'))


class BracketTests(unittest.TestCase):
    record = RecordTests.record
    def test_probe_failure_is_not_retried_or_second_witness(self):
        calls=[]
        def read(phase, remaining):
            calls.append(('read',phase))
            return self.record(sequence=phase,challenge='' if phase==1 else 'fresh')
        def probe(remaining): calls.append(('probe',)); return False
        with self.assertRaises(module.ProbeFailed):
            module.bracket(read=read,live=lambda:True,probe=probe,send=lambda challenge:calls.append(('send',)),
                boot='boot',nonce='nonce',pid=42,total=4000000,challenge='fresh',deadline=10,clock=lambda:0)
        self.assertEqual(calls,[('read',1),('probe',)])
    def test_stale_second_stops_before_drain(self):
        calls=[]
        def read(phase,remaining):return self.record(sequence=phase,challenge='' if phase==1 else 'old')
        with self.assertRaises(module.Invalid):
            module.bracket(read=read,live=lambda:True,probe=lambda remaining:True,send=lambda challenge:calls.append(challenge),
                boot='boot',nonce='nonce',pid=42,total=4000000,challenge='fresh',deadline=10,clock=lambda:0)
        self.assertEqual(calls,['fresh'])
    def test_receipt_after_deadline_cannot_pass(self):
        now=[0]
        def read(phase,remaining):now[0]=11;return self.record()
        with self.assertRaises(module.Unwitnessed):
            module.bracket(read=read,live=lambda:True,probe=lambda remaining:self.fail('late probe'),send=lambda challenge:None,
                boot='boot',nonce='nonce',pid=42,total=4000000,challenge='fresh',deadline=10,clock=lambda:now[0])

if __name__=='__main__':unittest.main()
