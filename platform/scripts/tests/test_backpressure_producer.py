"""Exercise the actual fixture on blocked and continuously writable host output."""
import json
import importlib.util
import pathlib
import subprocess
import tempfile
import time
import unittest

SOURCE = pathlib.Path(__file__).resolve().parents[1] / 'fixtures/backpressure-witness/src/main.rs'

spec = importlib.util.spec_from_file_location('records', SOURCE.parents[3] / 'backpressure_records.py')
records = importlib.util.module_from_spec(spec)
spec.loader.exec_module(records)

class ProducerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scratch = tempfile.TemporaryDirectory(prefix='backpressure-producer-')
        cls.binary = pathlib.Path(cls.scratch.name) / 'producer'
        subprocess.run(['rustc', '--edition=2021', str(SOURCE), '-o', str(cls.binary)], check=True)

    @classmethod
    def tearDownClass(cls):
        cls.scratch.cleanup()

    def marker(self, path, process):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            data = path.read_bytes()
            if data.endswith(b'\n'):
                return json.loads(data)
            if process.poll() is not None:
                self.fail('producer ended before marker: ' + repr(process.stderr.read()))
            time.sleep(.005)
        self.fail('marker deadline')

    def test_blocked_before_and_after_new_challenge_then_exact_drain(self):
        with tempfile.TemporaryDirectory() as tmp:
            a, b = [pathlib.Path(tmp)/name for name in ('first','second')]
            a.touch(); b.touch()
            p = subprocess.Popen([str(self.binary), 'boot01', 'nonce01', str(a), str(b), '4000000'],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                def probe(remaining):
                    result = subprocess.run(['printf', 'alive\n'], capture_output=True, timeout=remaining)
                    return result.returncode == 0 and result.stdout == b'alive\n'
                def send(challenge):
                    p.stdin.write(challenge.encode() + b'\n'); p.stdin.flush()
                first, second = records.bracket(
                    read=lambda phase, remaining: (a if phase == 1 else b).read_bytes(),
                    live=lambda: p.poll() is None, probe=probe, send=send,
                    boot='boot01',nonce='nonce01',pid=p.pid,total=4000000,
                    challenge='challenge02',deadline=time.monotonic()+5)
                self.assertEqual(first['state'], 'blocked')
                self.assertEqual(first['timeout'], -110)
                self.assertGreater(first['offset'], 0)
                self.assertLess(first['offset'], 4000000)
                self.assertEqual(second['challenge'], 'challenge02')
                self.assertEqual(second['sequence'], 2)
                self.assertEqual(second['pid'], first['pid'])
                self.assertGreaterEqual(second['offset'], first['offset'])
                out, err = p.communicate(timeout=10)
                self.assertEqual((p.returncode, err), (0, b''))
                self.assertEqual(out, b'\0' * 4000000)
            finally:
                if p.poll() is None: p.kill()
                p.communicate()

    def test_never_blocked_reports_no_witness(self):
        with tempfile.TemporaryDirectory() as tmp:
            a, b = [pathlib.Path(tmp)/name for name in ('first','second')]
            a.touch(); b.touch()
            p = subprocess.run([str(self.binary), 'boot01', 'nonce01', str(a), str(b), '4000000'],
                               stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=10)
            self.assertEqual((p.returncode,p.stderr), (0,b''))
            self.assertEqual(json.loads(a.read_text())['state'], 'unblocked_complete')
            self.assertEqual(b.read_bytes(), b'')
            with self.assertRaises(records.Unwitnessed):
                records.validate(a.read_bytes(),boot='boot01',nonce='nonce01',pid=json.loads(a.read_text())['pid'],sequence=1,challenge='',total=4000000)

    def test_stale_marker_is_not_replaced(self):
        with tempfile.TemporaryDirectory() as tmp:
            a,b=[pathlib.Path(tmp)/name for name in ('first','second')]
            a.write_bytes(b'old-completed-record\n');b.touch()
            p=subprocess.run([str(self.binary),'boot01','nonce01',str(a),str(b),'256'],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,timeout=5)
            self.assertNotEqual(p.returncode,0)
            self.assertIn(b'marker is not empty',p.stderr)
            self.assertEqual(a.read_bytes(),b'old-completed-record\n')
            self.assertEqual(b.read_bytes(),b'')

    def test_missing_marker_is_not_created(self):
        with tempfile.TemporaryDirectory() as tmp:
            a,b=[pathlib.Path(tmp)/name for name in ('first','second')]
            p=subprocess.run([str(self.binary),'boot01','nonce01',str(a),str(b),'256'],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,timeout=5)
            self.assertNotEqual(p.returncode,0)
            self.assertFalse(a.exists())
            self.assertFalse(b.exists())

    def test_closed_challenge_input_cannot_publish_phase_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            a,b=[pathlib.Path(tmp)/name for name in ('first','second')]
            a.touch();b.touch()
            p=subprocess.Popen([str(self.binary),'boot01','nonce01',str(a),str(b),'4000000'],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            try:
                # Do not drain until the producer has reached its terminal error.
                p.wait(timeout=5)
                out,err=p.communicate(timeout=5)
                self.assertNotEqual(p.returncode,0)
                self.assertEqual(json.loads(a.read_text())['state'],'blocked')
                self.assertEqual(b.read_bytes(),b'')
                self.assertIn(b'challenge missing or invalid',err)
                self.assertLess(len(out),4000000)
            finally:
                if p.poll() is None:p.kill()
                p.communicate()

if __name__ == '__main__': unittest.main()
