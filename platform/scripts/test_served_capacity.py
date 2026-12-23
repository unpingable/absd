"""Real SERVED emitter, shared reader, and actual caller controls; host only."""
from pathlib import Path
import importlib.util
import json
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
try:
    import served_capacity as reader
except ModuleNotFoundError:
    reader = None


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ServedCapacity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if reader is None:
            return
        cls.temp = tempfile.TemporaryDirectory(prefix='served-capacity-producer-')
        cls.addClassCleanup(cls.temp.cleanup)
        work = Path(cls.temp.name)
        source = (ROOT / 'served/src/absd.rs').read_text()
        start = source.index('fn report_quiescent_capacity(')
        end = source.index('\npub fn run(', start)
        emitter = source[start:end].removesuffix('#[cfg(feature = "ssh")]')
        rust = '''use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
macro_rules! say { ($($arg:tt)*) => { println!($($arg)*) }; }
struct NicLink;
struct Stack<T>(std::marker::PhantomData<T>);
// The emitter is engine-neutral: it reads the census through the two
// absd_net::serve traits, each owning the method it owns in production.
trait Host { fn socket_count(&self)->usize; }
trait Service { fn closing_count(&self)->usize; }
impl<T> Host for Stack<T> { fn socket_count(&self)->usize{4} }
impl<T> Service for Stack<T> { fn closing_count(&self)->usize{0} }
struct Carrier(&'static str);
impl Carrier { fn word(&self)->&str{self.0} }
mod fsd_client { use super::*; pub static PRIVATE:AtomicBool=AtomicBool::new(false); pub fn private_channel_active()->bool{PRIVATE.load(Ordering::SeqCst)} }
mod absd_runtime {
 use super::*;
 pub static FREE:AtomicUsize=AtomicUsize::new(0);
 pub struct Census {pub processes:u64,pub handles:u64,pub pipes:u64,pub cells:u64,pub frames:u64}
 pub fn resource_census()->Result<Census,i64>{Ok(Census{processes:3,handles:58,pipes:24,cells:1,frames:635})}
 pub fn heap_free_pooled_pages()->usize{FREE.load(Ordering::SeqCst)}
 pub fn heap_mapped_pages()->usize{254}
}
'''
        rust += emitter + '''
fn main(){for private in [false,true]{for free in [0,123]{for link in ["up","down","unknown"]{
 fsd_client::PRIVATE.store(private,Ordering::SeqCst);
 absd_runtime::FREE.store(free,Ordering::SeqCst);
 report_quiescent_capacity("abababababababababababababababab",4,0,0,&Stack::<NicLink>(std::marker::PhantomData),Carrier(link));
}}}}
'''
        file = work / 'producer.rs'; file.write_text(rust)
        subprocess.run(['rustc', '+1.95.0', '--edition=2024', str(file), '-o', str(work / 'producer')], check=True, capture_output=True)
        run = subprocess.run([str(work / 'producer')], check=True, capture_output=True, text=True)
        cls.lines = run.stdout.splitlines()
        assert len(cls.lines) == 12
        cls.contain = load('served_contain_consumer', ROOT / 'scripts/contain-matrix.py')
        cls.agent = load('served_agent_consumer', ROOT / 'scripts/agent-exec.py')

    def setUp(self):
        self.assertIsNotNone(reader, 'shared named-field SERVED reader is missing')

    def test_real_emitter_and_both_actual_consumers(self):
        observed = set()
        for line in self.lines:
            row = reader.parse(line)
            observed.add(row['fs_settlement'])
            self.assertIn(row['heap_free_pages'], (0, 123))
            self.assertEqual(row['heap_pages_peak'], 254)
            self.assertEqual(self.contain.capacity_record(line + '\n'), row)
            self.assertEqual(self.agent.capacity(line + '\n'), row)
        self.assertEqual(observed, {'unobserved', 'legacy-pool'})

    def test_reordered_additive_and_historical(self):
        line = self.lines[0]
        expected = reader.parse(line)
        reordered = 'SERVED CAPACITY ' + ' '.join(reversed(line.split()[2:]))
        self.assertEqual(reader.parse(reordered), expected)
        extended = reordered + ' future_counter=ready'
        for consume in (self.contain.capacity_record, self.agent.capacity):
            self.assertEqual(consume(extended + '\n')['future_counter'], 'ready')
        historical = re.sub(r' fs_settlement=\S+', '', line)
        historical = re.sub(r' heap_free_pages=\S+', '', historical)
        self.assertIsNone(reader.parse(historical)['heap_free_pages'])
        self.assertNotIn('fs_settlement', reader.parse(historical))
        no_link = re.sub(r' link=\S+', '', historical)
        self.assertIsNone(self.contain.capacity_record(no_link + '\n'))
        self.assertIsNone(self.agent.capacity(no_link + '\n')['link'])
        changed = dict(expected, fs_settlement='unobserved')
        self.assertEqual(self.agent.capacity_diff(expected, changed), [])

    def test_missing_wrong_and_duplicate_fields_refuse(self):
        line = self.lines[0]
        for field in reader.REQUIRED:
            with self.subTest(field=field):
                missing = re.sub(r' ' + field + r'=\S+', '', line)
                wrong = re.sub(r' ' + field + r'=\S+', ' ' + field + '=-1', line)
                for bad in (missing, wrong, line + ' ' + field + '=1'):
                    with self.assertRaises(ValueError):
                        reader.parse(bad)
        for bad in (line.replace('boot=ab', 'boot=zz', 1), line.replace('link=up', 'link=bogus')):
            with self.assertRaises(ValueError):
                reader.parse(bad)

    def test_unterminated_newest_cut_mid_number_is_unavailable(self):
        # A live log that stops inside the newest record's number: unavailable, not counted, not the older one.
        line = self.lines[0]
        cut = line.index('heap_pages_peak=') + len('heap_pages_peak=') + 1
        live = line + '\n' + line[:cut]
        self.assertIsNone(reader.latest(live))
        self.assertEqual(reader.count(live), 1)
        self.assertEqual(reader.latest(live + line[cut:] + '\n'), reader.parse(line))

    def test_malformed_tail_never_falls_back_or_counts(self):
        line = self.lines[0]
        tails = (' broken', ' future=', ' future=a=b', ' future=x future=y', ' ', '  future=x', ' [console partial]')
        for tail in tails:
            with self.subTest(tail=tail):
                text = line + '\n' + line + tail + '\n'
                self.assertIsNone(reader.latest(text))
                self.assertIsNone(self.contain.capacity_record(text))
                self.assertIsNone(self.agent.capacity(text))
                self.assertEqual(reader.count(text), 1)

    def test_runner_uses_shared_count_and_does_not_infer_settlement(self):
        agent = self.agent
        class OpenFields(agent.FakeSshd):
            def census(self):
                super().census()
                words = self.w[-1].split()[2:]
                self.w[-1] = 'SERVED CAPACITY ' + ' '.join(reversed(words)) + ' fs_settlement=unobserved future=ready\n'
        fake = OpenFields()
        runner = agent.Runner(fake, [], Path(self.temp.name) / 'receipts.jsonl', settle_timeout=.5)
        call = agent.Call('C1', 'session', 1, '', [], 'echo capacity', [], 1)
        receipt = runner.call(call)
        self.assertEqual(receipt['status'], 'ran')
        self.assertIsNotNone(receipt['capacity_after'])
        self.assertEqual(receipt['capacity_after']['fs_settlement'], 'unobserved')
        self.assertNotIn('checks_failed', receipt)

    def test_runner_refuses_malformed_record_after_new_valid_sample(self):
        agent = self.agent
        class InvalidLatest(agent.FakeSshd):
            def census(self):
                super().census()
                if self.reclaimed:
                    self.say(self.w[-1].rstrip('\n') + ' malformed')
        runner = agent.Runner(InvalidLatest(), [], Path(self.temp.name) / 'bad-receipts.jsonl', settle_timeout=.05)
        call = agent.Call('C2', 'session', 1, '', [], 'echo capacity', [], 1)
        receipt = runner.call(call)
        self.assertIsNone(receipt['capacity_after'])
        self.assertTrue(receipt['checks_failed'])


if __name__ == '__main__':
    unittest.main()
