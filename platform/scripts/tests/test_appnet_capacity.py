"""Offline clock replay of the actual appnet wire orchestration; no SSH or guest."""
import ast
import hashlib
import json
import re
import tempfile
import pathlib
import threading
import types
import sys
import contextlib
import io
import unittest

SOURCE = pathlib.Path(__file__).resolve().parents[1] / 'appnet-wire.py'


def load_wire():
    tree = ast.parse(SOURCE.read_text())
    wanted = {'young', 'young_tagged', 'live_tagged', 'quota_witness', 'quota_result'}
    body = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in wanted]
    wire = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == 'Wire')
    methods = {'quota_probe', 'hostile', 'stop_hostile', 'hostile_throughput', 'at_capacity', 'wait_drips'}
    body += [node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == 'AppnetIndeterminate']
    body.append(ast.ClassDef(name='Wire', bases=[], keywords=[], body=[node for node in wire.body
                    if isinstance(node, ast.FunctionDef) and node.name in methods], decorator_list=[]))
    ns = {'sys': sys, 'hashlib': hashlib, 'json': json, 're': re, 'uuid': types.SimpleNamespace(uuid4=lambda: types.SimpleNamespace(hex='a' * 32)), 'LIFETIME_S': 30, 'RESISTING': ('resist', 'flood'), 'NAME': 'fixture.test', 'OTHER': 'other.test',
          'heartbeat': lambda **kw: None, 'threading': types.SimpleNamespace(Thread=lambda **kw:
          types.SimpleNamespace(start=lambda: None))}
    exec(compile(ast.fix_missing_locations(ast.Module(body=body, type_ignores=[])), str(SOURCE), 'exec'), ns)
    return ns


class Fixture:
    def __init__(self):
        self.starts = {}
        self.drips_lock = threading.Lock()

    @property
    def drips(self):
        return len(self.starts)


class Replay:
    def __init__(self, fail_check=False):
        self.ns = load_wire()
        self.now = 0.0
        self.fixture = Fixture()
        self.procs = []
        self.measurements = []
        self.fail_check = fail_check
        self.ns['time'] = types.SimpleNamespace(monotonic=lambda: self.now, sleep=self.advance)
        self.ns['subprocess'] = types.SimpleNamespace(PIPE=-1, DEVNULL=-3, Popen=self.spawn)
        self.wire = self.ns['Wire']()
        self.wire.client = types.SimpleNamespace(base=lambda op: [])
        self.wire.op = object()
        self.wire.check = self.check
        self.wire.throughput = self.throughput

    def advance(self, seconds):
        self.now += seconds

    def check(self, label, ok, detail=''):
        if self.fail_check or not ok:
            raise AssertionError(label)

    def spawn(self, *args, **kwargs):
        if self.procs:
            self.advance(4.1)
        tag = 'flood' if ' openflood ' in args[0][-1] else 'resist'
        keys = [len(self.fixture.starts) + i for i in range(3)]
        for key, which in zip(keys, ('', tag, tag)):
            self.fixture.starts[key] = (self.now, which)
        proc = types.SimpleNamespace(killed=False, waited=False)
        def kill():
            proc.killed = True
        def wait(timeout=None):
            proc.waited = True
            for key in keys:
                self.fixture.starts.pop(key, None)
        proc.kill, proc.wait = kill, wait
        proc.poll = lambda: 0 if proc.waited else None
        self.procs.append(proc)
        return proc

    def throughput(self, *args):
        self.measurements.append(self.fixture.drips)
        self.advance(23.6)


class CapacityReplayTests(unittest.TestCase):
    def test_pair_has_no_interposed_measurement_and_survives_observed_startup(self):
        replay = Replay()
        pair = replay.wire.hostile('http://fixture.test:80', replay.fixture)
        self.assertEqual(len(pair), 2)
        replay.advance(3.6)
        # Retained timing: old code ages A 23.6 + 4.1 + 3.6 = 31.3 s.
        self.assertEqual(replay.ns['young'](replay.fixture, replay.now, 8), 6)
        self.assertEqual(replay.measurements, [])

    def test_main_runs_separate_cell_then_checks_freshness_before_quota(self):
        replay = Replay()
        tree = ast.parse(SOURCE.read_text())
        main = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'main')
        outer = next(n for n in main.body if isinstance(n, ast.Try))
        # Execute the real main's management setup and quota attempt statements.
        # Only the external management/fetch effects are substituted.
        start = next(i for i, n in enumerate(outer.body) if isinstance(n, ast.Expr)
                     and isinstance(n.value, ast.Call) and isinstance(n.value.func, ast.Attribute)
                     and n.value.func.attr == 'hostile_throughput')
        load = outer.body[start:start + 2]
        region = outer.body[start + 2]
        quota = []
        for node in region.body:
            if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'loaded' for t in node.targets):
                break
            quota.append(node)
        replay.wire.alive = lambda *args: None
        observed = []
        def fetch(*args, **kwargs):
            observed.append(replay.ns['young'](replay.fixture, replay.now, 8))
            replay.advance(3.6)
            return 3, b'', b'network quota in use'
        def quota_probe(url, fixture):
            replay.check('fresh', replay.wire.at_capacity(fixture, 60, fresh_window=8))
            fetch()
        replay.wire.quota_probe = quota_probe
        scope = dict(replay.ns, m=replay.wire, fixture=replay.fixture, url='http://fixture.test:80')
        exec(compile(ast.fix_missing_locations(ast.Module(body=load + quota, type_ignores=[])), str(SOURCE), 'exec'), scope)
        self.assertEqual(replay.measurements, [3])
        self.assertEqual(observed, [6])
        self.assertEqual(len(observed), 1)

    def test_stale_six_socket_count_is_not_fresh_capacity(self):
        replay = Replay()
        replay.wire.hostile('http://fixture.test:80', replay.fixture)
        replay.advance(27.2)
        self.assertEqual(replay.fixture.drips, 6)
        self.assertEqual(replay.ns['young'](replay.fixture, replay.now, 8), 0)
        self.assertFalse(replay.wire.at_capacity(replay.fixture, 1, fresh_window=8))

    def test_fresh_pair_is_eligible_and_boundary_is_strict(self):
        replay = Replay()
        replay.wire.hostile('http://fixture.test:80', replay.fixture)
        self.assertTrue(replay.wire.at_capacity(replay.fixture, 1, fresh_window=8))
        replay.now = 20.5  # first holders exactly at 30 - 8 - 1.5
        self.assertEqual(replay.ns['young'](replay.fixture, replay.now, 8), 3)
        self.assertFalse(replay.wire.at_capacity(replay.fixture, 1, fresh_window=8))

    def test_partial_start_failure_reaps_owned_process_and_preserves_error(self):
        replay = Replay(fail_check=True)
        with self.assertRaisesRegex(AssertionError, 'hostile session 1'):
            replay.wire.hostile('http://fixture.test:80', replay.fixture)
        self.assertTrue(all(p.killed and p.waited for p in replay.procs))
        self.assertEqual(replay.fixture.drips, 0)

    def test_incomplete_hostile_setup_is_indeterminate_and_reaped(self):
        replay = Replay()
        replay.wire.wait_drips = lambda *args, **kwargs: False
        with self.assertRaises(replay.ns['AppnetIndeterminate']):
            replay.wire.hostile('http://fixture.test:80', replay.fixture)
        self.assertTrue(all(p.killed and p.waited for p in replay.procs))

    def test_second_setup_failure_reaps_both_processes(self):
        replay = Replay()
        calls = []
        def check(label, ok, detail=''):
            calls.append(label)
            if len(calls) == 2:
                raise RuntimeError('second holder failed')
        replay.wire.check = check
        with self.assertRaisesRegex(RuntimeError, 'second holder failed'):
            replay.wire.hostile('http://fixture.test:80', replay.fixture)
        self.assertEqual(len(replay.procs), 2)
        self.assertTrue(all(p.killed and p.waited for p in replay.procs))

    def test_heartbeat_start_failure_reaps_newly_created_process(self):
        replay = Replay()
        def fail():
            raise RuntimeError('heartbeat failed')
        replay.ns['threading'] = types.SimpleNamespace(Thread=lambda **kw: types.SimpleNamespace(start=fail))
        with self.assertRaisesRegex(RuntimeError, 'heartbeat failed'):
            replay.wire.hostile('http://fixture.test:80', replay.fixture)
        self.assertTrue(all(p.killed and p.waited for p in replay.procs))

    def test_cleanup_attempts_all_processes_and_preserves_active_failure(self):
        replay = Replay()
        pair = replay.wire.hostile('http://fixture.test:80', replay.fixture)
        def fail(timeout=None):
            raise RuntimeError('wait failed')
        pair[0].wait = fail
        diagnostic = io.StringIO()
        with contextlib.redirect_stderr(diagnostic):
            with self.assertRaisesRegex(RuntimeError, 'original failure'):
                try:
                    raise RuntimeError('original failure')
                finally:
                    replay.wire.stop_hostile(pair)
        self.assertTrue(pair[1].killed and pair[1].waited)
        self.assertIn('wait failed', diagnostic.getvalue())

    def test_measurement_cell_is_one_holder_then_drains_before_pair(self):
        replay = Replay()
        replay.wire.hostile_throughput('http://fixture.test:80', replay.fixture)
        self.assertEqual(replay.measurements, [3])
        self.assertTrue(all(p.killed and p.waited for p in replay.procs))
        self.assertEqual(replay.fixture.drips, 0)
        replay.wire.hostile('http://fixture.test:80', replay.fixture)
        self.assertEqual(replay.fixture.drips, 6)
        self.assertEqual(replay.ns['young'](replay.fixture, replay.now, 8), 6)

    def test_measurement_failure_still_reaps_its_owned_process(self):
        replay = Replay()
        def fail(*args):
            raise RuntimeError('measurement failed')
        replay.wire.throughput = fail
        with self.assertRaisesRegex(RuntimeError, 'measurement failed'):
            replay.wire.hostile_throughput('http://fixture.test:80', replay.fixture)
        self.assertTrue(all(p.killed and p.waited for p in replay.procs))
        self.assertEqual(replay.fixture.drips, 0)



HASH = 'b' * 64
LEASE = f'APPNET LEASE v=1 lease=7 pid=99 request_sha256={HASH}'
POOL = ('APPNET POOL v=1 lease=7 channel=0 scope=2 observed_ms=352425 '
        'live=6 capacity=6 min_remaining_ms=1 status=17')


class TypedWitnessTests(unittest.TestCase):
    def setUp(self):
        self.ns = load_wire()
        self.assertIn("quota_witness", self.ns, "typed witness consumer is absent")
        self.assertIn("quota_result", self.ns, "typed verdict consumer is absent")

    def witness(self, records, **kwargs):
        return self.ns['quota_witness'](records, HASH, **kwargs)

    def test_exact_request_full_pool_refusal_witness(self):
        self.assertEqual(self.witness([LEASE, POOL])['lease'], 7)

    def test_unrelated_lease_and_pool_are_not_selected(self):
        other = [LEASE.replace('lease=7', 'lease=8').replace(HASH, 'c' * 64),
                 POOL.replace('lease=7', 'lease=8').replace('live=6', 'live=2').replace('status=17', 'status=256')]
        self.assertEqual(self.witness(other + [LEASE, POOL])['lease'], 7)

    def test_missing_wrong_hash_duplicate_out_of_order_and_malformed_refuse(self):
        cases = [[POOL], [LEASE], [LEASE.replace(HASH, 'c' * 64), POOL],
                 [LEASE, LEASE, POOL], [LEASE, POOL, POOL], [POOL, LEASE],
                 [LEASE, POOL + ' extra=1'], [LEASE.replace('pid=99', 'pid=-1'), POOL],
                 [LEASE, POOL.replace('lease=7', 'lease=8')],
                 [LEASE, POOL, POOL.replace('scope=2', 'scope=3')],
                 [LEASE, POOL.replace('observed_ms=352425', 'observed_ms=18446744073709551616')],
                 [LEASE, POOL.replace('status=17', 'status=256')],
                 [LEASE.replace('lease=7', 'lease=0'), POOL.replace('lease=7', 'lease=0')],
                 [LEASE.replace('pid=99', 'pid=0'), POOL],
                 [LEASE, POOL.replace('channel=0', 'channel=2')],
                 [LEASE, POOL.replace('scope=2', 'scope=0')]]
        for records in cases:
            with self.subTest(records=records):
                with self.assertRaises(self.ns['AppnetIndeterminate']):
                    self.witness(records)

    def test_expired_none_nonfull_and_capacity_mismatch_are_indeterminate(self):
        for changed in ['min_remaining_ms=0', 'min_remaining_ms=none', 'live=5', 'capacity=7']:
            field = changed.split('=')[0]
            altered = re.sub(rf'{field}=\S+', changed, POOL)
            with self.subTest(changed=changed):
                with self.assertRaises(self.ns['AppnetIndeterminate']):
                    self.witness([LEASE, altered])

    def test_lost_follower_is_indeterminate_even_with_full_record(self):
        with self.assertRaises(self.ns['AppnetIndeterminate']):
            self.witness([LEASE, POOL], complete=False)

    def test_result_matrix_keeps_full_admission_failure_and_promptness(self):
        ns = self.ns
        witness = self.witness([LEASE, POOL])
        result = ns['quota_result'](witness, 3, b'quota', 1.0)
        self.assertEqual(result['disposition'], 'PASS')
        self.assertEqual(ns['quota_result'](dict(witness, status=0), 0, b'', 1.0)['disposition'], 'FAIL')
        self.assertEqual(ns['quota_result'](witness, 3, b'quota', 30.0)['disposition'], 'FAIL')
        for status, rc, err in [(17, 0, b''), (17, 3, b'other'), (7, 3, b'quota')]:
            with self.subTest(status=status, rc=rc, err=err):
                self.assertEqual(ns['quota_result'](dict(witness, status=status), rc, err, 1.0)['disposition'], 'FAIL')

    def run_probe(self, mutate=None, complete=True, parser_error=False, setup=True):
        replay = Replay()
        replay.wire.at_capacity = lambda *a, **kw: setup
        lines, commands, syncs = [], [], []
        def ssh(command, timeout):
            commands.append(command)
            digest = hashlib.sha256(command.encode('utf-8')).hexdigest()
            lines[:] = [LEASE.replace(HASH, digest), POOL]
            if mutate:
                lines[:] = mutate(lines)
            replay.advance(3.6)
            return 3, b'', b'network quota in use'
        def read(mark):
            self.assertEqual(mark, 123)
            if parser_error:
                raise ValueError('bad canonical export')
            return lines
        replay.wire.ssh = ssh
        replay.wire.journal = types.SimpleNamespace(sync=lambda: syncs.append(True) or 123,
                            complete=lambda: (complete or len(syncs) == 1, 'fixture health'), sshd=read)
        with tempfile.TemporaryDirectory() as directory:
            replay.wire.work = pathlib.Path(directory)
            with contextlib.redirect_stdout(io.StringIO()):
                try:
                    result = replay.wire.quota_probe('http://fixture.test:80', replay.fixture)
                except replay.ns['AppnetIndeterminate'] as error:
                    return error.result, commands, syncs
            receipt = json.loads((pathlib.Path(directory) / 'appnet-quota-result.json').read_text())
            self.assertEqual(receipt, result)
            return result, commands, syncs

    def test_actual_probe_marks_exact_exec_and_synchronizes_both_sides(self):
        result, commands, syncs = self.run_probe()
        self.assertEqual(result['disposition'], 'PASS')
        self.assertEqual(len(commands), 1)
        self.assertRegex(commands[0], r'^true APPNET_QUOTA_[0-9a-f]{32}; net /home/operator/fetch http://fixture.test:80/doc.bin$')
        self.assertEqual(hashlib.sha256(commands[0].encode()).hexdigest(), result['request_sha256'])
        self.assertEqual(len(syncs), 2)

    def test_actual_probe_never_retries_nonfull_missing_or_lost_evidence(self):
        for mutate, complete, parser_error in [
                (lambda lines: [lines[0], lines[1].replace('live=6', 'live=5')], True, False),
                (lambda lines: [], True, False), (None, False, False), (None, True, True)]:
            with self.subTest(mutate=mutate, complete=complete, parser_error=parser_error):
                result, commands, _ = self.run_probe(mutate, complete, parser_error)
                self.assertEqual(result['disposition'], 'INDETERMINATE')
                self.assertEqual(len(commands), 1)

    def test_unavailable_physical_setup_hint_is_indeterminate_without_command(self):
        result, commands, syncs = self.run_probe(setup=False)
        self.assertEqual(result['disposition'], 'INDETERMINATE')
        self.assertEqual(commands, [])
        self.assertEqual(syncs, [])

    def test_actual_main_indeterminate_handler_exits_two_and_writes_json(self):
        ns = self.ns
        tree = ast.parse(SOURCE.read_text())
        main = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'main')
        outer = next(n for n in main.body if isinstance(n, ast.Try))
        # Execute the actual handlers, so a generic FAILED/exit1 regression fails.
        run = ast.Try(body=[ast.Raise(exc=ast.Call(func=ast.Name(id='AppnetIndeterminate', ctx=ast.Load()),
                    args=[ast.Constant(value='witness missing')], keywords=[]), cause=None)],
                      handlers=outer.handlers, orelse=[], finalbody=[])
        kept = []
        with tempfile.TemporaryDirectory() as directory:
            scope = dict(ns, work=pathlib.Path(directory), sm=types.SimpleNamespace(Failed=RuntimeError),
                         m=types.SimpleNamespace(keep_forensics=lambda: kept.append(True), boot=None))
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                with self.assertRaises(SystemExit) as exit_status:
                    exec(compile(ast.fix_missing_locations(ast.Module(body=[run], type_ignores=[])), str(SOURCE), 'exec'), scope)
            self.assertEqual(exit_status.exception.code, 2)
            self.assertNotIn('APPNET WIRE FAILED', stderr.getvalue())
            self.assertIn('APPNET WIRE INDETERMINATE', stderr.getvalue())
            self.assertEqual(json.loads((pathlib.Path(directory) / 'appnet-quota-result.json').read_text())['disposition'], 'INDETERMINATE')
            self.assertEqual(kept, [True])

if __name__ == '__main__':
    unittest.main()
