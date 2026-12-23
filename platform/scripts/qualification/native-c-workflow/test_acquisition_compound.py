import json
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest
from unittest import mock
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import acquisition
import adjudicate
import claim

# Probe 027 of the loaded-c control (absd-issue-queue-20261201 smaller-failed-original.tar):
# its only shell child is 129/193, starting (its recorded label says llc; nothing reads it).
LOADED_CONTROL_027 = HERE / 'fixtures/loaded-control-027-compound-scratch-bracket.stdout'
LLC_WORKSPACE = '/home/operator/c-loaded-control/program.cc-46'
# Mode-1 batch-04 bracket probes 049 (before) and 050 (after): child 440/504 runnable under shell 301/365
# (its recorded label says cc1-fe-o0; nothing reads it).
BATCH04_BEFORE = HERE / 'fixtures/batch-04-049-compound-scratch-bracket.stdout'
BATCH04_AFTER = HERE / 'fixtures/batch-04-050-compound-scratch-bracket.stdout'
BATCH04_WORKSPACE = '/home/operator/c-proof-de097ab005a98824/program.cc-301'
BATCH04_RECEIPT = HERE / 'fixtures/batch-04-r2-receipt.json'


def llc_running(after=False):
    """The committed control row (recorded label llc) with starting -> running, as the reviews used."""
    data = LOADED_CONTROL_027.read_bytes()
    if not after:
        data = data[:data.index(b'{"v":1', data.index(b'/home/operator/'))]
    else:
        data = data[data.index(b'/home/operator/'):]
    return data.replace(b'"state":"starting"', b'"state":"running"')


class Raw:
    def __init__(self, data):
        self.data, self.calls = data, []

    def command(self, label, command, **kwargs):
        self.calls.append((label, command, kwargs))
        return 0, self.data, b''


# Labels a guest could claim for itself; MISSING drops the field. None of them may change a verdict.
LABELS = ('cc1-fe-o0', 'llc', 'lld', 'ps', None, '')
MISSING = object()


def relabel(data, pid, label):
    """Rewrite the declared label of one row (pid) or of every row (pid None); nothing else changes."""
    out = []
    for line in data.splitlines(keepends=True):
        if line.startswith(b'{') and (pid is None or json.loads(line)['pid'] == pid):
            row = json.loads(line)
            assert 'declared_name' in row
            row['declared_name'] = label
            line = json.dumps(row, separators=(',', ':')).encode() + b'\n'
        out.append(line)
    return b''.join(out)


def with_label(sample, label):
    sample = dict(sample)
    if label is MISSING:
        sample.pop('declared_name', None)
    else:
        sample['declared_name'] = label
    return sample


class CompoundObservation(unittest.TestCase):
    def test_one_request_retains_the_same_live_child(self):
        raw = Raw(BATCH04_BEFORE.read_bytes())
        result = acquisition.observe(raw, 301, 365, BATCH04_WORKSPACE)
        self.assertEqual(len(raw.calls), 1)
        self.assertEqual((result['parent'], result['child'], result['incarnation']), (301, 440, 504))
        self.assertEqual(result['declared_name'], 'cc1-fe-o0')  # recorded diagnostic text only
        self.assertEqual(result['members'], ['1.bc', '1.o'])
        self.assertEqual(result['last_claim'], 537)
        self.assertTrue(result['scratch_prepublication'])

    def test_after_uses_one_request_and_preserves_identity(self):
        raw = Raw(BATCH04_AFTER.read_bytes())
        result = acquisition.observe(raw, 301, 365, BATCH04_WORKSPACE, after=True)
        self.assertEqual(len(raw.calls), 1)
        self.assertEqual((result['parent'], result['child'], result['incarnation']), (301, 440, 504))
        self.assertEqual(result['last_claim'], 542)

    def test_real_compound_request_has_a_bounded_timeout(self):
        with tempfile.TemporaryDirectory() as directory:
            raw = acquisition.RawEvidence(Path(directory), None, None, None)
            with mock.patch.object(acquisition.evidence, 'ssh',
                                   return_value=(0, BATCH04_BEFORE.read_bytes(), b'')) as ssh:
                result = acquisition.observe(raw, 301, 365, BATCH04_WORKSPACE)
            event = json.loads((Path(directory) / '001-compound-scratch-bracket.json').read_text())
        self.assertEqual(result['child'], 440)
        ssh.assert_called_once()
        self.assertEqual(ssh.call_args.kwargs['timeout'], 24)
        self.assertEqual(event['timeout_seconds'], 24)
        self.assertEqual(event['status'], 'completed')

    def test_starting_child_is_not_live(self):
        # The loaded control's child is starting: refused for its kernel-observed state, not its label.
        data = LOADED_CONTROL_027.read_bytes()
        data = data[:data.index(b'{"v":1', data.index(b'/home/operator/'))]
        self.assertIn(b'"pid":129,"ppid":46,"state":"starting"', data)
        for label in LABELS:
            with self.subTest(label=label), self.assertRaises(acquisition.NotReady):
                acquisition.observe(Raw(relabel(data, 129, label)), 46, 110, LLC_WORKSPACE)

    def test_running_llc_is_an_admitted_live_child(self):
        # Codex r1 on 2627814c: the label was the only thing refusing a running llc. With the label
        # unread, a running successor is an admitted live child, so the claim names no role or phase.
        for after in (False, True):
            with self.subTest(after=after):
                result = acquisition.observe(Raw(llc_running(after)), 46, 110, LLC_WORKSPACE, after=after)
                self.assertEqual((result['parent'], result['child'], result['incarnation'], result['state']),
                                 (46, 129, 193, 'running'))
        for word in ('cc1', 'llc', 'lld', 'compil', 'Ctrl-C delivered while'):
            self.assertNotIn(word, claim.CREDITED)
        self.assertIn("the child's role or executable", claim.NOT_CREDITED)
        self.assertIn('was live when Ctrl-C arrived', claim.NOT_CREDITED)

    def test_label_flip_changes_no_observation(self):
        # Changing only the declared labels leaves every field but the recorded label unchanged.
        cases = ((BATCH04_BEFORE.read_bytes(), 440, 301, 365, BATCH04_WORKSPACE, False),
                 (BATCH04_AFTER.read_bytes(), 440, 301, 365, BATCH04_WORKSPACE, True),
                 (llc_running(False), 129, 46, 110, LLC_WORKSPACE, False),
                 (llc_running(True), 129, 46, 110, LLC_WORKSPACE, True))
        for data, child, shell, shell_id, workspace, after in cases:
            base = acquisition.observe(Raw(data), shell, shell_id, workspace, after=after)
            for label in LABELS:
                for target in (child, None):
                    with self.subTest(child=child, after=after, label=label, every_row=target is None):
                        result = acquisition.observe(Raw(relabel(data, target, label)), shell, shell_id,
                                                     workspace, after=after)
                        strip = lambda d: {k: v for k, v in d.items()
                                           if k not in ('declared_name', 'begin_ns', 'end_ns')}
                        self.assertEqual(strip(result), strip(base))
                        if target is not None:
                            self.assertEqual(result['declared_name'], label)

    def test_label_flip_changes_no_bracket_verdict(self):
        readback = dict(begin_ns=3, end_ns=4, elf_sha256='a' * 64)
        for child, incarnation in ((440, 504), (129, 193)):
            sample = dict(parent=46, child=child, incarnation=incarnation, state='running',
                          scratch_prepublication=True)
            for before_label in LABELS + (MISSING,):
                for after_label in LABELS + (MISSING,):
                    before = with_label(dict(sample, begin_ns=1, end_ns=2), before_label)
                    after = with_label(dict(sample, begin_ns=5, end_ns=6), after_label)
                    with self.subTest(child=child, before=before_label, after=after_label):
                        acquisition.evidence.validate_bracket(before, readback, after, 'a' * 64)
                        broken = dict(after, state='starting')
                        with self.assertRaisesRegex(ValueError, 'Incomplete live prepublication sample'):
                            acquisition.evidence.validate_bracket(before, readback, broken, 'a' * 64)

    def test_starting_or_terminating_child_is_not_a_witness_in_either_position(self):
        for fixture, after in ((BATCH04_BEFORE, False), (BATCH04_AFTER, True)):
            data = fixture.read_bytes()
            self.assertIn(b'"pid":440,"ppid":301,"state":"runnable"', data)
            for state in (b'starting', b'terminating'):
                with self.subTest(after=after, state=state), self.assertRaises(acquisition.NotReady):
                    acquisition.observe(Raw(data.replace(b'"pid":440,"ppid":301,"state":"runnable"',
                                                         b'"pid":440,"ppid":301,"state":"' + state + b'"')),
                                        301, 365, BATCH04_WORKSPACE, after=after)

    def test_starting_or_terminating_child_breaks_the_bracket_in_either_position(self):
        sample = dict(parent=301, child=440, incarnation=504, state='runnable', declared_name='cc1-fe-o0',
                      scratch_prepublication=True)
        readback = dict(begin_ns=3, end_ns=4, elf_sha256='a' * 64)
        for state in ('starting', 'terminating'):
            for position in ('before', 'after'):
                before = dict(sample, begin_ns=1, end_ns=2, **({'state': state} if position == 'before' else {}))
                after = dict(sample, begin_ns=5, end_ns=6, **({'state': state} if position == 'after' else {}))
                with self.subTest(state=state, position=position), self.assertRaises(ValueError):
                    acquisition.evidence.validate_bracket(before, readback, after, 'a' * 64)

    def test_null_incarnation_on_an_unrelated_row_keeps_the_witness(self):
        # Codex r3: only the diagnostic maximum needs incarnations; the shell and child checks stay strict.
        data = BATCH04_AFTER.read_bytes()
        unrelated = b'"image":"file-server","image_index":38,"exit":null,"fault_vector":null,"declared_name":null,"incarnation":66'
        self.assertEqual(data.count(unrelated), 1)
        data = data.replace(unrelated, unrelated[:-2] + b'null')
        result = acquisition.observe(Raw(data), 301, 365, BATCH04_WORKSPACE, after=True)
        self.assertEqual((result['child'], result['incarnation']), (440, 504))
        self.assertEqual(result['last_claim'], 542)
        for strict in (b'"pid":440,', b'"pid":301,'):
            row = next(line for line in data.splitlines() if strict in line)
            broken = data.replace(row, row.replace(b'"incarnation":504', b'"incarnation":null')
                                  .replace(b'"incarnation":365', b'"incarnation":null'))
            with self.subTest(row=strict), self.assertRaises(acquisition.NotReady):
                acquisition.observe(Raw(broken), 301, 365, BATCH04_WORKSPACE, after=True)

    def test_changed_child_is_not_a_bracket(self):
        before = dict(parent=46, child=129, incarnation=193, state='running', declared_name='cc1-fe-o0',
                      scratch_prepublication=True, begin_ns=1, end_ns=2)
        readback = dict(begin_ns=3, end_ns=4, elf_sha256='a' * 64)
        acquisition.evidence.validate_bracket(before, readback, dict(before, begin_ns=5, end_ns=6), 'a' * 64)
        for change in (dict(child=130), dict(incarnation=194), dict(state='exited')):
            with self.subTest(change=change), self.assertRaises(ValueError):
                acquisition.evidence.validate_bracket(before, readback, dict(before, begin_ns=5, end_ns=6, **change),
                                                      'a' * 64)


INVOCATION = ('/build-root/control/native-c-mode1/workflow-driver', '/build-root/control/native-c-mode1/boot-gate.py',
              '/build-root/job/runtime', 'a' * 64)


# The integrated route on the build host (absd-run f6e958f0), checked read-only there; reuse-02 ran the older ea55fb39.
ROUTE_SHA256 = 'f6e958f040424350dd4e4bd13c13b28964f05dbc635322cc5a14cdb205e513db'
INNER_SHA256 = '9be40b5f62b8799cec1fa66a3a1082f3b995552ec1603df632854a14893520e2'
IMAGE_SHA256 = 'f588ec32c45882bae99719b7c2c65b48cd10c8d2829f871f3623467ebb8f8d06'
OLD_ROUTE_SHA256 = 'ea55fb39e9814998e938b72674b68d5423b0b24bbdb9d579574bfa5ce20de360'


def route_text(receipt, timeout=11700, command=None, extra=()):
    """An absd-run terminal receipt in the route's own format (absd-run f6e958f0 lines 168-182)."""
    if command is None:
        command = ['env', f"ABSD_FSD_ACCOUNTED={receipt.get('mode')}", *receipt.get('invocation', [])]
    lines = ['route absd-run ' + ROUTE_SHA256, 'inner ' + INNER_SHA256, 'image ' + IMAGE_SHA256,
             'host fixture-host', 'job /build-root/job', 'job.env ' + '0' * 64,
             f'mode run kvm=1 net=none mem=16G timeout={timeout}', 'command ' + ' '.join(command),
             'start 2026-12-05T00:00:00Z', 'end 2026-12-05T01:30:00Z', 'container-left none', 'rc 0', *extra]
    return '\n'.join(lines) + '\n'


def judge(receipt, **route):
    return adjudicate.judge(receipt, route_text(receipt, **route))


class Adjudication(unittest.TestCase):
    """PASS credits only claim.CREDITED; diagnostics are never read by the adjudicator."""

    def receipt(self, name='cc1-fe-o0', state=None, diagnostics=None, **fields):
        # name is the recorded label; MISSING drops it. The adjudicator must never read it.
        receipt = json.loads(BATCH04_RECEIPT.read_text())
        receipt.update(credited_claim=claim.CREDITED, not_credited=claim.NOT_CREDITED, interrupt_phase_bound=False,
                       mode='1', booted_profiles={'first': '1', 'reboot': '1'}, invocation=list(INVOCATION))
        for event in receipt['events']:
            if event['kind'] == 'compile_sent':
                event['window_seconds'] = 456
            if event['kind'] in ('live_before_readback', 'live_after_readback'):
                if name is MISSING:
                    event.pop('declared_name', None)
                else:
                    event['declared_name'] = name
                if state is not None:
                    event['state'] = state
            if event['kind'] == 'settled':
                event.update(diagnostics=diagnostics or {})
        receipt.update(fields)
        return receipt

    def test_claim_matches_the_committed_scratch_listings(self):
        # Codex r3: the batch-04 listings carry a staging temporary beside 1.bc and 1.o; the claim says so.
        for fixture in (BATCH04_BEFORE, BATCH04_AFTER):
            with self.subTest(fixture=fixture.name):
                self.assertRegex(fixture.read_text(), r'/program\.cc-301/2-[0-9a-f]{8}\.bc\.tmp\n')
        self.assertIn('otherwise only regular files named like a bitcode staging temporary', claim.CREDITED)
        self.assertNotIn('only numbered', claim.CREDITED)

    def test_pass_reason_states_the_narrowed_claim_verbatim(self):
        verdict, reason = judge(self.receipt())
        self.assertEqual(verdict, 'PASS')
        self.assertIn(claim.CREDITED, reason)
        self.assertIn(claim.NOT_CREDITED, reason)
        self.assertIn('which process received the interrupt; whether that child, or any child, was live', reason)

    def test_live_child_passes_as_an_outcome_credit(self):
        # Codex r2: a waiting child in both samples. The credit is the outcome; its state at Ctrl-C is not claimed.
        for state in ('waiting', 'running', 'runnable'):
            with self.subTest(state=state):
                verdict, reason = judge(self.receipt(state=state))
                self.assertEqual(verdict, 'PASS')
                self.assertIn('running, runnable or waiting', reason)
                self.assertIn('NOT credited', reason)

    def test_not_live_child_in_either_sample_fails(self):
        for state in ('starting', 'terminating', 'exited', 'zombie', 'blocked-unknown'):
            for position in ('live_before_readback', 'live_after_readback'):
                with self.subTest(state=state, position=position):
                    receipt = self.receipt()
                    next(e for e in receipt['events'] if e['kind'] == position)['state'] = state
                    self.assertEqual(judge(receipt)[0], 'FAIL')

    def test_label_flip_changes_no_verdict(self):
        # Codex r1 on 2627814c: changing only the labels flipped FAIL to PASS. Now it changes nothing,
        # for PASS and for FAIL, whether both samples, one sample or neither carries a label.
        failing = dict(state='starting')
        for fields in ({}, failing):
            expected = judge(self.receipt(**fields))
            self.assertEqual(expected[0], 'FAIL' if fields else 'PASS')
            for before in LABELS + (MISSING,):
                for after in LABELS + (MISSING,):
                    with self.subTest(fields=fields, before=before, after=after):
                        receipt = self.receipt(**fields)
                        for kind, label in (('live_before_readback', before), ('live_after_readback', after)):
                            event = next(e for e in receipt['events'] if e['kind'] == kind)
                            event.pop('declared_name', None)
                            if label is not MISSING:
                                event['declared_name'] = label
                        self.assertEqual(judge(receipt), expected)

    def test_receipt_without_the_claim_fails(self):
        self.assertEqual(adjudicate.judge(json.loads(BATCH04_RECEIPT.read_text()))[0], 'FAIL')
        for field, value in (('credited_claim', 'foreground interruption verified'), ('not_credited', None)):
            with self.subTest(field=field):
                self.assertEqual(judge(self.receipt(**{field: value}))[0], 'FAIL')

    def test_phase_bound_has_one_authoritative_top_level_field(self):
        # Codex r3: the top-level flag true or absent, with a false copy elsewhere, must not PASS.
        for value in (True, None, 0, 'false'):
            with self.subTest(top=value):
                receipt = self.receipt()
                next(e for e in receipt['events'] if e['kind'] == 'settled')['interrupt_phase_bound'] = False
                if value is None:
                    del receipt['interrupt_phase_bound']
                else:
                    receipt['interrupt_phase_bound'] = value
                self.assertEqual(judge(receipt)[0], 'FAIL')

    def test_contradicting_copy_of_phase_bound_fails(self):
        receipt = self.receipt()
        next(e for e in receipt['events'] if e['kind'] == 'settled')['interrupt_phase_bound'] = True
        self.assertEqual(judge(receipt)[0], 'FAIL')
        receipt = self.receipt()
        next(e for e in receipt['events'] if e['kind'] == 'settled')['interrupt_phase_bound'] = False
        self.assertEqual(judge(receipt)[0], 'PASS')

    def test_effective_limits_and_mode_are_bound(self):
        cases = (
            dict(mode='0'),
            dict(mode='2', booted_profiles={'first': '2', 'reboot': '2'}),
            dict(booted_profiles={'first': '1', 'reboot': '0'}),
            dict(booted_profiles=None),
        )
        for fields in cases:
            with self.subTest(fields=fields):
                self.assertEqual(judge(self.receipt(**fields))[0], 'FAIL')

    def test_pass_requires_the_route_receipt(self):
        self.assertEqual(judge(self.receipt())[0], 'PASS')
        self.assertEqual(adjudicate.judge(self.receipt())[0], 'FAIL')
        self.assertEqual(adjudicate.judge_workflow(self.receipt())[0], 'WORKFLOW_OK')

    def test_route_timeout_and_command_are_bound_by_the_route_receipt(self):
        receipt = self.receipt()
        cases = (
            dict(timeout=7200),
            dict(timeout=11701),
            # Codex r4: the route enforced 7200 while a child env override told the driver 11700.
            dict(timeout=7200, command=['env', 'ABSD_RUN_TIMEOUT=11700', *INVOCATION]),
            # Even with the right route timeout, any environment override in the command refuses.
            dict(command=['env', 'ABSD_RUN_TIMEOUT=11700', *INVOCATION]),
            dict(command=['env', 'ABSD_FSD_ACCOUNTED=0', *INVOCATION]),
            dict(command=['/other/workflow-driver', *INVOCATION[1:]]),
            dict(extra=('tampered tmp is a link',)),
            dict(extra=('rc 1',)),
            dict(extra=('mode run kvm=1 net=none mem=16G timeout=11700',)),
        )
        for route in cases:
            with self.subTest(route=route):
                self.assertEqual(judge(receipt, **route)[0], 'FAIL')
        self.assertEqual(judge(receipt, command=list(INVOCATION))[0], 'PASS')

    def test_real_route_receipt_format(self):
        # mode0 reuse-02's absd-run receipt (three source lines): parsed, and refused for its 7200 s timeout.
        text = (HERE / 'fixtures/mode0-reuse-02-route-receipt.txt').read_text()
        command = shlex.split(adjudicate.route_record(text)['command'])
        receipt = self.receipt(mode='0', booted_profiles={'first': '0', 'reboot': '0'}, invocation=command[2:])
        verdict, reason = adjudicate.judge(receipt, text)
        self.assertEqual(verdict, 'FAIL')
        self.assertEqual(reason, "route timeout is not 11700: 'run kvm=0 net=none mem=16G timeout=7200'")
        # With the timeout fixed it is still refused: it ran the older route, not the integrated one.
        verdict, reason = adjudicate.judge(receipt, text.replace('timeout=7200', 'timeout=11700'))
        self.assertEqual(verdict, 'FAIL')
        self.assertIn(f"route receipt route is not the integrated route: 'absd-run {OLD_ROUTE_SHA256}'", reason)
        current = text.replace('timeout=7200', 'timeout=11700').replace(OLD_ROUTE_SHA256, ROUTE_SHA256)
        self.assertEqual(adjudicate.judge(receipt, current)[0], 'PASS')

    def test_route_identity_is_bound_by_the_route_receipt(self):
        receipt = self.receipt()
        base = route_text(receipt)
        for old, new in ((ROUTE_SHA256, OLD_ROUTE_SHA256), (INNER_SHA256, '0' * 64), (IMAGE_SHA256, '0' * 64),
                         ('route absd-run ', 'route other-run ')):
            with self.subTest(old=old, new=new):
                verdict, reason = adjudicate.judge(receipt, base.replace(old, new, 1))
                self.assertEqual(verdict, 'FAIL')
                self.assertIn('is not the integrated route', reason)
        for key in ('route', 'inner', 'image'):
            with self.subTest(missing=key):
                text = ''.join(line + '\n' for line in base.splitlines() if not line.startswith(key + ' '))
                self.assertEqual(adjudicate.judge(receipt, text)[0], 'FAIL')
        self.assertEqual(adjudicate.REQUIRED_ROUTE, dict(route='absd-run ' + ROUTE_SHA256, inner=INNER_SHA256,
                                                         image=IMAGE_SHA256))

    def test_effective_window_is_bound(self):
        # Codex r3 module reassignment: the source passes the constant, the call evaluates to 300.
        for window in (300, 455, 457, None, 456.0):
            with self.subTest(window=window):
                receipt = self.receipt()
                receipt['events'][0]['window_seconds'] = window
                self.assertEqual(judge(receipt)[0], 'FAIL')

    def test_diagnostics_neither_make_nor_break_a_verdict(self):
        bad = dict(incarnation_plus_one=False, closing_last_claim=None)
        good = dict(incarnation_plus_one=True, closing_last_claim=542)
        self.assertEqual(judge(self.receipt(diagnostics=bad))[0], 'PASS')
        self.assertEqual(judge(self.receipt(state='starting', diagnostics=good))[0], 'FAIL')


class EffectiveLaunchRecord(unittest.TestCase):
    """The receipt binds what actually ran, whatever the source text says."""

    def test_shell_double_assignment_reaches_the_route_receipt_and_fails(self):
        # Codex r3/r4: the launcher line says 11700, bash gives absd-run the later "7200", and absd-run
        # records the value it enforced: `timeout=${ABSD_TIMEOUT:-3300}` in its own receipt.
        out = subprocess.run(['bash', '-c', 'ABSD_TIMEOUT=11700 ABSD_TIMEOUT="7200" env'],
                             capture_output=True, text=True, check=True).stdout
        effective = dict(line.split('=', 1) for line in out.splitlines() if line.startswith('ABSD_TIMEOUT='))
        self.assertEqual(effective['ABSD_TIMEOUT'], '7200')
        receipt = Adjudication.receipt(Adjudication())
        verdict, reason = judge(receipt, timeout=int(effective['ABSD_TIMEOUT']))
        self.assertEqual(verdict, 'FAIL')
        self.assertIn('route timeout is not 11700', reason)

    def test_duplicate_keys_refuse_whatever_their_order(self):
        # Codex r4: the CLI kept the last of duplicate keys, so order decided credit.
        receipt = Adjudication.receipt(Adjudication())
        text = json.dumps(receipt)
        cases = (
            ('"interrupt_phase_bound": false', '"interrupt_phase_bound": true, "interrupt_phase_bound": false'),
            ('"interrupt_phase_bound": false', '"interrupt_phase_bound": false, "interrupt_phase_bound": true'),
            ('"window_seconds": 456', '"window_seconds": 300, "window_seconds": 456'),
            ('"mode": "1"', '"mode": "0", "mode": "1"'),
        )
        with tempfile.TemporaryDirectory() as directory:
            route = Path(directory) / 'route.txt'
            route.write_text(route_text(receipt))
            for old, new in cases:
                self.assertEqual(text.count(old), 1, old)
                with self.subTest(new=new):
                    with self.assertRaisesRegex(ValueError, 'duplicate JSON key'):
                        adjudicate.load_receipt(text.replace(old, new))
                    path = Path(directory) / 'receipt.json'
                    path.write_text(text.replace(old, new))
                    result = subprocess.run([sys.executable, '-B', '-I', str(HERE / 'adjudicate.py'), str(path),
                                             '--route-receipt', str(route)], capture_output=True, text=True)
                    self.assertEqual(result.returncode, 1, result.stdout)
                    self.assertIn('duplicate JSON key', result.stdout)
            path = Path(directory) / 'receipt.json'
            path.write_text(text)
            result = subprocess.run([sys.executable, '-B', '-I', str(HERE / 'adjudicate.py'), str(path),
                                     '--route-receipt', str(route)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertTrue(result.stdout.startswith('PASS ' + claim.CREDITED))

    def test_module_reassignment_reaches_the_receipt_and_fails(self):
        # Codex r3: the driver passes acquisition.INTERRUPT_WINDOW_SECONDS after setting it to 300.
        import workflow_fakes as fakes
        with mock.patch.object(acquisition, 'INTERRUPT_WINDOW_SECONDS', 300), \
                mock.patch.object(acquisition, 'sample_bracket', side_effect=ValueError('stop after compile_sent')), \
                mock.patch.object(acquisition.evidence, 'ssh', side_effect=fakes.Ssh([fakes.batch04_settled()])), \
                mock.patch.object(acquisition.evidence, 'readback', side_effect=fakes.prior_readback), \
                tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                acquisition.acquire(acquisition.RawEvidence(Path(directory), None, None, None), fakes.Term(),
                                    fakes.Backend, None, root=fakes.ROOT, inputs=fakes.INPUTS,
                                    shell=fakes.BATCH04_SHELL, nonce=fakes.NONCE, prior=fakes.PRIOR,
                                    window_seconds=acquisition.INTERRUPT_WINDOW_SECONDS)
            compile_sent = json.loads((Path(directory) / 'acquisition.json').read_text())[0]
            # The adjudicator's literal is not moved by the reassignment.
            self.assertEqual(adjudicate.REQUIRED_WINDOW_SECONDS, 456)
        self.assertEqual(compile_sent['window_seconds'], 300)
        receipt = Adjudication.receipt(Adjudication())
        receipt['events'][0]['window_seconds'] = compile_sent['window_seconds']
        self.assertEqual(judge(receipt), ('FAIL', 'effective interruption window 300 is not 456'))


class DeclaredLabelIsNeverRead(unittest.TestCase):
    """Owner binding 2026-11-16: the declared label is untrusted display metadata. In the harness it may
    only be copied into a record; scripts/test-observations.py admits these files on that basis."""

    SOURCES = ('acquisition.py', 'adjudicate.py', 'evidence.py', 'claim.py', 'stock_observation.py',
               'scratch_observation.py', 'freeze_check.py', 'launch_settings.py', 'boot-gate.py', 'workflow-driver')
    RECORD = 'declared_name=row.get("declared_name")'

    def test_production_sources_only_copy_the_label(self):
        import ast
        for name in self.SOURCES:
            source = (HERE / name).read_text()
            with self.subTest(source=name):
                for line in source.splitlines():
                    code = line.split('#', 1)[0]
                    if 'declared_name' in code:
                        self.assertIn(self.RECORD, code, line)
                        self.assertEqual(code.count('declared_name'), 2, line)
                # The copy is a keyword of a dict() record, never inside any test or comparison.
                tree = ast.parse(source)
                for node in ast.walk(tree):
                    tests = []
                    if isinstance(node, (ast.If, ast.While, ast.IfExp, ast.Assert)):
                        tests.append(node.test)
                    elif isinstance(node, ast.comprehension):
                        tests.extend(node.ifs)
                    elif isinstance(node, (ast.Compare, ast.BoolOp, ast.Match)):
                        tests.append(node)
                    for test in tests:
                        self.assertNotIn('declared_name', ast.unparse(test), ast.unparse(test))
                    if isinstance(node, ast.Call) and any(k.arg == 'declared_name' for k in node.keywords):
                        self.assertEqual(ast.unparse(node.func), 'dict')

    def test_no_phase_constant_survives(self):
        for name in self.SOURCES:
            with self.subTest(source=name):
                self.assertNotIn('CREDITED_PHASE', (HERE / name).read_text())


def load_boot_gate():
    import importlib.util
    spec = importlib.util.spec_from_file_location('boot_gate', HERE / 'boot-gate.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class StrictJsonEverywhere(unittest.TestCase):
    """Codex r5: a first.closed.json with "profile" "1" then "0" must refuse in every reader, either order."""

    ADMISSION = 'a' * 64

    def first_closed(self, gate, profile):
        body = json.dumps(dict(phase='first', rc=0, backing=str(gate.BACKING), admission_sha256=self.ADMISSION,
                               iso_sha256=gate.INPUTS['absd-operator.iso'], stopped_sha256='b' * 64,
                               profile='0'), sort_keys=True)
        return body.replace('"profile": "0"', profile)

    def gate_input_digest(self, gate, text):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory).resolve()
            (work / 'first.closed.json').write_text(text)
            return gate.input_digest('reboot', work, self.ADMISSION)

    def test_boot_gate_refuses_duplicate_profile_in_both_orders(self):
        gate = load_boot_gate()
        self.assertEqual(self.gate_input_digest(gate, self.first_closed(gate, '"profile": "0"')), 'b' * 64)
        for profile in ('"profile": "1", "profile": "0"', '"profile": "0", "profile": "1"'):
            with self.subTest(profile=profile):
                with self.assertRaisesRegex(SystemExit, "NATIVE C BOOT REFUSED duplicate JSON key 'profile'"):
                    self.gate_input_digest(gate, self.first_closed(gate, profile))
                with self.assertRaisesRegex(ValueError, "duplicate JSON key 'profile'"):
                    adjudicate.load_receipt(self.first_closed(gate, profile))

    def test_boot_gate_has_no_lenient_json_read(self):
        source = (HERE / 'boot-gate.py').read_text()
        self.assertEqual(source.count('json.loads('), 1)
        self.assertIn('json.loads(data, object_pairs_hook=unique_pairs)', source)
        self.assertNotIn('json.load(', source)
        gate = load_boot_gate()
        with self.assertRaisesRegex(SystemExit, 'duplicate JSON key'):
            gate.load_json('{"loopback_port": 1, "loopback_port": 22288}')
        driver = (HERE / 'workflow-driver').read_text()
        self.assertNotIn('json.loads(', driver)
        self.assertNotIn('json.load(', driver)

    def test_driver_pins_the_strict_boot_gate(self):
        import hashlib
        digest = hashlib.sha256((HERE / 'boot-gate.py').read_bytes()).hexdigest()
        self.assertIn(f'GATE_SHA256 = "{digest}"', (HERE / 'workflow-driver').read_text())


if __name__ == '__main__':
    unittest.main()
