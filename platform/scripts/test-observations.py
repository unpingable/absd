#!/usr/bin/env python3
"""Real process/interface CLIs and runtime reader consume the kernel-shared vectors."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent


class Observations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='absd-observation-cli-')
        cls.out = Path(cls.temp.name)
        env = dict(os.environ, RUSTC_BOOTSTRAP='1')
        library = cls.out / 'libabsd_runtime.rlib'
        subprocess.run(['rustc', '--edition=2024', '--crate-name', 'absd_runtime',
                        '--crate-type=rlib', str(ROOT / 'tests/fixtures/observation_mock_runtime.rs'),
                        '-o', str(library)], env=env, check=True)
        release_source = cls.out / 'release.rs'
        release_source.write_text('pub const KERNEL_ABI:u64=2;pub const APP_ABI:u64=1;')
        release = cls.out / 'libabsd_release.rlib'
        subprocess.run(['rustc', '--edition=2024', '--crate-name', 'absd_release',
                        '--crate-type=rlib', str(release_source), '-o', str(release)], check=True)
        monitor = cls.out / 'libabsd_monitor.rlib'
        subprocess.run(['rustc', '--edition=2024', '--crate-name', 'absd_monitor',
                        '--crate-type=rlib', str(ROOT / 'src/monitor/lib.rs'),
                        '--extern', 'absd_runtime=' + str(library), '--extern', 'absd_fsd=' + str(library), '-o', str(monitor)],
                       env=env, check=True)
        for name in ['ps', 'interfaces', 'sysinfo', 'top']:
            subprocess.run(['rustc', '--edition=2024', str(ROOT / 'src/bin' / (name + '.rs')),
                            '--extern', 'absd_runtime=' + str(library), '--extern', 'absd_release=' + str(release),
                            '--extern', 'absd_monitor=' + str(monitor), '-o', str(cls.out / name)],
                           env=env, check=True)

    def test_top_repeats_and_limits_output(self):
        result = self.run_cli('top', '-b', '-n', '2', '-d', '1', '-o', 'handles')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.count(b'top: snapshot '), 2)
        self.assertIn(b'allocator frames: 1000 free, 100 allocated', result.stdout)
        self.assertIn(b'boot-worker', result.stdout)
        for scenario in ('denied', 'label-malformed'):
            result = self.run_cli('top', '-n', '1', scenario=scenario)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertEqual(result.stdout, b'')
        memory = self.run_cli('top', '--memory', '-n', '2', scenario='denied')
        self.assertEqual(memory.returncode, 0, memory.stderr)
        self.assertEqual(memory.stdout.count(b'allocator frames:'), 2)
        self.assertNotIn(b'PID', memory.stdout)
        self.assertEqual(self.run_cli('top', '--memory', '-o', 'pid').returncode, 2)
        self.assertEqual(self.run_cli('top', '-n', '0').returncode, 2)

    def test_atomic_accounting_and_load_reach_top_and_ps(self):
        result = self.run_cli('top', '-n', '2', '-d', '1', scenario='atomic')
        self.assertEqual(result.returncode, 0, result.stderr)
        first, second = result.stdout.split(b'top: snapshot ')[1:]
        self.assertIn(b'load average (1m 5m 15m): 1.234 0.235 0.050', first)
        self.assertEqual(first.count(b'cpu_pct=n/a'), 3)
        rows = [line.split() for line in second.splitlines() if b'cpu_pct=' in line]
        self.assertEqual([r[0] for r in rows], [b'49', b'48', b'47'])
        self.assertEqual([r[-1] for r in rows], [b'cpu_pct=55.0', b'cpu_pct=45.0', b'cpu_pct=0.0'])
        self.assertTrue(all(b'resident_bytes=69632' in row for row in rows))
        ps = self.run_cli('ps', '-A', '--json', scenario='atomic')
        self.assertEqual(ps.returncode, 0, ps.stderr)
        self.assertEqual(ps.stdout.count(b'"snapshot":"atomic"'), 3)
        self.assertEqual(ps.stdout.count(b'"resident_bytes":69632'), 3)

    def test_top_never_reuses_an_incarnations_counter(self):
        result = self.run_cli('top', '-n', '2', '-d', '1', scenario='atomic-reuse')
        self.assertEqual(result.returncode, 0, result.stderr)
        second = result.stdout.split(b'top: snapshot ')[2]
        rows = [line.split() for line in second.splitlines() if b'cpu_pct=' in line]
        self.assertEqual([r[0] for r in rows], [b'48', b'47', b'49'])
        self.assertEqual(rows[-1][-1], b'cpu_pct=n/a')

    def test_v2_ps_distinguishes_memory_and_queries_retained_incarnation(self):
        listing = self.run_cli('ps', '-A', '--json', scenario='atomic-v2')
        self.assertEqual(listing.returncode, 0, listing.stderr)
        self.assertEqual(listing.stdout.count(b'"v":2'), 3)
        self.assertEqual(listing.stdout.count(b'"boot":"01000000000000000000000000000000"'), 3)
        self.assertEqual(listing.stdout.count(b'"allocated_bytes":null'), 3)
        self.assertEqual(listing.stdout.count(b'"resident_bytes":28672'), 3)
        self.assertEqual(listing.stdout.count(b'"shared_bytes":0'), 3)
        self.assertEqual(listing.stdout.count(b'"charged_bytes":69632'), 3)
        key = '01000000000000000000000000000000:47'
        old = self.run_cli('ps', '--incarnation', key, scenario='atomic-v2')
        self.assertEqual(old.returncode, 0, old.stderr)
        self.assertIn(b'pid=47 incarnation=47 issue=11', old.stdout)
        self.assertIn(b'payer=fsd-account=1:10 root-pid=40', old.stdout)
        self.assertIn(b'class=unsettled-custody blocking=retire-fsd-escrow', old.stdout)
        for scenario in ('atomic-v2-successor', 'atomic', 'atomic-v2-refused'):
            result = self.run_cli('ps', '--incarnation', key, scenario=scenario)
            self.assertEqual((result.returncode, result.stdout), (1, b''))
        for scenario in ('atomic-v2-torn', 'atomic-v2-refused'):
            result = self.run_cli('ps', '-A', scenario=scenario)
            self.assertEqual((result.returncode, result.stdout), (1, b''))
        foreign = self.run_cli('ps', '--incarnation', '0' * 32 + ':47', scenario='atomic-v2')
        self.assertEqual((foreign.returncode, foreign.stdout), (1, b''))

    def test_torn_accounting_snapshot_refuses_without_legacy_fallback(self):
        for command in [('ps', '-A'), ('top', '-n', '1')]:
            result = self.run_cli(*command, scenario='atomic-torn')
            self.assertEqual((result.returncode, result.stdout), (1, b''))
            self.assertIn(b'code=-22', result.stderr)

    def test_init_status_uses_explicit_authority_and_exact_identity(self):
        result = self.run_cli('ps', '--init-status', scenario='atomic')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b'service=sshd state=running pid=3 incarnation=43', result.stdout)
        self.assertIn(b'service=logd state=n/a', result.stdout)
        denied = self.run_cli('ps', '--init-status')
        self.assertEqual((denied.returncode, denied.stdout), (1, b''))
        self.assertIn(b'init status n/a', denied.stderr)

    def test_neutral_init_status_labels_the_same_worker_identity(self):
        subprocess.run(['rustc', '--edition=2024', '--cfg', 'feature="no-ssh"',
                        str(ROOT / 'src/bin/ps.rs'), '--extern',
                        'absd_runtime=' + str(self.out / 'libabsd_runtime.rlib'),
                        '-o', str(self.out / 'neutral-ps')],
                       env=dict(os.environ, RUSTC_BOOTSTRAP='1'), check=True)
        result = self.run_cli('neutral-ps', '--init-status', scenario='atomic')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b'service=served state=running pid=3 incarnation=43', result.stdout)
        self.assertNotIn(b'sshd', result.stdout)

    def test_frame_peak_actual_producer_is_opt_in_and_named(self):
        result = self.run_cli('sysinfo', '--frame-peak')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b'')
        self.assertEqual(len(result.stdout.splitlines()), 1)
        words = result.stdout.decode().split()
        self.assertEqual(words[:2], ['FRAME', 'PEAK'])
        fields = dict(word.split('=', 1) for word in words[2:])
        self.assertEqual(fields['v'], '1')
        self.assertEqual(fields['peak_frames'], '1234')
        self.assertEqual(fields['frame_bytes'], '4096')
        self.assertEqual(fields['boot'], '000102030405060708090a0b0c0d0e0f')
        self.assertEqual(fields['ticks'], '900')
        self.assertEqual(fields['scope'], 'allocator_since_reset')
        extended = self.run_cli('sysinfo', '--frame-peak', scenario='peak-unknown-field')
        self.assertEqual((extended.returncode, extended.stdout), (0, result.stdout))

    def test_frame_peak_refusal_emits_no_observation(self):
        for scenario, code in [('denied', -1), ('peak-unsupported', -38),
                               ('unsupported-version', -22), ('peak-malformed', -22),
                               ('boot-unavailable', -38)]:
            with self.subTest(scenario=scenario):
                result = self.run_cli('sysinfo', '--frame-peak', scenario=scenario)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, b'')
                self.assertIn(str(code).encode(), result.stderr)
                self.assertNotIn(b'peak_frames=', result.stderr)
        self.assertEqual(self.run_cli('sysinfo', '--frame-peak', 'extra').returncode, 2)

    def test_default_sysinfo_matches_pre_draft_consumer_output(self):
        result = self.run_cli('sysinfo')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr, b'')
        self.assertEqual(result.stdout, (ROOT / 'tests/fixtures/sysinfo-default-observation.txt').read_bytes())

    def test_runtime_terminating_shared_wire_vector(self):
        unit = self.out / 'observation-runtime-unit'
        subprocess.run(['rustc', '--edition=2024', '--test',
                        str(ROOT / 'runtime/observation-tests.rs'), '-o', str(unit)],
                       check=True)
        subprocess.run([str(unit)], check=True, timeout=30)
        kernel = os.environ.get('ABSD_PS_KERNEL')
        if kernel:
            relative = 'conformance/session-bound-v1/terminating-process-v1.bin'
            self.assertEqual((ROOT / relative).read_bytes(),
                             (Path(kernel) / relative).read_bytes())
            peak = 'tests/fixtures/frame-peak-v1.hex'
            self.assertEqual((ROOT / peak).read_bytes(), (Path(kernel) / peak).read_bytes())

    def test_ps_unit_tests_pass(self):
        env = dict(os.environ, RUSTC_BOOTSTRAP='1')
        unit = self.out / 'ps-unit'
        subprocess.run(['rustc', '--edition=2024', '--test', str(ROOT / 'src/bin/ps.rs'),
                        '--extern', 'absd_runtime=' + str(self.out / 'libabsd_runtime.rlib'),
                        '-o', str(unit)], env=env, check=True)
        # ABSD_PS_KERNEL names a kernel source tree (check-all passes its
        # canonical one). Given a path, the catalog drift check fails closed.
        kernel = os.environ.get('ABSD_PS_KERNEL')
        if kernel:
            program = Path(kernel) / 'abi/src/program.rs'
            self.assertTrue(program.is_file(), 'ABSD_PS_KERNEL has no abi/src/program.rs: ' + str(program))
            env['ABSD_PS_KERNEL_PROGRAM_RS'] = str(program)
        else:
            env.pop('ABSD_PS_KERNEL_PROGRAM_RS', None)
            print('ps catalog drift check SKIPPED: ABSD_PS_KERNEL not set')
        result = subprocess.run([str(unit)], capture_output=True, env=env, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertRegex(result.stdout, rb'test result: ok\. \d+ passed; 0 failed')

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def run_cli(self, name, *args, scenario=''):
        env = dict(os.environ, OBSERVATION_MOCK=scenario)
        return subprocess.run([str(self.out / name), *args], capture_output=True, env=env, timeout=5)

    def test_embedded_catalog_names_and_unchanged_human_rows(self):
        result = self.run_cli('ps', '-A', scenario='embedded-17')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertRegex(result.stdout, rb'47\s+2\s+waiting\s+pipe\s+1\s+-\s+shell cpu_ms=n/a resident_bytes=n/a\n')
        base = self.run_cli('ps', '-A')
        self.assertEqual(base.stdout.splitlines()[1], b'   47     2 waiting   pipe             1 -   boot-worker cpu_ms=n/a resident_bytes=n/a')

    def test_filesystem_image_row_is_unnamed_and_unchanged(self):
        result = self.run_cli('ps', '-A', scenario='fs-image')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines()[1], b'   47     2 waiting   pipe             1 -   filesystem-image cpu_ms=n/a resident_bytes=n/a')
        self.assertEqual(result.stderr, b'')

    def test_declared_label_is_a_separate_field(self):
        result = self.run_cli('ps', '-A', scenario='fs-image-labelled')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertRegex(result.stdout, rb'\n +12 +11 running +- +0 -   filesystem-image declared=init cpu_ms=n/a resident_bytes=n/a\n')
        result = self.run_cli('ps', '-A', '--json', scenario='fs-image-labelled')
        self.assertIn(b'"image":"filesystem-image","image_index":4294967295', result.stdout)
        self.assertIn(b'"declared_name":"init","incarnation":null', result.stdout)
        bad = self.run_cli('ps', '-A', scenario='label-malformed')
        self.assertEqual(bad.returncode, 1)
        self.assertIn(b'ps: malformed process snapshot slot=3', bad.stderr)

    def test_declared_label_has_no_consumer_beyond_display(self):
        """Owner bound 2026-11-16: the declared label is untrusted display
        metadata. Only the runtime that sends it, the decoder and ps may name
        it; nothing may key policy on it or print it outside ps's own field."""
        allowed = {'runtime/src/process.rs', 'runtime/src/observation.rs', 'runtime/src/display_label_wire.rs',
                   'src/bin/ps.rs', 'src/process_rows.rs', 'runtime/observation-tests.rs', 'scripts/test-observations.py',
                   'scripts/test-process-construction.py', 'tests/fixtures/process_construction.rs.in',
                   # compiles the same runtime sources for the spawn unit's real-hook test
                   'scripts/test-spawn-runtime.py',
                   'tests/fixtures/observation_mock_runtime.rs',
                   # ps's own manual documents its own declared_name field
                   'man/ps.1'}
        # The native C workflow qualification harness reads ps --json rows and selects the shell's
        # bracketed child by kernel-observed fields alone (ppid, image, state, pid, incarnation). These
        # files carry declared_name only as a recorded diagnostic copy, as recorded ps output in
        # fixtures, and as test text proving a label flip changes no verdict; no predicate reads it,
        # and the claim names no role, executable or phase. test_acquisition_compound.py's
        # DeclaredLabelIsNeverRead is a regression guard for the production sources; the label-flip
        # tests are the behavioural check.
        harness = 'scripts/qualification/native-c-workflow/'
        allowed |= {harness + name for name in (
            'acquisition.py', 'evidence.py', 'workflow_fakes.py',
            'test_acquisition_compound.py', 'test_acquisition_settlement.py',
            'fixtures/batch-04-049-compound-scratch-bracket.stdout',
            'fixtures/batch-04-050-compound-scratch-bracket.stdout',
            'fixtures/batch-04-051-ps-settled.stdout',
            'fixtures/loaded-control-027-compound-scratch-bracket.stdout')}
        names = ('display_label', 'declared_name', 'DISPLAY_LABELS', 'RECORD_WORD', 'reset_display_labels_for_test')
        listed = subprocess.run(['git', '-C', str(ROOT), 'grep', '-l', '-I', '-E', '|'.join(names)],
                                capture_output=True, text=True, check=True).stdout.split()
        unexpected = sorted(set(listed) - allowed - {p for p in listed if p.endswith('.md')})
        self.assertEqual(unexpected, [], 'declared-label consumers outside display')
        # The image column is the kernel-observed index alone.
        rows = (ROOT / 'src/process_rows.rs').read_text()
        image_name = rows[rows.index('fn image_name('):rows.index('\npub struct Row')]
        self.assertNotIn('declared', image_name)
        self.assertNotIn('display_label', image_name)

    def test_json_lines(self):
        result = self.run_cli('ps', '-A', '--json', scenario='fs-image')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout,
            b'{"v":1,"snapshot":"per-slot","slot":3,"pid":47,"ppid":2,"state":"waiting","wait":"pipe","handles":1,"cpu":null,"image":"filesystem-image","image_index":4294967295,"exit":null,"fault_vector":null,"declared_name":null,"incarnation":null,"binding":null,"bound_root_pid":null,"bound_root_incarnation":null}\n')
        plain = self.run_cli('ps', '--json', '-A')
        self.assertIn(b'"image":"boot-worker","image_index":30,"exit":null', plain.stdout)
        self.assertEqual(self.run_cli('ps', '--json').returncode, 2)
        self.assertEqual(self.run_cli('ps', '-A', '--json', 'x').returncode, 2)

    def test_incarnation_and_bound_root_reach_actual_cli(self):
        """binding-observe: the kernel's incarnation and bound-root words, from
        the shared kernel vector, through the actual ps."""
        result = self.run_cli('ps', '-A', scenario='bound-member')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertRegex(result.stdout, rb'\n +47 +2 terminating +- +0 -   boot-worker incarnation=61 bound-root=40 bound-root-incarnation=55 cpu_ms=n/a resident_bytes=n/a\n')
        result = self.run_cli('ps', '-A', '--json', scenario='bound-member')
        self.assertIn(b'"state":"terminating"', result.stdout)
        self.assertIn(b'"incarnation":61,"binding":"bound","bound_root_pid":40,"bound_root_incarnation":55}', result.stdout)
        kernel = os.environ.get('ABSD_PS_KERNEL')
        if kernel:
            vector = 'tests/fixtures/observation-process-v1-binding.hex'
            self.assertEqual((ROOT / vector).read_bytes(), (Path(kernel) / vector).read_bytes())

    def test_process_shared_frame_reaches_actual_cli(self):
        for args in [(), ('-A',)]:
            result = self.run_cli('ps', *args)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertRegex(result.stdout, rb'47\s+2\s+waiting\s+pipe\s+1\s+-\s+boot-worker')
            self.assertIn(b'PID identity is scoped to this boot', result.stdout)

    def test_readable_wait_kind_reaches_actual_cli(self):
        result = self.run_cli('ps', scenario='readable-wait')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertRegex(result.stdout, rb'47\s+2\s+waiting\s+readable\s+1\s+-\s+boot-worker')

    def test_interface_and_candidate_shared_frames_reach_actual_cli(self):
        result = self.run_cli('interfaces')
        self.assertEqual(result.returncode, 0, result.stderr)
        for line in [b'driver=rtl8125 pci=02:03.1 initialized=yes', b'ticks 900..901',
                     b'disabled=no carrier=up', b'mac: 02:00:00:12:34:56',
                     b'delivered=11 refused=12 missed=13', b'completed=14 refused=15 errors=16',
                     b'02:03.1 10ec:8125 rev=07 selected']:
            self.assertIn(line, result.stdout)

    def test_interface_on_narrow_terminal(self):
        def tty(*args, scenario=''):
            return subprocess.run([self.out / 'interfaces', *args], capture_output=True,
                env=dict(os.environ, MOCK_TTY='1', COLUMNS='40', OBSERVATION_MOCK=scenario),
                check=True, timeout=5).stdout
        output = tty()
        self.assertTrue(output.startswith(b'rtl8125: link up (initialized)'))
        self.assertIn(b'\n\nPackets\n  Received  11\n  Missed    13', output)
        self.assertLessEqual(max(map(len, output.splitlines())), 40)
        self.assertNotIn(b'ticks', output)
        self.assertEqual(tty('-v'), self.run_cli('interfaces').stdout)
        self.assertIn(b'First stop: RxTrouble(16)', tty(scenario='stall'))
        self.assertIn(b'Counters unavailable', tty(scenario='unavailable'))

    def test_quarantined_interface_reports_first_stop_without_log(self):
        result = self.run_cli('interfaces', scenario='stall')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b'disabled=yes carrier=unknown', result.stdout)
        self.assertIn(b'first driver stop: RxTrouble(16) RX descriptor stall pre-open ISR=0x10', result.stdout)
        self.assertNotIn(b'first driver stop:', self.run_cli('interfaces').stdout)

    def test_missing_device_sample_does_not_claim_zero_counters(self):
        result = self.run_cli('interfaces', scenario='unavailable')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b'initialized=no', result.stdout)
        self.assertIn(b'disabled=unknown carrier=unknown', result.stdout)
        self.assertIn(b'rx: unknown', result.stdout)
        self.assertIn(b'tx: unknown', result.stdout)
        self.assertNotIn(b'delivered=0', result.stdout)

    def test_denied_and_unknown_versions_refuse_without_a_successful_view(self):
        for name in ['ps', 'interfaces']:
            for scenario, code in [('denied', b'-1'), ('unsupported-version', b'-22')]:
                result = self.run_cli(name, scenario=scenario)
                self.assertEqual(result.returncode, 1)
                expected = ((b'ps: process capacity unavailable code=' + code +
                             b'; no partial census reported\n') if name == 'ps' else
                            b'interfaces: unavailable code=' + code + b'\n')
                self.assertEqual(result.stderr, expected)
                self.assertEqual(result.stdout, b'')
            self.assertEqual(self.run_cli(name, '--unsupported').returncode, 2)

    def test_ap_device_query_reports_named_unsupported_and_process_view_still_works(self):
        result = self.run_cli('interfaces', scenario='ap-unsupported')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b'')
        self.assertIn(b'interfaces: unsupported', result.stderr)
        self.assertIn(b'BSP', result.stderr)
        self.assertEqual(self.run_cli('ps', '-A', scenario='ap-unsupported').returncode, 0)


if __name__ == '__main__':
    unittest.main()
