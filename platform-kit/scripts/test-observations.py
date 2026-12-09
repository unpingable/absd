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
        for name in ['ps', 'interfaces']:
            subprocess.run(['rustc', '--edition=2024', str(ROOT / 'src/bin' / (name + '.rs')),
                            '--extern', 'absd_runtime=' + str(library), '-o', str(cls.out / name)],
                           env=env, check=True)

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
        self.assertRegex(result.stdout, rb'47\s+2\s+waiting\s+pipe\s+1\s+-\s+shell\n')
        base = self.run_cli('ps', '-A')
        self.assertEqual(base.stdout.splitlines()[1], b'   47     2 waiting   pipe             1 -   boot-worker')

    def test_filesystem_image_row_is_unnamed_and_unchanged(self):
        result = self.run_cli('ps', '-A', scenario='fs-image')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines()[1], b'   47     2 waiting   pipe             1 -   filesystem-image')
        self.assertEqual(result.stderr, b'')

    def test_json_lines(self):
        result = self.run_cli('ps', '-A', '--json', scenario='fs-image')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout,
            b'{"v":1,"snapshot":"per-slot","slot":3,"pid":47,"ppid":2,"state":"waiting","wait":"pipe","handles":1,"cpu":null,"image":"filesystem-image","image_index":4294967295,"exit":null,"fault_vector":null}\n')
        plain = self.run_cli('ps', '--json', '-A')
        self.assertIn(b'"image":"boot-worker","image_index":30,"exit":null', plain.stdout)
        self.assertEqual(self.run_cli('ps', '--json').returncode, 2)
        self.assertEqual(self.run_cli('ps', '-A', '--json', 'x').returncode, 2)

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
