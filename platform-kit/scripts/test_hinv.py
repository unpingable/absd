#!/usr/bin/env python3
"""Host-only real hinv CLI/module controls; syscall transport is substituted."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class Hinv(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='hinv-host-')
        cls.addClassCleanup(cls.temp.cleanup)
        cls.out = Path(cls.temp.name)
        cls.exe = cls.out / 'hinv'
        cls.available = (ROOT / 'src/bin/hinv.rs').exists()
        if not cls.available:
            return
        env = dict(os.environ, RUSTC_BOOTSTRAP='1')
        subprocess.run(['rustc', '--edition=2024', '--crate-name', 'absd_runtime',
                        '--crate-type=rlib', str(ROOT / 'tests/fixtures/hinv_runtime.rs'),
                        '-o', str(cls.out / 'libabsd_runtime.rlib')], check=True, env=env)
        subprocess.run(['rustc', '--edition=2024', str(ROOT / 'src/bin/hinv.rs'),
                        '--extern', f'absd_runtime={cls.out}/libabsd_runtime.rlib',
                        '-o', str(cls.exe)], check=True, env=env)
        subprocess.run(['rustc', '--edition=2024', '--test', str(ROOT / 'tests/hinv_contract.rs'),
                        '--extern', f'absd_runtime={cls.out}/libabsd_runtime.rlib',
                        '-o', str(cls.out / 'contract')], check=True, env=env)

    def run_cli(self, *args, scenario='', trace=''):
        self.assertTrue(self.available, 'hinv cannot run: the command is not implemented')
        return subprocess.run([str(self.exe), *args], capture_output=True,
                              env=dict(os.environ, HINV_SCENARIO=scenario,
                                       **({'HINV_TRACE':str(trace)} if trace else {})), timeout=3)

    def test_help_and_usage_before_inspection(self):
        for arg in ['-h', '--help']:
            r = self.run_cli(arg, scenario='no-inspection')
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn(b'cpu|memory|bus|controller|disk|display', r.stdout)
        for args in [('-c',), ('-c', 'ram'), ('--bogus',), ('extra',), ('-v', '-v')]:
            self.assertEqual(self.run_cli(*args, scenario='no-inspection').returncode, 2)

    def test_real_fact_module_contracts(self):
        self.assertTrue(self.available, 'hinv fact module is not implemented')
        r = subprocess.run([str(self.out / 'contract')], capture_output=True, timeout=5)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_short_partial_view_does_not_invent_capacity_or_interfaces(self):
        r = self.run_cli()
        self.assertEqual(r.returncode, 0, r.stderr)
        for text in [b'partial inventory, normal boot', b'executing CPU', b'allocator-managed',
                     b'installed capacity unknown', b'interfaces(1)', b'boot observation', b'current state unknown']:
            self.assertIn(text, r.stdout)
        for text in [b'rtl0', b'jack 0', b'online CPUs', b'installed RAM:', b'GPU:']:
            self.assertNotIn(text, r.stdout)
        self.assertLess(len(r.stdout.splitlines()), 18)

    def test_network_class_is_delegated_to_interfaces_without_inspection(self):
        trace = self.out / 'network-calls.txt'
        trace.write_text('')
        r = self.run_cli('-c', 'network', scenario='no-inspection', trace=trace)
        self.assertEqual(r.returncode, 2)
        self.assertEqual(trace.read_text(), '')
        r = self.run_cli(trace=trace)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(b'interfaces(1)', r.stdout)
        self.assertNotIn(b'network:', r.stdout)
        self.assertNotIn('observation', trace.read_text())

    def test_bus_only_does_not_attempt_irrelevant_inspection(self):
        trace = self.out / 'bus-calls.txt'
        trace.write_text('')
        r = self.run_cli('-c', 'bus', scenario='no-inspection', trace=trace)
        calls = trace.read_text()
        self.assertEqual((r.returncode, calls), (0, ''), r.stderr)
        self.assertIn(b'full enumeration unavailable in normal boot', r.stdout)
        self.assertNotIn(b'boot records:', r.stdout)
        self.assertNotIn(b'not authorized', r.stdout)

    def test_class_filters_query_only_needed_sources(self):
        r = self.run_cli('-c', 'cpu', scenario='no-inspection')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(b'executing CPU', r.stdout)
        self.assertNotIn(b'memory:', r.stdout)
        self.assertNotIn(b'boot records:', r.stdout)
        for name in ['memory', 'bus', 'controller', 'disk', 'display']:
            r = self.run_cli('-c', name)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn((name + ':').encode(), r.stdout)
            self.assertNotIn(b'cpu:', r.stdout)

    def test_authority_unsupported_busy_and_missing_history_are_distinct(self):
        for scenario, reason in [('denied', b'unavailable: inspection not authorized'),
                                 ('unsupported', b'unavailable: inspection unsupported'),
                                 ('busy', b'busy'), ('missing', b'no matching complete boot record')]:
            r = self.run_cli(scenario=scenario)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn(reason, r.stdout)
            self.assertIn(b'executing CPU', r.stdout)
            self.assertIn(b'installed capacity unknown', r.stdout)
        for name in ['disk', 'display']:
            r = self.run_cli('-c', name, scenario='denied')
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn(b'unavailable: inspection not authorized', r.stdout)
            self.assertNotIn(b'history:', r.stdout)
            self.assertNotIn(b'boot records: unavailable', r.stdout)

    def test_snapshot_loss_and_damaged_records_never_become_facts(self):
        for scenario in ['damaged', 'truncated', 'partial', 'wrong-source', 'malformed']:
            r = self.run_cli('-c', 'display', scenario=scenario)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertNotIn(b'800x600', r.stdout)
            self.assertIn(b'unknown', r.stdout)
        r = self.run_cli('-v', scenario='loss')
        self.assertIn(b'overwritten', r.stdout)
        self.assertIn(b'producer drops=3', r.stdout)
        r = self.run_cli('-c', 'display', scenario='growth')
        self.assertNotIn(b'800x600', r.stdout)
        self.assertNotIn(b'1920', r.stdout)

    def test_model_control_bytes_cannot_inject_terminal_lines(self):
        r = self.run_cli('-c', 'controller', scenario='injection')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn(b'\x1b', r.stdout)
        self.assertIn(b'\\x1b', r.stdout)
        self.assertNotIn(b'\nFORGED', r.stdout)


if __name__ == '__main__':
    unittest.main()
