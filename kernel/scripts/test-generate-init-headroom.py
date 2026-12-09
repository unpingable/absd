#!/usr/bin/env python3
"""Focused extraction regression: SPAWN/RETIRE counters and missing lifecycle."""
import importlib.util
from pathlib import Path
import unittest
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('generator', Path(__file__).with_name('generate-init-headroom.py'))
generator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(generator)


def row(kind, used, peak):
    return (f'E24 CENSUS {kind} pid=1 total=73 admitted_used=58 used={used} '
            f'peak={peak} idle_own={73-used} idle_all=73 free=100 allocated=0\n').encode()


def fixture():
    return (row('ADMIT', 58, 58) + row('PEAK', 61, 61) + row('SPAWN', 63, 63)
            + b'FSD READY\nSERVED SHUTDOWN action=halt\n'
            + b'SERVED SHUTDOWN FINALIZED status=0\n' + row('RETIRE', 0, 64))


class Extraction(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.kernel = root/'kernel'
        (self.kernel/'budgets').mkdir(parents=True)
        (self.kernel/'src.rs').write_text('// measured kernel\n')
        (self.kernel/'budgets/served-init-headroom.toml').write_text('# no entries yet\n')
        git = lambda *a: subprocess.run(['git', '-C', str(self.kernel), '-c', 'user.name=t', '-c', 'user.email=t@t',
                                         *a], check=True, capture_output=True, text=True).stdout.strip()
        self.git = git
        git('init', '-q'); git('add', '-A'); git('commit', '-q', '-m', 'measured')
        self.identity_data = dict(kernel=git('rev-parse', 'HEAD'), platform='b'*40,
                                  features='frame-admission-v0,e24-headroom,e24-init-census',
                                  accounted_profile='0', census_iso_sha256='c'*64,
                                  kernel_elf_sha256='d'*64, init_elf_sha256='e'*64)
        self.run_dir = root/'run'
        self.run_dir.mkdir()
        self.serials = [self.run_dir/'censusdev-1.serial', self.run_dir/'censusdev-2.serial']
        self.serials[0].write_bytes(fixture())
        self.serials[1].write_bytes(b'second boot\n'+fixture())
        self.write_identity()

    def write_identity(self, **change):
        self.identity = self.run_dir/'identity.json'
        self.identity.write_text(json.dumps({**self.identity_data, **change}, indent=2))
        for serial in self.serials:
            serial.with_name(serial.name.removesuffix('.serial') + '.validation.json').write_text(json.dumps(dict(
                disposition='validated-collection', serial_sha256=generator.sha(serial.read_bytes()),
                identity_sha256=generator.sha(self.identity.read_bytes()))))

    def generate(self):
        receipt, budget = self.run_dir/'receipt.json', self.kernel/'budgets/served-init-headroom.toml'
        argv = ['generator', '--serial', str(self.serials[0]), '--serial', str(self.serials[1]),
                '--identity', str(self.identity), '--receipt', str(receipt), '--budget', str(budget),
                '--evidence-reference', 'current-run/receipt.json', '--owner', 'current-owner']
        cwd = os.getcwd()
        os.chdir(self.kernel)
        try:
            with patch.object(sys, 'argv', argv), contextlib.redirect_stdout(io.StringIO()):
                generator.main()
        finally:
            os.chdir(cwd)
        return receipt, budget

    def test_record_names_the_measured_build(self):
        receipt, budget = self.generate()
        text = budget.read_text()
        self.assertEqual(json.loads(receipt.read_text())['owner'], 'current-owner')
        self.assertIn('evidence = "current-run/receipt.json"', text)
        self.assertIn(generator.sha(receipt.read_bytes()), text)
        for line in (f'measured_kernel = "{self.identity_data["kernel"]}"', f'measured_platform = "{"b"*40}"',
                     'measured_features = "frame-admission-v0,e24-headroom,e24-init-census"',
                     'fsd_accounted = "0"', f'kernel_elf_sha256 = "{"d"*64}"', f'init_elf_sha256 = "{"e"*64}"',
                     f'identity_sha256 = "{generator.sha(self.identity.read_bytes())}"'):
            self.assertIn(line, text)

    def test_accounted_census_records_mode_one(self):
        self.write_identity(accounted_profile='1')
        receipt, budget = self.generate()
        self.assertIn('fsd_accounted = "1"', budget.read_text())
        self.assertIn('\n[accounted]\n', budget.read_text())
        self.assertNotIn('\n[legacy]\n', budget.read_text())
        self.assertEqual(json.loads(receipt.read_text())['measurement_profile']['fsd_accounted'], 1)

    def test_each_mode_writes_its_own_entry_and_keeps_the_other(self):
        _, budget = self.generate()
        legacy = budget.read_text().split('\n[legacy]\n')[1]
        self.write_identity(accounted_profile='1')
        receipt, _ = self.generate()
        text = budget.read_text()
        self.assertEqual(text.count('[legacy]\n'), 1)
        self.assertEqual(text.count('[accounted]\n'), 1)
        self.assertLess(text.index('[legacy]\n'), text.index('[accounted]\n'))
        # The legacy entry is kept unchanged; the accounted entry is the new census.
        self.assertEqual(text.split('\n[legacy]\n')[1].split('\n[accounted]\n')[0], legacy)
        accounted = text.split('\n[accounted]\n')[1]
        self.assertIn('fsd_accounted = "1"', accounted)
        self.assertIn(generator.sha(receipt.read_bytes()), accounted)
        # Regenerating legacy replaces only the legacy entry.
        self.write_identity(accounted_profile='0', census_iso_sha256='9'*64)
        self.generate()
        again = budget.read_text()
        self.assertEqual(again.split('\n[accounted]\n')[1], accounted)
        self.assertIn('census_iso_sha256 = "' + '9'*64 + '"', again.split('\n[accounted]\n')[0])

    def test_single_entry_record_refused(self):
        (self.kernel/'budgets/served-init-headroom.toml').write_text('ram_mib = 256\nfsd_accounted = "1"\n')
        with self.assertRaisesRegex(AssertionError, 'not a per-mode record'):
            self.generate()

    def test_old_captures_under_a_new_kernel_refused(self):
        (self.kernel/'src.rs').write_text('// changed kernel\n')
        self.git('commit', '-q', '-am', 'later kernel')
        with self.assertRaisesRegex(AssertionError, 'run a fresh census'):
            self.generate()

    def test_uncommitted_kernel_change_refused(self):
        (self.kernel/'src.rs').write_text('// uncommitted\n')
        with self.assertRaisesRegex(AssertionError, 'tracked changes'):
            self.generate()

    def test_capture_not_the_validated_one_refused(self):
        self.serials[1].write_bytes(b'other boot\n'+fixture())
        with self.assertRaisesRegex(AssertionError, 'not the validated one'):
            self.generate()

    def test_capture_validated_against_another_identity_refused(self):
        self.identity.write_text(json.dumps({**self.identity_data, 'platform': 'f'*40}, indent=2))
        with self.assertRaisesRegex(AssertionError, 'another identity'):
            self.generate()

    def test_identity_without_image_hashes_refused(self):
        self.write_identity(init_elf_sha256=None)
        with self.assertRaisesRegex(AssertionError, 'init_elf_sha256'):
            self.generate()

    def test_identity_without_mode_refused(self):
        self.write_identity(accounted_profile=None)
        with self.assertRaisesRegex(AssertionError, 'ABSD_FSD_ACCOUNTED'):
            self.generate()

    def test_all_rows_and_interval_carry(self):
        result = generator.extract(fixture())
        self.assertEqual((result['startup_peak'], result['steady_peak'], result['life_peak']), (63, 63, 64))
        self.assertEqual(len(result['records']), 4)

    def test_missing_retire(self):
        with self.assertRaises(AssertionError):
            generator.extract(fixture().replace(row('RETIRE', 0, 64), b''))

    def test_counter_regression(self):
        with self.assertRaises(AssertionError):
            generator.extract(fixture().replace(row('RETIRE', 0, 64), row('RETIRE', 0, 62)))

    def test_incomplete_row(self):
        with self.assertRaises(AssertionError):
            generator.extract(fixture().replace(b'idle_own=15 ', b''))


if __name__ == '__main__':
    unittest.main()
