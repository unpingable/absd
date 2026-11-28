#!/usr/bin/env python3
"""Focused extraction regression: SPAWN/RETIRE counters and missing lifecycle."""
import importlib.util
from pathlib import Path
import unittest
import json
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
    def test_cli_uses_this_occurrence_evidence_and_owner(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            first, second = root/'first.serial', root/'second.serial'
            first.write_bytes(fixture())
            second.write_bytes(b'second boot\n'+fixture())
            receipt, budget = root/'receipt.json', root/'budget.toml'
            argv = ['generator', '--serial', str(first), '--serial', str(second),
                    '--receipt', str(receipt), '--budget', str(budget),
                    '--evidence-reference', 'current-run/receipt.json', '--owner', 'current-owner']
            with patch.object(sys, 'argv', argv), patch.object(generator, 'source_digest', return_value='a'*64):
                generator.main()
            self.assertEqual(json.loads(receipt.read_text())['owner'], 'current-owner')
            self.assertIn('evidence = "current-run/receipt.json"', budget.read_text())
            self.assertIn(generator.sha(receipt.read_bytes()), budget.read_text())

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
