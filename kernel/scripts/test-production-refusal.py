#!/usr/bin/env python3
"""Offline deck oracle tests: recorded merge58 logs and real small disk files.

Reintroducing the device ban for BSP, omitting the disk check on failure,
or accepting fixture/init/panic output must fail these tests.
"""
import argparse
import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / 'fixtures/production-refusal'
BSP = 'bsp-refusal-test'
EARLY = [
    ('durable=0 net nvme-write=absd nic-ring-fault', 'FAULT FIXTURE UNAVAILABLE nic'),
    ('net-probe nic-tx-hold', 'FAULT FIXTURE UNAVAILABLE nic'),
    ('shell usb-keyboard usb-keyboard-recovery-test=late-entry',
     'FAULT FIXTURE UNAVAILABLE usb-keyboard'),
    ('usb-keyboard xhci-fault=short-read', 'XHCI FAULT UNKNOWN'),
    ('usb-keyboard xhci-pagesize=0', 'XHCI OPTION VALUE INVALID'),
    ('xhci-probe xhci-firmware=release', 'XHCI FIRMWARE MODEL UNKNOWN'),
]


def recorded(option):
    tag = option.replace(' ', '_').replace('=', '_')
    return (FIXTURES / f'drefuse-{tag}.serial.txt').read_bytes()


class RefusalTests(unittest.TestCase):
    def check_case(self, option, text, *, status='7', changed=False,
                   missing_disk=False, baseline=None, missing_log=False):
        with tempfile.TemporaryDirectory(prefix='production-refusal-') as tmp:
            root = Path(tmp)
            disk = root / 'disk'
            disk.write_bytes(b'original disk contents\n')
            before = hashlib.sha256(disk.read_bytes()).hexdigest()
            if changed:
                disk.write_bytes(b'changed disk contents\n')
            if missing_disk:
                disk.unlink()
            log = root / 'serial.log'
            if not missing_log:
                log.write_bytes(text)
            result = subprocess.run(
                ['sh', str(CHECKER), option, status, str(log), str(disk),
                 baseline if baseline is not None else before],
                capture_output=True, text=True)
            return result

    def test_recorded_bsp_accepts_read_only_probe(self):
        result = self.check_case(BSP, recorded(BSP))
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_recorded_six_early_refusals(self):
        for option, message in EARLY:
            with self.subTest(option=option):
                result = self.check_case(option, recorded(option))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertNotEqual(self.check_case(
                    option, recorded(option).replace(message.encode(), b'wrong refusal')).returncode, 0)

    def test_early_device_ban_still_effective(self):
        for option, _ in EARLY:
            for token in ['NVME READ OK', 'BLOCK BACKEND nvme', 'NIC admitted',
                          'XHCI FOUND', 'USER INIT STARTED', 'ABSD PANIC',
                          'KERNEL FAULT vector=13']:
                with self.subTest(option=option, token=token):
                    result = self.check_case(option, recorded(option) + token.encode() + b'\n')
                    self.assertNotEqual(result.returncode, 0)

    def test_bsp_exact_refusal_and_no_fixture_init_or_panic(self):
        text = recorded(BSP)
        for token in ['BSP REFUSAL FIXTURE', 'USER INIT STARTED',
                      'SHELL AUTHORITY handles=1', 'ABSD BOOT OK',
                      'ABSD PANIC', 'KERNEL FAULT vector=13']:
            with self.subTest(token=token):
                self.assertNotEqual(self.check_case(
                    BSP, text + token.encode() + b'\n').returncode, 0)
        for replacement in [b'', b'INIT PROFILE REFUSED startup mode suffix',
                            b'prefix INIT PROFILE REFUSED startup mode',
                            b'INIT PROFILE REFUSED',
                            b'INIT PROFILE REFUSED startup mode\nINIT PROFILE REFUSED startup mode']:
            with self.subTest(replacement=replacement):
                invalid = text.replace(b'INIT PROFILE REFUSED startup mode', replacement)
                self.assertNotEqual(self.check_case(BSP, invalid).returncode, 0)

    def test_wrong_status_and_missing_log(self):
        for option in [BSP, EARLY[0][0]]:
            for status in ['0', '3', '11', 'timeout', '07']:
                with self.subTest(option=option, status=status):
                    result = self.check_case(option, recorded(option), status=status)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('disk sha256: unchanged', result.stdout)
            result = self.check_case(option, b'', missing_log=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('disk sha256: unchanged', result.stdout)

    def test_disk_changes_fail_even_if_refusal_is_valid(self):
        for option in [BSP] + [o for o, _ in EARLY]:
            with self.subTest(option=option):
                result = self.check_case(option, recorded(option), changed=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('disk sha256: CHANGED', result.stderr)

    def test_disk_is_checked_despite_bad_log_and_status(self):
        for option in [BSP] + [o for o, _ in EARLY]:
            with self.subTest(option=option):
                result = self.check_case(option, b'invalid log\n', status='3', changed=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('disk sha256: CHANGED', result.stderr)

    def test_unavailable_disk_or_invalid_baseline_cannot_pass(self):
        for kwargs in [dict(missing_disk=True), dict(baseline=''),
                       dict(baseline='not-a-hash')]:
            with self.subTest(kwargs=kwargs):
                self.assertNotEqual(self.check_case(BSP, recorded(BSP), **kwargs).returncode, 0)

    def test_unknown_option_cannot_bypass_device_ban(self):
        self.assertNotEqual(self.check_case('unknown', recorded(BSP)).returncode, 0)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--checker', type=Path, default=HERE / 'check-production-refusal.sh')
    args, remaining = parser.parse_known_args()
    CHECKER = args.checker.resolve()
    unittest.main(argv=[__file__] + remaining)
