#!/usr/bin/env python3
"""Host regression: a plausible summary never overrides producer failure."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class RunnerStatus(unittest.TestCase):
    def test_survey_digest_producer_status(self):
        source = (ROOT / 'scripts/survey-gate.sh').read_text()
        start = source.index('digests() {')
        function = source[start:source.index('\n', start)]
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            fake = work / 'sha256sum'
            fake.write_text('#!/bin/sh\nprintf "%s\\n" "0123456789012345678901234567890123456789012345678901234567890123  disk.img"\nexit "$PRODUCER_STATUS"\n')
            fake.chmod(0o755)
            for status in (0, 23):
                with self.subTest(status=status):
                    result = subprocess.run(['sh', '-c', 'set -eu\n' + function + '\nresult=$(digests name)\necho "$result"'],
                        env=dict(os.environ, PATH=f'{work}:' + os.environ['PATH'], work=str(work), PRODUCER_STATUS=str(status)), capture_output=True, text=True)
                    self.assertEqual(result.returncode == 0, status == 0, result.stdout + result.stderr)

    def test_rust_source_map_checks_compiler_status(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            (work / 'lib/rustlib').mkdir(parents=True)
            fake = work / 'rustc'
            fake.write_text('#!/bin/sh\nif [ "$1" = --print ]; then echo "$FAKE_SYSROOT"; exit 0; fi\nprintf "%s\\n" "commit-hash: 0123456789012345678901234567890123456789"\nexit "$PRODUCER_STATUS"\n')
            fake.chmod(0o755)
            for status in (0, 23):
                with self.subTest(status=status):
                    result = subprocess.run(['sh', str(ROOT / 'scripts/rust-source-map.sh')],
                        env=dict(os.environ, RUSTC=str(fake), FAKE_SYSROOT=str(work), PRODUCER_STATUS=str(status)),
                        capture_output=True, text=True)
                    if status:
                        self.assertNotEqual(result.returncode, 0, result.stdout)
                    else:
                        self.assertEqual(result.returncode, 0, result.stderr)

    def test_laptop_adapter_checks_producer_before_status(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            fake = work / 'python3'
            fake.write_text('#!/bin/sh\nprintf "%s\\n" "LAPTOP BOOT boot status=3 halt=0 lines=1 gaps=0 profile=thinkpad"\nexit "$PRODUCER_STATUS"\n')
            fake.chmod(0o755)
            iso, image = work / 'boot.iso', work / 'disk.img'
            iso.touch()
            image.touch()
            for status in (0, 23):
                with self.subTest(status=status):
                    result = subprocess.run(['sh', str(ROOT / 'scripts/durable-boot.sh'), str(iso), str(image), str(work / 'serial.log'), '1'],
                                            env=dict(os.environ, PATH=f'{work}:' + os.environ['PATH'], ABSD_BLOCK_ATTACH='laptop', PRODUCER_STATUS=str(status)),
                                            capture_output=True, text=True)
                    if status:
                        self.assertNotEqual(result.returncode, 0, result.stdout)
                        self.assertNotEqual(result.stdout.strip(), '3')
                    else:
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(result.stdout.strip(), '3')


if __name__ == '__main__':
    unittest.main()
