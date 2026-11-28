#!/usr/bin/env python3
"""The actual build script must refuse unsupported test-init target selection."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class BuildProfile(unittest.TestCase):
    def test_arm_cannot_silently_ignore_test_init_and_ordinary_arm_recovers(self):
        with tempfile.TemporaryDirectory(prefix='absd-init-profile-') as temp:
            binary = Path(temp) / 'build-script'
            subprocess.run(['rustc', '--edition=2024', str(ROOT / 'build.rs'),
                            '-o', str(binary)], check=True, capture_output=True)
            env = dict(os.environ, CARGO_CFG_TARGET_ARCH='aarch64', CARGO_FEATURE_TEST_INIT='1')
            refused = subprocess.run([str(binary)], env=env, capture_output=True, text=True)
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn('test-init requires x86_64', refused.stderr)
            env.pop('CARGO_FEATURE_TEST_INIT')
            ordinary = subprocess.run([str(binary)], env=env, capture_output=True, text=True)
            self.assertEqual(ordinary.returncode, 0, ordinary.stderr)


if __name__ == '__main__':
    unittest.main()
