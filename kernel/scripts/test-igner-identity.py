#!/usr/bin/env python3
"""Compile the real build helper; default output must not depend on Git state."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class IdentityGate(unittest.TestCase):
    def test_default_has_no_git_identity_or_tracking_and_opt_in_does(self):
        source = Path(os.environ.get('ABSD_IDENTITY_SOURCE', ROOT / 'build_identity.rs'))
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'identity.rs').write_bytes(source.read_bytes())
            (root / 'probe.rs').write_text('mod identity; fn main(){identity::emit(std::path::Path::new("/nonexistent-absd-git"));}')
            subprocess.run(['rustc', '--edition=2024', str(root / 'probe.rs'), '-o', str(root / 'probe')], check=True)
            env = dict(os.environ)
            env.pop('ABSD_IGNER_IDENTITY', None)
            ordinary = subprocess.check_output([root / 'probe'], env=env, text=True)
            self.assertNotIn('cargo:rustc-env=ABSD_KERNEL_IDENTITY=', ordinary)
            self.assertNotIn('cargo:rustc-cfg=absd_igner_identity', ordinary)
            self.assertNotIn('cargo:rerun-if-changed=', ordinary)
            private = subprocess.check_output([root / 'probe'], env=dict(env, ABSD_IGNER_IDENTITY='1'), text=True)
            self.assertIn('cargo:rustc-cfg=absd_igner_identity', private)
            self.assertIn('cargo:rustc-env=ABSD_KERNEL_IDENTITY=revision=unknown tracked=unknown', private)

    def test_actual_banner_is_absent_by_default_and_present_only_with_opt_in(self):
        main = (ROOT / 'src/main.rs').read_text()
        start = main.index('    serial_write("ABSD KERNEL BOOT\\n");')
        end = main.index('    serial_write("multiboot info: ");', start)
        actual = main[start:end]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / 'banner.rs'
            source.write_text('fn serial_write(s: &str){print!("{s}");} fn main(){\n' + actual + '\n}')
            env = dict(os.environ)
            env.pop('ABSD_KERNEL_IDENTITY', None)
            subprocess.run(['rustc', str(source), '-o', str(root / 'normal')], check=True, env=env)
            normal = subprocess.check_output([root / 'normal'], text=True)
            self.assertEqual(normal, 'ABSD KERNEL BOOT\nboot protocol: multiboot2\n')
            subprocess.run(['rustc', '--cfg', 'absd_igner_identity', str(source), '-o', str(root / 'igner')],
                           check=True, env=dict(env, ABSD_KERNEL_IDENTITY='revision=test tracked=clean'))
            private = subprocess.check_output([root / 'igner'], text=True)
            self.assertEqual(private, 'ABSD KERNEL BOOT\nABSD KERNEL IDENTITY revision=test tracked=clean\nboot protocol: multiboot2\n')


if __name__ == '__main__':
    unittest.main()
