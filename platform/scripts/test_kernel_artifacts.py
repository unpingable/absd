#!/usr/bin/env python3
"""Portable release consumption of the boot/full artifact contract, with real tools."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parent))


def identity(path):
    data = path.read_bytes()
    return dict(sha256=hashlib.sha256(data).hexdigest(), bytes=len(data))


class GoldenContract(unittest.TestCase):
    def test_shared_v1_vector(self):
        import kernel_artifacts
        root = Path(__file__).resolve().parents[1] / 'tests/boot-artifacts-v1'
        self.assertEqual(hashlib.sha256((root / 'kernel.json').read_bytes()).hexdigest(),
                         '725f05c72b14421a61f6a49880b13dc1312799e9e016c937dae8e096a1d162d0')
        record = kernel_artifacts.verify(root / 'kernel.boot', root / 'kernel.debug', root / 'kernel.json')
        self.assertEqual(record['schema'], kernel_artifacts.SCHEMA)


class ArtifactConsumption(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.debug = self.root / 'boot.iso.kernel.debug'
        self.boot = self.root / 'boot.elf'
        self.manifest = self.root / 'boot.iso.kernel.json'
        source = self.root / 'fixture.S'
        source.write_text('.text\n.global _start\n_start: xor %eax,%eax\nret\n')
        obj = self.root / 'fixture.o'
        subprocess.run(['as', '--64', '-g', source, '-o', obj], capture_output=True, check=True)
        subprocess.run(['ld', obj, '-o', self.debug], capture_output=True, check=True)
        subprocess.run(['objcopy', '--strip-debug', self.debug, self.boot], check=True)
        self.record = dict(schema='absd-kernel-boot/1', transformation=['objcopy', '--strip-debug'],
                           original=identity(self.debug), debug=identity(self.debug), boot=identity(self.boot))
        self.write_record()

    def write_record(self):
        self.manifest.write_text(json.dumps(self.record))

    def verify(self):
        import kernel_artifacts
        return kernel_artifacts.verify(self.boot, self.debug, self.manifest)

    def test_real_transform_is_accepted(self):
        self.assertEqual(self.verify(), self.record)

    def test_changed_boot_with_matching_record_still_refuses(self):
        self.verify()
        data = bytearray(self.boot.read_bytes()); data[4096] ^= 1; self.boot.write_bytes(data)
        self.record['boot'] = identity(self.boot); self.write_record()
        with self.assertRaisesRegex(ValueError, 'strip-debug'):
            self.verify()

    def test_original_debug_and_boot_hashes_are_each_bound(self):
        self.verify()
        for field in ('original', 'debug', 'boot'):
            old = self.record[field]
            self.record[field] = dict(old, sha256='0' * 64); self.write_record()
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.verify()
            self.record[field] = old
        self.write_record()
        self.verify()

    def test_symlink_debug_refused(self):
        self.verify()
        original = self.root / 'retained.debug'
        self.debug.rename(original); self.debug.symlink_to(original)
        with self.assertRaises(ValueError):
            self.verify()

    def test_wrong_operation_refused(self):
        self.verify()
        self.record['transformation'] = ['objcopy', '--strip-all']; self.write_record()
        with self.assertRaises(ValueError):
            self.verify()


if __name__ == '__main__':
    unittest.main()
