#!/usr/bin/env python3
"""The actual ISO module builder: sparse source, layout, tail and privacy."""
import importlib.util
from pathlib import Path
import struct
import hashlib
import shutil
import subprocess
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('ram_module', Path(__file__).with_name('ram_module.py'))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class ModuleBuilder(unittest.TestCase):
    def test_build_preserves_logical_layout_and_appends_tail(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for size in (128 << 20, 2 << 30):
                source, dest = root / 'disk', root / 'module'
                h = bytearray(512)
                h[:8] = b'ABSDLAY1'
                struct.pack_into('<IIQ', h, 8, 3, 9, size // 512)
                struct.pack_into('<Q', h, 504, module.checksum(h[:504]))
                with source.open('wb') as out:
                    out.write(h)
                    out.truncate(size)
                    out.seek(size - 512)
                    out.write(b'x' * 512)
                source_hash = module.build(source, dest)
                with source.open('rb') as original:
                    self.assertEqual(source_hash, hashlib.file_digest(original, 'sha256').hexdigest())
                self.assertEqual(module.source_digest(dest), source_hash)
                self.assertEqual(source.stat().st_size, size)
                self.assertEqual(dest.stat().st_size, size + 512)
                self.assertEqual(dest.stat().st_mode & 0o777, 0o600)
                with dest.open('rb') as result:
                    wrapped = result.read(512)
                    self.assertEqual(wrapped[48:56], b'ABSDRAM1')
                    self.assertEqual(wrapped[:48], h[:48])
                    self.assertEqual(wrapped[56:504], h[56:504])
                    self.assertEqual(struct.unpack_from('<Q', wrapped, 504)[0], module.checksum(wrapped[:504]))
                    result.seek(size - 512)
                    self.assertEqual(result.read(512), b'x' * 512)
                    self.assertEqual(result.read(), b'ABSDEND1' + struct.pack('<QQ', size, ~size & ((1 << 64) - 1)) + bytes(488))
                with source.open('rb') as original:
                    self.assertEqual(original.read(512), h)
                with dest.open('r+b') as damaged:
                    damaged.seek(size)
                    damaged.write(b'wrong')
                with self.assertRaisesRegex(ValueError, 'sentinel'):
                    module.source_digest(dest)
                dest.unlink()

    def test_legacy_without_layout_is_staged_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            source, dest = Path(tmp) / 'disk', Path(tmp) / 'module'
            for data in [b'', bytes(512), b'x' * 1024]:
                source.write_bytes(data)
                self.assertEqual(module.build(source, dest), hashlib.sha256(data).hexdigest())
                self.assertEqual(dest.read_bytes(), data)
                self.assertEqual(source.read_bytes(), data)
                self.assertEqual(dest.stat().st_mode & 0o777, 0o600)
                dest.unlink()

    def test_refuses_bad_header_or_size_before_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            source, dest = Path(tmp) / 'disk', Path(tmp) / 'module'
            h = bytearray(512)
            h[:8] = b'ABSDLAY1'
            struct.pack_into('<IIQ', h, 8, 3, 9, 1)
            struct.pack_into('<Q', h, 504, module.checksum(h[:504]))
            cases = [h[:511]]
            for at in (8, 12, 504):
                bad = bytearray(h)
                bad[at] ^= 1
                # Isolate magic/version/count checks from the checksum check.
                if at != 504:
                    struct.pack_into('<Q', bad, 504, module.checksum(bad[:504]))
                cases.append(bad)
            bad_length = bytearray(h)
            struct.pack_into('<Q', bad_length, 16, 1024)
            struct.pack_into('<Q', bad_length, 504, module.checksum(bad_length[:504]))
            cases.append(bad_length)
            for data in cases:
                source.write_bytes(data)
                with self.assertRaisesRegex(ValueError, 'layout|length'):
                    module.build(source, dest)
                self.assertFalse(dest.exists())

    def test_make_refuses_input_alias_of_staged_output_without_deleting_it(self):
        scripts = Path(__file__).resolve().parent
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'scripts').mkdir()
            for name in ['igner-ram-iso.py', 'ram_module.py']:
                shutil.copyfile(scripts / name, root / 'scripts' / name)
            (root / 'no-build.mk').write_text('external-build:\n\t@:\n')
            (root / 'kernel').write_bytes(b'host fixture, never booted')
            image = root / 'build/durable/iso-0/boot/absd-operator.img'
            image.parent.mkdir(parents=True)
            alias = root / 'alias'
            alias.symlink_to(image)
            for source in [image, alias]:
                image.write_bytes(b'preserve source')
                run = subprocess.run(['make', '--no-print-directory',
                                      '-f', str(scripts.parent / 'Makefile'),
                                      '-f', str(root / 'no-build.mk'), 'durable-iso',
                                      'EXTERNAL_KERNEL=' + str(root / 'kernel'),
                                      'DURABLE_MODULE=' + str(source), 'BLOCK_SELECT='],
                                     cwd=root, capture_output=True, text=True)
                self.assertNotEqual(run.returncode, 0)
                self.assertTrue(image.is_file(), 'staging deleted its input image')
                self.assertEqual(image.read_bytes(), b'preserve source')
                self.assertIn('module source is the staging destination', run.stderr)

    def test_refuses_overwrite_and_marked_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            source, dest = Path(tmp) / 'disk', Path(tmp) / 'module'
            h = bytearray(512)
            h[:8] = b'ABSDLAY1'
            struct.pack_into('<IIQ', h, 8, 3, 9, 1)
            struct.pack_into('<Q', h, 504, module.checksum(h[:504]))
            source.write_bytes(h)
            dest.write_bytes(b'keep')
            with self.assertRaises(FileExistsError):
                module.build(source, dest)
            self.assertEqual(dest.read_bytes(), b'keep')
            dest.unlink()
            h[48:56] = b'ABSDRAM1'
            struct.pack_into('<Q', h, 504, module.checksum(h[:504]))
            source.write_bytes(h)
            with self.assertRaisesRegex(ValueError, 'marked'):
                module.build(source, dest)
            self.assertFalse(dest.exists())


if __name__ == '__main__':
    unittest.main()
