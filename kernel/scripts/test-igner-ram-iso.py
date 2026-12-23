#!/usr/bin/env python3
import importlib.util
from pathlib import Path
import unittest
import os
import tempfile
import json
import sys
from unittest.mock import patch
import subprocess
import argparse

spec = importlib.util.spec_from_file_location('igner_iso', Path(__file__).with_name('igner-ram-iso.py'))
iso = importlib.util.module_from_spec(spec)
spec.loader.exec_module(iso)


class BootContract(unittest.TestCase):
    def test_bringup_menu_leaves_addresses_for_the_current_census(self):
        env = {k: v for k, v in os.environ.items()
               if k not in ('IGNER_AHCI', 'IGNER_RTL8125', 'MAKEFLAGS', 'MAKEOVERRIDES')}
        command = ['make', '-n', '-o', 'physical-build', 'igner-iso']
        root = Path(__file__).resolve().parents[1]
        menu = subprocess.check_output(command, cwd=root, env=env, text=True)
        self.assertEqual(menu.count('ahci@ADDRESS '), 2)
        self.assertIn('rtl8125@ADDRESS ', menu)
        self.assertIn('dma-contain=none ', menu)
        pins = ['IGNER_AHCI=02:03.1', 'IGNER_RTL8125=07:01.2']
        selected = subprocess.check_output(command + pins, cwd=root, env=env, text=True)
        self.assertEqual(selected.count('ahci@02:03.1 '), 2)
        self.assertIn('rtl8125@07:01.2 ', selected)
        with self.assertRaises(ValueError):
            iso.boot_lines('ADDRESS')

    def test_empty_platform_is_a_clean_error(self):
        with self.assertRaises(argparse.ArgumentTypeError):
            iso.platform_path('')
        with self.assertRaisesRegex(ValueError, 'platform checkout'):
            iso.validate_image(Path('unused'), {}, Path(''))

    def test_generic_path_refuses_private_media(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plain = root / 'plain'
            plain.mkdir()
            image = plain / 'a.img'
            image.write_bytes(b'x')
            image.chmod(0o644)
            self.assertIsNone(iso.private_media_reason(image))
            image.chmod(0o600)
            self.assertIsNone(iso.private_media_reason(image))
            image.chmod(0o644)
            (plain / 'receipt.json').write_text(json.dumps({'disposition': 'PRIVATE-NEVER-PUBLISH'}))
            self.assertIn('receipt', iso.private_media_reason(image))
            (plain / 'receipt.json').unlink()
            (plain / 'PRIVATE-NEVER-PUBLISH').write_text('x')
            self.assertIn('marker', iso.private_media_reason(image))
            run = subprocess.run([sys.executable, str(Path(__file__).with_name('igner-ram-iso.py')),
                                  '--refuse-private', str(image)], capture_output=True, text=True)
            self.assertEqual(run.returncode, 1)
            self.assertIn('make igner-ram-iso', run.stderr)

    def test_inspection_binds_both_module_and_original_image(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            disk, wrapped = root / 'disk', root / 'wrapped'
            header = bytearray(512)
            header[:8] = b'ABSDLAY1'
            import struct
            import hashlib
            struct.pack_into('<IIQ', header, 8, 3, 9, 1)
            struct.pack_into('<Q', header, 504, iso.ram_module.checksum(header[:504]))
            disk.write_bytes(header)
            iso.ram_module.build(disk, wrapped)
            identity = 'ABSD KERNEL IDENTITY revision=' + 'a' * 40 + ' tracked=clean'
            kernel = identity.encode() + b'\n'
            physical, rehearsal = iso.boot_lines('01:00.0')
            config = iso.grub_config(physical, rehearsal).encode()
            media = root / 'test.iso'
            media.write_bytes(b'host-only fixture')
            media.chmod(0o600)
            receipt = dict(iso_sha256=iso.digest(media), nic='01:00.0',
                           physical_boot_line=physical, rehearsal_boot_line=rehearsal,
                           kernel_identity=identity, kernel_sha256=hashlib.sha256(kernel).hexdigest(),
                           image_sha256=iso.digest(disk), module_sha256=iso.digest(wrapped),
                           grub_config_sha256=hashlib.sha256(config).hexdigest())
            payloads = {'/boot/absd-kernel': kernel,
                        '/boot/absd-operator.img': wrapped.read_bytes(),
                        '/boot/grub/grub.cfg': config}
            def extract(argv, **kwargs):
                self.assertEqual(argv[0], 'xorriso')
                self.assertEqual(argv[-3], '-extract')
                Path(argv[-1]).write_bytes(payloads[argv[-2]])
            with patch.object(iso.subprocess, 'run', side_effect=extract):
                iso.inspect(media, receipt, root)
                for field in ['module_sha256', 'image_sha256']:
                    with self.assertRaisesRegex(ValueError, 'image payload mismatch'):
                        iso.inspect(media, dict(receipt, **{field: '0' * 64}), root)

    def test_only_physical_nic_words_differ(self):
        physical, rehearsal = iso.boot_lines('01:00.0')
        self.assertEqual(physical, 'durable=0 net fsd served block-module dma-contain=rtl8125@01:00.0 net-rtl8125 halt-on-exit')
        self.assertEqual(rehearsal, 'durable=0 net fsd served block-module halt-on-exit')
        config = iso.grub_config(physical, rehearsal)
        self.assertEqual(config.count('module2 /boot/absd-operator.img absd-block'), 2)
        self.assertIn('set default=0', config)
        self.assertIn('serial --unit=0 --speed=115200', config)
        with self.assertRaises(ValueError):
            iso.boot_lines('01:00.0 ahci-disk=anything')

    def test_missing_or_modified_kernel_identity_refuses(self):
        revision = 'a' * 40
        identity = f'ABSD KERNEL IDENTITY revision={revision} tracked=clean\n'
        self.assertEqual(iso.kernel_identity(b'ELF' + identity.encode()), identity.strip())
        for data in (b'old kernel', identity.replace('clean', 'modified').encode(),
                     (identity + identity.replace('a' * 40, 'b' * 40)).encode()):
            with self.assertRaises(ValueError):
                iso.kernel_identity(data)

    def test_boot_log_checks_exact_identity_ram_and_preprovisioned_key(self):
        receipt = {'kernel_identity': 'ABSD KERNEL IDENTITY revision=' + 'a' * 40 + ' tracked=clean',
                   'host_fingerprint': 'SHA256:expected'}
        good = 'ABSD REHEARSAL ENTRY selected\n' + receipt['kernel_identity'] + '\nBLOCK MODULE start=0x0\nBLOCK BACKEND ram\nsshd: host key SHA256:expected\n'
        iso.check_boot_log(good, receipt)
        for wrong in (good.replace('BACKEND ram', 'BACKEND ahci'),
                      good.replace('SHA256:expected', 'SHA256:wrong'),
                      good.replace('a' * 40, 'b' * 40)):
            with self.assertRaises(ValueError):
                iso.check_boot_log(wrong, receipt)


@unittest.skipUnless(os.environ.get('ABSD_PLATFORM'), 'set ABSD_PLATFORM and ABSD_HOST_KEY_INSTALLER for real ISO integration')
class RealISO(unittest.TestCase):
    def test_real_iso_payload_and_mismatch_refusal(self):
        platform = Path(os.environ['ABSD_PLATFORM']).resolve()
        sys.path.insert(0, str(platform / 'scripts'))
        import igner_image
        import storage_fence_state as guard
        from test_storage_fence_resume import build_image
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base = root / 'base.img'
            build_image(base, {guard.PATH: guard.encode('clean'), '/keep': b'unchanged'}, directories=['/ssh'])
            keyed = root / 'keyed'
            igner_image.personalize(base, keyed, Path(os.environ['ABSD_HOST_KEY_INSTALLER']))
            kernel = root / 'kernel'
            fixture_spec = importlib.util.spec_from_file_location('boot_fixture', Path(__file__).with_name('test_boot_kernel.py'))
            fixture = importlib.util.module_from_spec(fixture_spec)
            fixture_spec.loader.exec_module(fixture)
            assembly, linker, obj = root / 'kernel.S', root / 'kernel.ld', root / 'kernel.o'
            assembly.write_text(fixture.ASSEMBLY)
            linker.write_text(fixture.LINKER)
            subprocess.run(['as', '--64', '-g', str(assembly), '-o', str(obj)], check=True)
            subprocess.run(['ld', '-T', str(linker), str(obj), '-o', str(kernel)], check=True)
            identity = root / 'identity'
            identity.write_bytes(b'ABSD KERNEL IDENTITY revision=' + b'a' * 40 + b' tracked=clean\n')
            subprocess.run(['objcopy', '--add-section', f'.identity={identity}', str(kernel)], check=True)
            out = root / 'media'
            receipt = iso.build(kernel, keyed / 'absd-operator.img', keyed / 'receipt.json', out, platform, '01:00.0')
            media = out / 'absd-igner-ram.iso'
            iso.inspect(media, receipt, root)
            self.assertFalse((out / 'tree').exists())
            failed = root / 'failed-media'
            with patch.object(iso.subprocess, 'run', side_effect=subprocess.CalledProcessError(1, 'grub-mkrescue')):
                with self.assertRaises(subprocess.CalledProcessError):
                    iso.build(kernel, keyed / 'absd-operator.img', keyed / 'receipt.json', failed, platform, '01:00.0')
            self.assertFalse(failed.exists())
            self.assertTrue(media.exists())
            bad = dict(receipt, image_sha256='0' * 64)
            with self.assertRaisesRegex(ValueError, 'image payload mismatch'):
                iso.inspect(media, bad, root)
            bad = dict(receipt, rehearsal_boot_line=receipt['rehearsal_boot_line'] + ' ahci-disk=anything')
            with self.assertRaisesRegex(ValueError, 'boot-line delta'):
                iso.inspect(media, bad, root)
            with media.open('ab') as handle:
                handle.write(b'changed')
            with self.assertRaisesRegex(ValueError, 'ISO hash mismatch'):
                iso.inspect(media, receipt, root)
            personalization = json.loads((keyed / 'receipt.json').read_text())
            personalization['host_fingerprint'] = 'SHA256:wrong'
            with self.assertRaisesRegex(ValueError, 'public key mismatch'):
                iso.validate_image(keyed / 'absd-operator.img', personalization, platform)


if __name__ == '__main__':
    unittest.main()
