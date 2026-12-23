#!/usr/bin/env python3
import importlib.util
import pathlib
import ctypes
import hashlib
import json
import os
import re
import signal
import subprocess
import time
import struct
import sys
import tempfile
import unittest
import uuid
import zlib
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import install_disk as layout

class PayloadTests(unittest.TestCase):
    def test_guided_profiles_require_both_entries_and_neutral_partition(self):
        mod = self.module()
        plan = dict(mod.guided_boot_plan(), payload_crc32='badc0ffe')
        menu = mod.installed_menu(layout.load_profile())
        legacy = dict(plan)
        del legacy['installed_line_template']
        with self.assertRaises(mod.ob.BindingError):
            mod.ob.validate_operator_grub(menu.encode(), profile='installed-system', plan=legacy)
        mod.ob.validate_operator_grub(menu.replace(' root-probe=--:--.-', '').encode(),
                                      profile='installed-system', plan=legacy)
        for profile, text, word in (
                ('native-installer', mod.guided_config('badc0ffe'), ' strict-isolation'),
                ('installed-system', mod.installed_menu(layout.load_profile()), ' acpi-poweroff')):
            mod.ob.validate_operator_grub(text.encode(), profile=profile, plan=plan)
            with self.assertRaises(mod.ob.BindingError):
                mod.ob.validate_operator_grub(text.replace(word, '').encode(), profile=profile, plan=plan)

    def test_guided_installed_cpus_follow_current_topology(self):
        mod = self.module()
        plan = dict(schema='absd-native-install-plan/2', boot_line='physical', policy='attended-only')
        config = mod.installed_menu(layout.load_profile())
        self.assertEqual(config.split().count('smp-operator=auto'), 3)
        self.assertNotIn('smp-operator', mod.guided_config('badc0ffe'))
        for replacement in ('', ' smp-operator=4', ' smp-operator=auto smp-operator=auto'):
            bad = config.replace(' smp-operator=auto', replacement)
            with self.assertRaises(mod.ob.BindingError):
                mod.ob.validate_operator_grub(bad.encode(), profile='installed-system', plan=plan)

    def test_installed_menu_offers_one_processor_from_one_boot_line(self):
        # The installer fills one placeholder, so all entries share its line.
        mod = self.module()
        config = mod.installed_menu(layout.load_profile())
        self.assertEqual(config.count('multiboot2 '), 1)
        self.assertEqual(config.encode().count(mod.ROOT_TEMPLATE.encode()+b'\n'), 1)
        self.assertLess(len(config), 4096)
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp)/'grub.cfg'
            path.write_text(config)
            subprocess.run(['grub-script-check', path], check=True)
        entries = dict(re.findall(r"^menuentry '([^']+)' --id \S+ \{\n    start_absd(.*)\n\}", config, re.M))
        line = re.search(r'^    (multiboot2 .*)$', config, re.M)[1]
        boots = {name: line.replace(' $@', words) for name, words in entries.items()}
        self.assertEqual(boots, {
            'ABSD': mod.PORTABLE_ROOT,
            'Safe mode (local login, network off)': mod.PORTABLE_ROOT.replace('smp-operator=auto', 'smp-operator=auto safe-mode'),
            'Repair login profile (recovery password)': mod.PORTABLE_ROOT.replace('smp-operator=auto', 'smp-operator=auto safe-mode rescue-media'),
            'ABSD with one processor': mod.PORTABLE_ROOT.replace(' smp-operator=auto', '')})
        self.assertIn('set default=0\n', config)
        self.assertEqual(list(entries)[0], 'ABSD')
        plan = dict(schema='absd-native-install-plan/2', boot_line='physical', policy='attended-only')
        for old, new in ((' $@', ''), (' $@', ' $@ $@'), ('start_absd\n', 'start_absd smp-operator=auto\n'),
                         ("'ABSD with one processor'", "'ABSD'")):
            self.assertIn(old, config)
            with self.subTest(new=new), self.assertRaises(mod.ob.BindingError):
                mod.ob.validate_operator_grub(config.replace(old, new, 1).encode(), profile='installed-system', plan=plan)

    def test_blank_serial_connection_guidance_for_both_install_paths(self):
        guide = pathlib.Path(__file__).resolve().parents[1] / 'docs/NATIVE-INSTALLER.md'
        general, local = guide.read_text().split('## Local setup media')
        self.assertIn('reported controller and port or namespace if the serial is blank',
                      ' '.join(general.split()))
        self.assertIn('If the serial is missing, check the connection too.',
                      ' '.join(local.split()))

    def test_identity_declarations_and_neutral_setup(self):
        mod = self.module()
        self.assertEqual(mod.BIOS_TARGET, dict(outcome='install'))
        self.assertIn('if [ "$grub_platform" = pc ]', mod.guided_config('12345678'))
        self.assertIn('set firmware_arg=install-bios', mod.guided_config('12345678'))
        self.assertEqual(set(mod.DISK_IDENTITY), {'blank', 'duplicate'})
        self.assertEqual(mod.DISK_IDENTITY['blank']['diagnostic'],
                         'Skipped a disk with no model or serial number.')
        self.assertEqual(mod.DISK_IDENTITY['duplicate']['diagnostic'],
                         'Skipped disks with matching serial numbers.')
        for entry in mod.DISK_IDENTITY.values():
            self.assertEqual(entry['outcome'], 'refuse')
            self.assertTrue(entry['diagnostic'].isascii())
        with self.assertRaises(layout.Refused):
            mod.check_setup_files(dict(mod.SETUP_FILES, **{'/etc/network.conf': b'address 10.0.2.15'}))
        with self.assertRaises(mod.layout.Refused):
            mod.check_setup_files(dict(mod.SETUP_FILES, **{'/etc/hostname': b'local\n'}))
        mod.check_setup_files(mod.SETUP_FILES)

    def test_pc_pin_is_explicit_and_only_required_for_bios(self):
        import tomllib
        packages = tomllib.loads(layout.PROFILE.read_text())['pins']['packages']
        self.assertIn('grub-pc-bin', packages)
        self.assertEqual(layout.load_profile(bios=True)['pins']['packages'], packages)
        self.assertNotIn('grub-pc-bin', layout.load_profile()['pins']['packages'])

    def test_unexpected_pc_boot_code_or_extra_block_is_refused(self):
        mod = self.module()
        with tempfile.TemporaryDirectory() as tmp:
            stage = pathlib.Path(tmp)
            env = mod.media.clean_env(mod.EPOCH)
            boot = pathlib.Path('/usr/lib/grub/i386-pc/boot.img')
            original = pathlib.Path.read_bytes
            for name, offset in ((boot, 0x66), (stage/'core.img', 496)):
                def changed(path):
                    data = bytearray(original(path))
                    if path == name:
                        data[offset] ^= 1
                    return bytes(data)
                with self.subTest(name=name), mock.patch.object(pathlib.Path, 'read_bytes', changed):
                    with self.assertRaises(layout.Refused):
                        mod.bios_loader(stage, env)

    def test_portable(self):
        mod = self.module()
        with tempfile.TemporaryDirectory() as tmp:
            esp, state = pathlib.Path(tmp)/'esp', pathlib.Path(tmp)/'state'
            boot = bytearray(512)
            boot[50:52] = b'\x06\x00'
            boot[66] = 0x29
            boot[510:] = b'\x55\xaa'
            root = b'block-partition=' + str(uuid.UUID(int=0)).encode() + (
                ' root-bind=v1.' + str(uuid.UUID(int=0)) + '.' + '0'*64 + ' root-probe=--:--.-\n').encode()
            early = b'search --no-floppy --fs-uuid --set=root 0000-0000'
            template = boot + bytes(5*512) + boot + (root + early).ljust(512)
            esp.write_bytes(template)
            state.write_bytes(b'S'*512)
            p = mod.portable_payload(esp, state)
            self.assertEqual(p[:8], b'ABSDINS2')
            self.assertEqual(p[28:128], bytes(100))
            self.assertEqual(struct.unpack_from('<Q',p,8)[0], 2055*512+16)
            self.assertEqual(struct.unpack_from('<Q',p,20)[0], 2055*512+template[-512:].index(b'0000-0000', len(root)))
            self.assertEqual(list(mod.records(p)), [(2048,template), (layout.ABSD_FIRST,state.read_bytes())])
            bios = mod.bios_loader(pathlib.Path(tmp), mod.media.clean_env(mod.EPOCH))
            runs = list(mod.records(mod.portable_payload(esp, state, bios)))
            self.assertEqual(runs[-2:], list(mod.records(p)))
            cursor = 34
            for lba, body in runs[:-2]:
                self.assertEqual(lba, cursor)
                cursor += len(body)//512
            self.assertLessEqual(cursor, layout.ESP_FIRST)
            self.assertEqual(b''.join(data for _, data in runs[:-2]), bios)
            self.assertEqual(struct.unpack_from('<Q', bios, 92), (35,))
            self.assertEqual(bios[0x66:0x68], bytes([0x90, 0x90]))
            self.assertEqual(bios[1000:1012], bytes(12))
            self.assertEqual(bios[510:512], b'\x55\xaa')
            self.assertEqual(struct.unpack_from('<QHH', bios, 1012), (36, cursor-36, 0x820))
            for bad in (template*2, template.replace(root, root[:-1]+b'X'),
                        template + root[52:].ljust(512), template.replace(early,b'X'*len(early)), template+early.ljust(512),
                        template.replace(b'\x29',b'\x00')):
                esp.write_bytes(bad)
                with self.assertRaises(layout.Refused):
                    mod.portable_payload(esp, state)
        cfg = mod.guided_config('12345678')
        normal, strict = cfg.split("menuentry 'Require device memory protection' --id strict")
        self.assertIn("menuentry 'Install ABSD' --id install", normal)
        self.assertIn('set default=install\nset timeout_style=menu\nset timeout=60', normal)
        self.assertNotIn('strict-isolation', normal)
        self.assertIn(' strict-isolation ', strict)
        self.assertEqual(normal.split('{', 1)[1].strip(),
                         strict.split('{', 1)[1].replace(' strict-isolation ', ' ').strip())
        self.assertIn('install-overwrite=GUIDED', cfg)
        self.assertIn('probe --part-uuid --set=source_id ($root)', cfg)
        self.assertIn('install-source=$source_id', cfg)
        for marker in ('ahci-write=', '@', 'install-consent=', 'TYPETOKEN'):
            self.assertNotIn(marker, cfg+mod.PORTABLE_ROOT)

    def module(self):
        path = pathlib.Path(__file__).with_name('native_installer.py')
        self.assertTrue(path.exists(), 'native installer builder is missing')
        spec = importlib.util.spec_from_file_location('native_installer', path)
        mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
        return mod

    def test_sparse_payload_is_exact_and_reproducible(self):
        mod = self.module()
        with tempfile.TemporaryDirectory() as work:
            image = pathlib.Path(work)/'disk.img'
            with image.open('wb') as f: f.truncate(3 << 30)
            with image.open('r+b') as f:
                for at in (0, 33*512, 2048*512, (3<<30)-512):
                    f.seek(at); f.write(b'x'*512)
            first = mod.pack(image, 'test', 'QEMU HARDDISK')
            self.assertEqual(first, mod.pack(image, 'test', 'QEMU HARDDISK'))
            self.assertEqual(first[:8], b'ABSDINS1')
            self.assertLess(len(first), 20000)
            records = list(mod.records(first))
            self.assertGreater(len(records), 2)
            with image.open('rb') as f:
                for lba, data in records:
                    f.seek(lba*512); self.assertEqual(f.read(len(data)), data)
                    self.assertTrue(lba+len(data)//512 <= layout.ABSD_FIRST or lba >= (3<<30)//512-33)
                    self.assertFalse(lba < 34 < lba+len(data)//512)

    def test_shared_v1_golden_vector(self):
        mod = self.module()
        payload = bytes.fromhex((pathlib.Path(__file__).resolve().parent.parent/'tests/native-installer-v1.hex').read_text())
        self.assertEqual(list(mod.records(payload)), [(0, bytes([0x5a])*512), (layout.MIN_SECTORS-1, bytes([0x5a])*512)])

    def test_default_media_shows_source_identity_and_has_no_consent(self):
        mod = self.module()
        plan = {'kernel_source':'a'*40, 'platform_source':'b'*40, 'payload_sha256':'c'*64}
        text = mod.config('test', 123, plan=plan)
        self.assertNotIn('install-consent=', text)
        for value in plan.values(): self.assertIn(value, text)
        self.assertIn('ahci-disk=test', text)

    def test_builder_refuses_invalid_identity_sizes_and_nonregular_paths(self):
        mod = self.module()
        with tempfile.TemporaryDirectory() as work:
            image = pathlib.Path(work)/'disk.img'; image.write_bytes(b'')
            for serial in ('', 'a'*21, 'with space', 'a;boot'):
                with self.assertRaises(layout.Refused): mod.pack(image, serial, 'QEMU HARDDISK')
            with self.assertRaises(layout.Refused): mod.pack(image, 'test', 'QEMU HARDDISK')
            with image.open('wb') as f: f.truncate(3 << 30)
            link = pathlib.Path(work)/'link'; link.symlink_to(image)
            with self.assertRaises(layout.Refused): mod.pack(link, 'test', 'QEMU HARDDISK')
            for model in ('', ' lead', 'trail ', 'x'*41, 'tab\there'):
                with self.assertRaises(layout.Refused): mod.pack(image, 'test', model)
            self.assertEqual(mod.pack(image, 'test', 'GOFATOO 256GB SSD')[40:57], b'GOFATOO 256GB SSD')


    def test_builder_requires_clean_source_trees(self):
        mod = self.module()
        with tempfile.TemporaryDirectory() as work:
            repo = pathlib.Path(work)
            subprocess.run(['git','init','-q',str(repo)], check=True)
            (repo/'source').write_text('original')
            subprocess.run(['git','-C',str(repo),'add','source'], check=True)
            subprocess.run(['git','-C',str(repo),'-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit','-qm','fixture'], check=True)
            mod.require_clean(repo)
            (repo/'source').write_text('modified')
            with self.assertRaises(layout.Refused): mod.require_clean(repo)
            subprocess.run(['git','-C',str(repo),'add','source'], check=True)
            with self.assertRaises(layout.Refused): mod.require_clean(repo)
            subprocess.run(['git','-C',str(repo),'reset','--hard','-q','HEAD'], check=True)
            (repo/'untracked').write_text('new')
            with self.assertRaises(layout.Refused): mod.require_clean(repo)

def fixture_iso(files):
    """A minimal ISO9660 image holding `files` ({'boot/grub/grub.cfg': bytes,
    'boot/installer.elf': bytes, ...}, two levels under boot/ at most)."""
    def entry(name, block, size, directory=False, *, rock_ridge=None):
        ext = b'NM' + bytes((5 + len(rock_ridge), 1, 0)) + rock_ridge if rock_ridge else b''
        end = 33 + len(name) + (len(name) % 2 == 0)
        n = end + len(ext); record = bytearray(n); record[0] = n
        record[end:] = ext
        struct.pack_into('<II', record, 2, block, 0); struct.pack_into('>I', record, 6, block)
        struct.pack_into('<I', record, 10, size); struct.pack_into('>I', record, 14, size)
        record[25] = 2 if directory else 0; record[32] = len(name); record[33:33 + len(name)] = name
        return record
    blobs = {path: data for path, data in files.items()}
    size = sum((len(d) + 2047) // 2048 for d in blobs.values())
    data = bytearray((30 + size + 1) * 2048)
    data[16 * 2048:16 * 2048 + 7] = b'\x01CD001\x01'
    struct.pack_into('<H', data, 16 * 2048 + 128, 2048); struct.pack_into('>H', data, 16 * 2048 + 130, 2048)
    root = entry(b'\0', 20, 2048, True); data[16 * 2048 + 156:16 * 2048 + 156 + len(root)] = root
    root_dir = bytearray(entry(b'BOOT', 21, 2048, True))
    grub_dir, boot_dir, at = bytearray(), bytearray(entry(b'GRUB', 22, 2048, True)), 30
    for path, blob in blobs.items():
        name = path.rsplit('/', 1)[-1].encode()
        record = entry(name.upper() + b';1', at, len(blob), rock_ridge=name)
        directory = grub_dir if path.startswith('boot/grub/') else boot_dir if '/' in path else root_dir
        directory.extend(record)
        data[at * 2048:at * 2048 + len(blob)] = blob; at += (len(blob) + 2047) // 2048
    data[20 * 2048:20 * 2048 + len(root_dir)] = root_dir
    data[21 * 2048:21 * 2048 + len(boot_dir)] = boot_dir
    data[22 * 2048:22 * 2048 + len(grub_dir)] = grub_dir
    return bytes(data)


class InstallerIsoTests(unittest.TestCase):
    """The shipped installer.iso: validated on its own bytes, built fresh,
    and bound by digest (Codex r5)."""
    def module(self):
        return PayloadTests.module(self)

    def build(self, root, cfg_written, cfg_rendered=lambda cfg: cfg):
        builder = self.module()
        kernel, payload = root / 'installer.elf', root / 'payload.bin'
        kernel.write_bytes(b'\x7fELF installer'); payload.write_bytes(b'payload bytes')
        plan = {'schema': 'absd-native-install-plan/1', 'kernel_source': 'a'*40,
                'platform_source': 'b'*40, 'serial': 'Disk-9', 'policy': 'whole-disk-blank-only',
                'payload_sha256': builder.ob.digest(payload.read_bytes())['sha256'],
                'payload_crc32': f'{zlib.crc32(payload.read_bytes()):08x}',
                'installer_kernel': builder.ob.digest(kernel.read_bytes())}
        text = builder.config(plan['serial'], int(plan['payload_crc32'], 16), plan=plan)

        def fake_build_iso(tree, output, *args):
            pathlib.Path(output).write_bytes(fixture_iso({
                'boot/grub/grub.cfg': cfg_written((tree / 'boot/grub/grub.cfg').read_bytes()),
                'boot/installer.elf': (tree / 'boot/installer.elf').read_bytes(),
                'boot/payload.bin': (tree / 'boot/payload.bin').read_bytes(),
                'PLAN.json': (tree / 'PLAN.json').read_bytes()}))
        with mock.patch.object(builder.media_operator, 'build_iso', side_effect=fake_build_iso), \
             mock.patch.object(builder.media, 'git', return_value=b'a' * 40):
            digest = builder.iso(kernel, root / 'installer.iso', cfg_rendered(text), root / 'work', plan, payload)
            plan['artifacts'] = {'installer.iso': digest}
            (root / 'PLAN.json').write_text(json.dumps(plan, indent=2, sort_keys=True)+'\n')
            return builder, digest

    def test_validated_digest_is_the_shipped_bytes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            _, digest = self.build(root, lambda cfg: cfg)
            self.assertEqual(digest, hashlib.sha256((root / 'installer.iso').read_bytes()).hexdigest())

    def test_extra_grub_command_in_the_final_bytes_is_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            with self.assertRaisesRegex(layout.Refused, 'GRUB config differs from native-installer'):
                self.build(root, lambda cfg: cfg + b'set debug=all\n')

    def test_builder_rejects_a_matching_but_wrong_rendered_menu(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            with self.assertRaisesRegex(layout.Refused, 'GRUB config differs from native-installer'):
                self.build(root, lambda cfg: cfg, lambda cfg: cfg.replace('ahci-disk=Disk-9', 'ahci-write=Disk-9'))
            self.assertFalse((root / 'installer.iso').exists())

    def test_offline_checks_require_pinned_plan_and_member_identity(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            builder, _ = self.build(root, lambda cfg: cfg)
            plan_path = root / 'PLAN.json'
            iso = root / 'installer.iso'
            cli = pathlib.Path(__file__).resolve().parent
            for entry, target in (('check-operator-boot-line.py', ['--iso', str(iso)]),
                                  ('release.py', ['check-boot', str(iso)])):
                def check(pinned):
                    done = subprocess.run(
                        [sys.executable, '-B', '-I', str(cli/entry), *target, '--profile', 'native-installer',
                         '--plan', str(plan_path), '--plan-sha256', pinned], capture_output=True, text=True)
                    return done.returncode, done.stdout + done.stderr

                with self.subTest(entry=entry):
                    self.assertIn('NATIVE GRUB OK', check(builder.media.sha(plan_path))[1])
                    rc, output = check('0'*64)
                    self.assertNotEqual(rc, 0)
                    self.assertIn('installer plan digest mismatch', output)
            plan = json.loads(plan_path.read_text())
            damaged = iso.read_bytes().replace(b'payload bytes', b'changed bytes')
            plan['artifacts']['installer.iso'] = builder.ob.digest(damaged)['sha256']
            with self.assertRaisesRegex(builder.ob.BindingError, 'payload differs'):
                builder.ob.validate_native_installer_iso(damaged, plan)

    def test_a_stale_iso_at_the_output_path_is_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            (root / 'installer.iso').write_bytes(b'stale')
            with self.assertRaisesRegex(layout.Refused, 'built fresh'):
                self.build(root, lambda cfg: cfg)

    def test_swapped_bytes_are_not_the_validated_digest(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            builder, digest = self.build(root, lambda cfg: cfg)
            (root / 'installed.elf').write_bytes(b'installed')
            self.assertEqual(builder.bind_artifacts(root, digest)['installer.iso'], digest)
            (root / 'installer.iso').write_bytes(b'swapped after validation')
            with self.assertRaisesRegex(layout.Refused, 'not the validated ISO'):
                builder.bind_artifacts(root, digest)


    def test_a_swap_after_plan_is_not_bound_by_the_checksums(self):
        # R6 replay: installer.iso replaced after PLAN.json was written got a
        # green SHA256SUMS. Both records now take the validated digest, and
        # the readback refuses before INSTALLER ARTIFACT.
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            builder, digest = self.build(root, lambda cfg: cfg)
            (root / 'installed.elf').write_bytes(b'installed')
            plan = {'artifacts': builder.bind_artifacts(root, digest)}
            real_write = pathlib.Path.write_bytes
            def swap_after_plan(path, data):
                result = real_write(path, data)
                if path.name == 'PLAN.json':
                    real_write(root / 'installer.iso', b'swapped after PLAN')
                return result
            with mock.patch.object(pathlib.Path, 'write_bytes', swap_after_plan), \
                 self.assertRaisesRegex(layout.Refused, 'installer.iso is not the recorded'):
                builder.publish_records(root, plan)
            sums = dict(line.split('  ')[::-1] for line in (root / 'SHA256SUMS').read_text().splitlines())
            self.assertEqual(sums['installer.iso'], digest)
            self.assertEqual(json.loads((root / 'PLAN.json').read_text())['artifacts']['installer.iso'], digest)


class ServedBuilderTests(unittest.TestCase):
    """Igner install plan S2-S4: token mirror, boot lines, installer menu."""
    def module(self):
        return PayloadTests.module(self)

    def test_served_state_requires_matching_login_shell_in_selected_release(self):
        import test_storage_fence_resume as fixture
        mod = self.module()
        with tempfile.TemporaryDirectory() as work, \
                mock.patch.object(mod.media, 'ROOT', pathlib.Path(work)), \
                mock.patch.object(layout, 'ABSD_SECTORS', fixture.DEVICE_SECTORS):
            root = pathlib.Path(work)
            (root/'commands').mkdir()
            shell = b'current shell'
            (root/'commands/absd-sh').write_bytes(shell)
            files = {'/absd/selected': b'active\n',
                     '/releases/other/bin/absd-sh': shell,
                     '/releases/other/bin/sh': shell,
                     '/releases/active/bin/absd-sh': shell,
                     '/releases/active/bin/sh': shell}

            def stage(entries):
                image = fixture.build_image(root/'state', entries)
                with (root/'disk').open('w+b') as disk:
                    disk.truncate(layout.ABSD_FIRST*512 + image.stat().st_size)
                    mod.copy_state(image, SimpleNamespace(fd=disk.fileno()))

            stage(files)
            for name in ('absd-sh', 'sh'):
                path = '/releases/active/bin/' + name
                with self.subTest(name=name), self.assertRaisesRegex(layout.Refused, 'shell'):
                    stage({**files, path: b'old shell'})
                with self.subTest(missing=name), self.assertRaisesRegex(layout.Refused, 'shell'):
                    stage({p: b for p, b in files.items() if p != path})

    def test_guided_operator_image_requires_matching_login_shell(self):
        import test_storage_fence_resume as fixture
        mod = self.module()
        with tempfile.TemporaryDirectory() as work:
            root = pathlib.Path(work)
            shell = root/'absd-sh'
            shell.write_bytes(b'current shell')
            image = fixture.build_image(root/'state', {
                '/absd/selected': b'active\n',
                '/releases/active/bin/absd-sh': b'old shell',
                '/releases/active/bin/sh': b'current shell',
            })
            with self.assertRaisesRegex(layout.Refused, 'shell'):
                mod.check_operator_login_shell(image, shell)

    def test_served_word_set_waits_for_protected_storage_verdict(self):
        import native_installer_e2e_overwrite as served
        detail = b'INSTALL REFUSED storage driver=ahci pci=00:07.0 reason=not-contained\n'
        verdict = b'INSTALL REFUSED no-block-device: storage-binding-refused'
        self.assertIsNone(served.FINAL.search(detail))
        self.assertEqual(served.FINAL.search(detail + verdict + b'\r\n').group(1), verdict)

    def test_served_word_set_distinguishes_target_kind_from_address(self):
        import native_installer_e2e_overwrite as served
        cases = {name: (line, verdict) for name, line, verdict in served.words_cases('SN', '12345678')}
        blocked = 'INSTALL REFUSED no-block-device: storage-binding-refused'
        line, verdict = cases['words-target']
        self.assertIn(f'dma-contain=ahci@00:{served.test_slot("SN"):02x}.0', line.split())
        self.assertEqual(verdict, blocked)
        line, verdict = cases['words-target-kind']
        self.assertIn('dma-contain=none', line.split())
        self.assertEqual(verdict, 'DMA CONTAIN WORD REFUSED reason=install-target')
        self.assertIn(f'dma-contain=ahci@00:{served.test_slot("SN"):02x}.0', cases['words-physical'][0].split())
        self.assertEqual(cases['words-physical'][1], blocked)
        self.assertFalse(any(w.startswith('net-') for w in self.module().installed_words('physical')))

    def test_shared_token_golden_values_match_the_kernel(self):
        mod = self.module()
        payload = bytes.fromhex((pathlib.Path(__file__).resolve().parent.parent/'tests/native-installer-v1.hex').read_text())
        n = layout.MIN_SECTORS
        zero = lambda lba, count: bytes(512*count)
        installed = lambda lba, count: b''.join(b'\x5a'*512 if l in (0, n-1) else bytes(512) for l in range(lba, lba+count))
        # kernel src/native_installer_tests.rs shared_token_golden_values_match_the_host_mirror
        self.assertEqual(mod.token(zero, 'test', 'QEMU HARDDISK', n, payload), 0x73404ac2)
        self.assertEqual(mod.token(installed, 'test', 'QEMU HARDDISK', n, payload), 0xb909168f)

    def test_image_token_reads_only_head_and_tail(self):
        mod = self.module()
        payload = b'ABSDINS1' + bytes(120)
        with tempfile.TemporaryDirectory() as work:
            image = pathlib.Path(work)/'disk.img'
            with image.open('wb') as f: f.truncate(layout.MIN_SECTORS*512 + 1024*512)
            base = mod.image_token(image, 'test', 'M', payload)
            def changed(lba):
                with image.open('r+b') as f: f.seek(lba*512); old = f.read(1); f.seek(lba*512); f.write(b'\x01')
                value = mod.image_token(image, 'test', 'M', payload)
                with image.open('r+b') as f: f.seek(lba*512); f.write(old)
                return value
            size = layout.MIN_SECTORS + 1024
            for lba in (0, 2047, size-33, size-1):
                self.assertNotEqual(changed(lba), base)
            for lba in (2048, layout.ABSD_FIRST, layout.ABSD_END, size-34):
                self.assertEqual(changed(lba), base)
            self.assertNotEqual(mod.image_token(image, 'test', 'N', payload), base)
            self.assertNotEqual(mod.image_token(image, 'other', 'M', payload), base)
            self.assertNotEqual(mod.image_token(image, 'test', 'M', payload + b'x'), base)

    def test_boot_line_variants_and_installed_poweroff(self):
        mod = self.module()
        physical, rehearsal = mod.installed_words('physical'), mod.installed_words('rehearsal')
        self.assertEqual([w for w in physical if w not in ('dma-contain=storage', 'acpi-poweroff', 'smp-operator=auto')],
                         rehearsal)
        self.assertEqual(
            mod.PORTABLE_ROOT,
            'multiboot2 /BOOT/KERNEL.ELF durable=0 net fsd served dma-contain=storage '
            'halt-on-exit acpi-poweroff smp-operator=auto block-partition=00000000-0000-0000-0000-000000000000'
            ' root-bind=v1.00000000-0000-0000-0000-000000000000.' + '0'*64 + ' root-probe=--:--.-')
        wire = (b'ABSD-root-v1\0' + bytes(range(32)) + struct.pack('<QQB', layout.ABSD_FIRST,
                layout.ABSD_SECTORS, 1) + b'\x03A B\x04Disk' + struct.pack('<QII', 8000000, 512, 7))
        self.assertEqual(hashlib.sha256(wire).hexdigest(),
                         'f9173aa888921022f0cd0e39821d81b9a1fffb0434a39958892f54910defd56c')
        for words in (physical, rehearsal):
            self.assertEqual(words[:4], ['durable=0', 'net', 'fsd', 'served'])
            self.assertFalse([w for w in words if w.startswith(layout.OWNED_OPTIONS)])
        with self.assertRaises(layout.Refused): mod.installed_words('other')
        self.assertEqual(mod.installer_words('physical'),
                         ['native-install', 'dma-contain=storage', 'halt-on-exit'])
        self.assertEqual(mod.installer_words('rehearsal', 'S'), ['native-install', 'ahci-write=S', 'halt-on-exit'])
        with self.assertRaises(layout.Refused): mod.installer_words('other', 'S')

    def test_installer_menu_defaults_to_inspect_and_gates_commit(self):
        mod = self.module()
        plan = {'kernel_source':'a'*40, 'platform_source':'b'*40, 'payload_sha256':'c'*64,
                'model':'GOFATOO 256GB SSD', 'sectors':500118192, 'payload_crc32':'0badcafe'}
        text = mod.served_config('physical', None, plan)
        self.assertEqual(text.count('menuentry '), 2)
        self.assertIn("set default=install", text)
        self.assertIn('native-install dma-contain=storage halt-on-exit install-payload=0badcafe install-overwrite=GUIDED', text)
        self.assertIn('module2 /boot/payload.bin absd-install-payload', text)
        self.assertNotIn('install-consent=', text)
        self.assertNotIn('ahci-write=', text)
        with self.assertRaises(layout.Refused): mod.served_config('physical', 'S', plan)
        with self.assertRaises(layout.Refused): mod.commit_config('physical', 'S', 123, '0badcafe')
        commit = mod.commit_config('rehearsal', 'S', 0xab, '0badcafe')
        self.assertIn('native-install ahci-write=S halt-on-exit install-payload=0badcafe install-overwrite=000000ab', commit)
        rehearsal = mod.served_config('rehearsal', 'S', plan, default=1)
        self.assertIn('set default=1\nset timeout=0', rehearsal)
        self.assertIn('set default=0\nset timeout=30', mod.served_config('rehearsal', 'S', plan))

    def test_physical_builds_refuse_rehearsal_credentials_and_private_files(self):
        mod = self.module()
        with tempfile.TemporaryDirectory() as work:
            work = pathlib.Path(work)
            keys = work/'keys'; keys.write_text('ssh-ed25519 AAAAoperator owner\n')
            digest = hashlib.sha256(keys.read_bytes()).hexdigest()
            state = {'authorized_keys_sha256': digest, 'local_login_sha256': None}
            mod.check_physical_credentials(state, str(keys))
            with self.assertRaisesRegex(layout.Refused, 'requires --authorized-keys'):
                mod.check_physical_credentials(state, None)
            with self.assertRaisesRegex(layout.Refused, 'is not --authorized-keys'):
                mod.check_physical_credentials(dict(state, authorized_keys_sha256='0'*64), str(keys))
            rehearsal = next(iter(mod.REHEARSAL_KEYS))
            with mock.patch.object(mod.media, 'sha', return_value=rehearsal), \
                    self.assertRaisesRegex(layout.Refused, 'rehearsal key'):
                mod.check_physical_credentials(dict(state, authorized_keys_sha256=rehearsal), str(keys))
            with self.assertRaisesRegex(layout.Refused, 'local-login verifier'):
                mod.check_physical_credentials(dict(state, local_login_sha256=next(iter(mod.REHEARSAL_VERIFIERS))), str(keys))
            image = work/'absd-operator.img'
            with image.open('wb') as f: f.truncate(layout.ABSD_SECTORS*512)
            base = 'file a /etc/network.conf\nfile b /ssh/authorized_keys\nfile c /absd/selected\n'
            (work/'MANIFEST').write_text(base)
            self.assertEqual(mod.operator_input(image)[1]['authorized_keys_sha256'], 'b')
            for private in ('/ssh/host_ed25519_seed', '/home/operator/private.key', '/ssh/local-console-token'):
                (work/'MANIFEST').write_text(base + f'file d {private}\n')
                with self.assertRaisesRegex(layout.Refused, 'private material'):
                    mod.operator_input(image)

    def test_served_payload_carries_the_state_partition(self):
        mod = self.module()
        with tempfile.TemporaryDirectory() as work:
            image = pathlib.Path(work)/'disk.img'
            size = layout.MIN_SECTORS*512
            with image.open('wb') as f: f.truncate(size)
            with image.open('r+b') as f:
                for at in (0, layout.ABSD_FIRST*512, (layout.ABSD_END-1)*512, size-512):
                    f.seek(at); f.write(b'y'*512)
            pilot = [lba for lba, _ in mod.records(mod.pack(image, 'test', 'M'))]
            served = [lba for lba, _ in mod.records(mod.pack(image, 'test', 'M', state=True))]
            self.assertEqual(pilot, [0, layout.MIN_SECTORS-1])
            self.assertEqual(served, [0, layout.ABSD_FIRST, layout.ABSD_END-8, layout.MIN_SECTORS-1])


class ApparatusTests(unittest.TestCase):
    def test_qemu_command_uses_shared_ram_policy(self):
        mod = self.module()
        for requested, expected in ((None, '512'), ('256M', '512'), ('1G', '1G')):
            env = {} if requested is None else {'ABSD_GUEST_RAM': requested}
            with self.subTest(requested=requested), mock.patch.dict(os.environ, env, clear=True):
                argv = mod.command('qemu', 'code', 'vars', 'disk', 'test', log='serial', trace='trace')
                self.assertEqual(argv.count('-m'), 1)
                self.assertEqual(argv[argv.index('-m') + 1], expected)
        for invalid in ('128M', 'invalid'):
            with self.subTest(invalid=invalid), mock.patch.dict(os.environ, {'ABSD_GUEST_RAM': invalid}):
                with self.assertRaises(ValueError):
                    mod.command('qemu', 'code', 'vars', 'disk', 'test', log='serial', trace='trace')

    def test_offline_preparation_records_selected_ram_without_fixed_limit_claim(self):
        mod = self.module()
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            artifact, work = root/'artifact', root/'work'
            expected = self.artifact_fixture(artifact)
            firmware = root/'firmware'; firmware.write_bytes(b'fixture')
            args = SimpleNamespace(artifact=str(artifact), work=str(work),
                expected_plan_sha256=expected, ovmf_code=str(firmware),
                ovmf_vars=str(firmware), execute=False, qemu='/never-executed')
            with mock.patch.dict(os.environ, {'ABSD_GUEST_RAM': '1G'}), \
                    mock.patch.object(mod.builder, 'iso'), \
                    mock.patch.object(mod, 'run_qemu') as run, \
                    mock.patch.object(mod, 'qemu_version') as version:
                mod.prepare(args)
            run.assert_not_called()
            version.assert_not_called()
            commands = json.loads((work/'COMMANDS.json').read_text())
            self.assertEqual(len(commands), 8)
            for case in commands:
                argv = case['argv']
                self.assertEqual(argv.count('-m'), 1)
                self.assertEqual(argv[argv.index('-m') + 1], '1G')
            apparatus = json.loads((work/'APPARATUS.json').read_text())
            self.assertNotIn('512MiB per guest', apparatus['limits'])
            self.assertIn('COMMANDS.json', apparatus['limits'])

    def module(self):
        spec = importlib.util.spec_from_file_location('e2e', pathlib.Path(__file__).with_name('native-installer-e2e.py'))
        mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
        return mod

    def artifact_fixture(self, root):
        import hashlib, zlib
        root.mkdir()
        names = ('payload.bin', 'installed.elf', 'installer.elf', 'installer.iso')
        for name in names: (root/name).write_bytes(b'fixture')
        digest = hashlib.sha256(b'fixture').hexdigest()
        plan = {'schema':'absd-native-install-plan/1', 'model':'QEMU HARDDISK',
                'serial':'test', 'sectors':layout.MIN_SECTORS,
                'kernel_source':'a'*40, 'platform_source':'b'*40,
                'payload_sha256':digest, 'payload_crc32':f'{zlib.crc32(b"fixture"):08x}',
                'artifacts':{name:digest for name in names}}
        (root/'PLAN.json').write_text(json.dumps(plan))
        return hashlib.sha256((root/'PLAN.json').read_bytes()).hexdigest()

    def test_cli_requires_expected_plan_sha256(self):
        mod = self.module()
        with mock.patch.object(sys, 'argv', ['e2e', '--artifact', '/unused', '--work', '/unused']), \
                mock.patch.object(mod, 'prepare') as prepare, \
                mock.patch('sys.stderr'):
            with self.assertRaises(SystemExit) as stopped: mod.main()
            self.assertEqual(stopped.exception.code, 2)
            prepare.assert_not_called()

    def test_expected_plan_is_checked_before_work_creation(self):
        mod = self.module()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp); artifact = root/'artifact'
            expected = self.artifact_fixture(artifact)
            args = SimpleNamespace(artifact=str(artifact), work=str(root/'work'),
                                   expected_plan_sha256='0'*64,
                                   ovmf_code='/missing', ovmf_vars='/missing', execute=False)
            # Even a self-consistent replacement must not get as far as OVMF/work.
            with self.assertRaisesRegex(layout.Refused, 'expected plan sha256 mismatch'):
                mod.prepare(args)
            self.assertFalse((root/'work').exists())
            self.assertEqual(mod.verify_artifact(artifact, expected)['serial'], 'test')
            for bad in ('', '0'*63, 'z'*64):
                with self.subTest(digest=bad), self.assertRaises(layout.Refused):
                    mod.verify_artifact(artifact, bad)

    def test_receipt_retains_case_exits_and_host_verdicts_on_pass_and_failure(self):
        mod = self.module()
        for failure in (None, 'exit', 'esp', 'persisted-file', 'timeout'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp); artifact = root/'artifact'; work = root/'work'
                expected = self.artifact_fixture(artifact)
                code = root/'code'; code.write_bytes(b'firmware')
                args = SimpleNamespace(artifact=str(artifact), work=str(work),
                    expected_plan_sha256=expected, ovmf_code=str(code), ovmf_vars=str(code),
                    execute=True, qemu='/never-executed')
                def run(argv, log):
                    name = pathlib.Path(log.name).name.removesuffix('.qemu.log')
                    case = next(c for c in json.loads((work/'COMMANDS.json').read_text()) if c['case'] == name)
                    if failure == 'timeout' and name == 'inspect':
                        raise subprocess.TimeoutExpired(argv, 300)
                    data = (case['expected']+'\n').encode()
                    if name.startswith('cold-'):
                        digest = 0x811c9dc5
                        for byte in data: digest = ((digest ^ byte)*0x1000193) & 0xffffffff
                        data = (f'EXTERNAL OUTPUT BEGIN encoding=hex\n'
                                f'EXTERNAL OUTPUT CHUNK offset=0000000000000000 data={data.hex()}\n'
                                f'EXTERNAL OUTPUT END bytes={len(data)} digest={digest:08x}\n').encode()
                    (work/(name+'.serial.log')).write_bytes(data)
                    (work/(name+'.trace')).write_bytes(b'fixture trace')
                    return SimpleNamespace(returncode=42 if failure == 'exit' and name == 'wrong' else case['exit'])
                def inspect(image, plan, artifact, checks=None):
                    checks = {} if checks is None else checks
                    checks['gpt'] = {'status':'PASS'}
                    checks['boot_payload'] = {'status':'PASS'}
                    checks['esp'] = {'status':'FAIL' if failure == 'esp' else 'PASS',
                                     'result':{'files':{'EFI/BOOT/BOOTX64.EFI':'observed-digest'}}}
                    if failure == 'esp': raise layout.Refused('fixture ESP mismatch')
                def state(image):
                    if failure == 'persisted-file': raise layout.Refused('fixture persisted file mismatch')
                    return {'path':'/native-installer-143', 'sha256':'observed-file-digest'}
                with mock.patch.object(mod.socket, 'gethostname', return_value='bob'), \
                        mock.patch.object(mod, 'qemu_version', return_value='QEMU emulator version 8.2.2'), \
                        mock.patch.object(mod.shutil, 'disk_usage', return_value=SimpleNamespace(free=100<<30)), \
                        mock.patch.object(mod.builder, 'iso'), mock.patch.object(mod, 'run_qemu', side_effect=run), \
                        mock.patch.object(mod, 'layout_digest', return_value='unchanged'), \
                        mock.patch.object(mod, 'check_install_flushes', return_value=2), \
                        mock.patch.object(mod, 'inspect', side_effect=inspect), \
                        mock.patch.object(mod, 'inspect_state', side_effect=state), \
                        mock.patch.object(layout, 'first_nonzero', return_value=None):
                    if failure:
                        with self.assertRaises((layout.Refused, subprocess.TimeoutExpired)): mod.prepare(args)
                    else: mod.prepare(args)
                receipt = json.loads((work/'RECEIPT.json').read_text())
                self.assertEqual(receipt['plan_sha256'], expected)
                self.assertEqual(receipt['status'], 'FAIL' if failure else 'PASS')
                cases = {case['case']:case for case in receipt['cases']}
                self.assertEqual(len(cases), 8)
                if failure == 'exit':
                    self.assertEqual(cases['wrong']['actual_exit'], 42)
                    self.assertEqual(cases['wrong']['status'], 'FAIL')
                    self.assertEqual(cases['install']['status'], 'NOT_RUN')
                elif failure == 'timeout':
                    self.assertIsNone(cases['inspect']['actual_exit'])
                    self.assertEqual(cases['inspect']['status'], 'TIMEOUT')
                else:
                    self.assertEqual(cases['install']['actual_exit'], 3)
                    boot = cases['install']['host_checks']
                    self.assertEqual(boot['gpt']['status'], 'PASS')
                    self.assertEqual(boot['esp']['status'], 'FAIL' if failure == 'esp' else 'PASS')
                    if failure != 'esp':
                        state = cases['cold-first']['host_checks']['persisted_file']
                        self.assertEqual(state['status'], 'FAIL' if failure else 'PASS')
                        if not failure:
                            self.assertEqual(state['result']['path'], '/native-installer-143')
                            for case in receipt['cases']:
                                self.assertEqual(case['actual_exit'], case['expected_exit'])
                                self.assertEqual(case['status'], 'PASS')
                self.assertEqual((work/'PASS.json').exists(), failure is None)

    @unittest.skipUnless(os.environ.get('ABSD_INSTALLER_RETAINED_LOGS'), 'set ABSD_INSTALLER_RETAINED_LOGS to replay retained serial logs')
    def test_retained_cold_first_output(self):
        mod = self.module()
        root = pathlib.Path(os.environ['ABSD_INSTALLER_RETAINED_LOGS'])
        case = next(case for case in json.loads((root/'COMMANDS.json').read_text()) if case['case'] == 'cold-first')
        raw = (root/'cold-first.serial.log').read_bytes()
        self.assertNotIn(case['expected'].encode(), raw)
        self.assertEqual(mod.external_output(raw), b'INSTALL PERSIST CREATED SYNCED\n')
        mod.check_case_output(case, 3, raw)
        for changed in (raw.split(b'EXTERNAL OUTPUT END')[0],
                        raw.replace(b'digest=b6c115b0', b'digest=00000000'),
                        raw.replace(b'END bytes=31', b'END bytes=30'),
                        raw.replace(b'53594e4345440a\n', b'53594e434544\n')):
            with self.subTest(changed=changed), self.assertRaises(layout.Refused):
                mod.check_case_output(case, 3, changed)

    @unittest.skipUnless(os.environ.get('ABSD_INSTALLER_RETAINED_LOGS'), 'set ABSD_INSTALLER_RETAINED_LOGS to replay retained serial logs')
    def test_every_case_expectation_against_retained_logs(self):
        mod = self.module()
        root = pathlib.Path(os.environ['ABSD_INSTALLER_RETAINED_LOGS'])
        recorded = {case['case']:case for case in json.loads((root/'COMMANDS.json').read_text())}
        cases = mod.install_cases(pathlib.Path('artifact'), pathlib.Path('work'), 'test')
        self.assertEqual({case[0] for case in cases}, set(recorded))
        for name, _, _, _, _, expected, status in cases:
            with self.subTest(case=name):
                case = recorded[name]
                self.assertEqual((expected, status), (case['expected'], case['exit']))
                log = root/(name+'.serial.log')
                if name == 'cold-second' and not log.exists():
                    self.skipTest('cold-second was not observed: runtime-01 stopped at cold-first')
                mod.check_case_output(case, status, log.read_bytes())

    def output_fixture(self):
        # Exact stdout frames from runtime-01/cold-first.serial.log, also
        # exercised in the full retained log via ABSD_INSTALLER_RETAINED_LOGS.
        return (b'EXTERNAL OUTPUT BEGIN encoding=hex\n'
                b'EXTERNAL OUTPUT CHUNK offset=0000000000000000 data=494e5354414c4c205045525349535420435245415445442053594e4345440a\n'
                b'EXTERNAL OUTPUT END bytes=31 digest=b6c115b0\n')

    def test_verified_output_can_span_chunks(self):
        mod = self.module()
        raw = self.output_fixture()
        case = {'case':'cold-first', 'expected':'INSTALL PERSIST CREATED SYNCED', 'exit':3}
        data = b'INSTALL PERSIST CREATED SYNCED\n'
        chunk = raw.splitlines(keepends=True)[1]
        chunks = b''.join(f'EXTERNAL OUTPUT CHUNK offset={at:016x} data={data[at:at+7].hex()}\n'.encode() for at in range(0, len(data), 7))
        raw = raw.replace(chunk, chunks)
        self.assertEqual(mod.external_output(raw), data)
        mod.check_case_output(case, 3, raw)
        mod.check_case_output(case, 3, raw.replace(b'\n', b'\r\n'))

    def test_incomplete_or_corrupt_stream_never_matches(self):
        mod = self.module()
        raw = self.output_fixture()
        begin, chunk, end = raw.splitlines(keepends=True)
        case = {'case':'cold-first', 'expected':'INSTALL PERSIST CREATED SYNCED', 'exit':3}
        changed = {
            'missing end': begin+chunk,
            'truncated end': raw[:-1],
            'wrong count': raw.replace(b'bytes=31', b'bytes=30'),
            'wrong digest': raw.replace(b'b6c115b0', b'00000000'),
            'truncated payload': raw.replace(b'5440a\n', b'544\n'),
            'wrong offset': raw.replace(b'offset=0000000000000000', b'offset=0000000000000001'),
            'odd hex': raw.replace(b'data=49', b'data=9'),
            'invalid hex': raw.replace(b'data=49', b'data=zz'),
            'missing begin': chunk+end,
            'duplicate begin': begin+raw,
            'duplicate end': raw+end,
            'duplicate chunk': begin+chunk+chunk+end,
            'unanchored chunk': raw.replace(chunk, b'prefix '+chunk),
            'chunk after end': raw+chunk,
            'end before chunk': begin+end+chunk,
            'plaintext only': case['expected'].encode()+b'\n',
        }
        for name, serial in changed.items():
            with self.subTest(corruption=name), self.assertRaises(layout.Refused):
                # A plaintext copy must not bypass a broken stdout stream.
                mod.check_case_output(case, 3, serial+case['expected'].encode()+b'\n')

    def test_output_check_preserves_exit_and_failure_checks(self):
        mod = self.module()
        raw = self.output_fixture()
        case = {'case':'cold-first', 'expected':'INSTALL PERSIST CREATED SYNCED', 'exit':3}
        with self.assertRaises(layout.Refused): mod.check_case_output(case, 11, raw)
        with self.assertRaises(layout.Refused): mod.check_case_output(case, 3, raw+b'PANIC\n')
        case['expected'] = 'INSTALL PERSIST VERIFIED'
        with self.assertRaises(layout.Refused): mod.check_case_output(case, 3, raw)
        for expected in ('INSTALL REFUSED consent', 'INSTALL INSTALLED '):
            case = {'case':'install', 'expected':expected, 'exit':3}
            mod.check_case_output(case, 3, expected.encode()+b'\n')


    def test_media_boot_is_explicit_with_installed_disk_attached(self):
        mod = self.module()
        argv = mod.command('qemu', 'code', 'vars', 'disk', 'test', 'install.iso', log='serial', trace='trace')
        cd = next(word for word in argv if word.startswith('ide-cd,'))
        cd_options = dict(option.split('=', 1) for option in cd.split(',')[1:])
        self.assertEqual(cd_options['drive'], 'install-media')
        self.assertEqual(cd_options.get('bus'), 'ide.0')
        self.assertEqual(cd_options['bootindex'], '0')
        self.assertIn('ide-hd,drive=target,bus=sata.0,serial=test,bootindex=1', argv)
        self.assertEqual(argv[argv.index('-smp')+1], '1')
        self.assertNotIn('-boot', argv)
        self.assertNotIn('-cdrom', argv)
        self.assertIn('ide_bus_exec_cmd', argv)
        self.assertIn('serial_write', argv)
        self.assertEqual(argv[argv.index('-D')+1], 'trace')
        cold = mod.command('qemu', 'code', 'vars', 'disk', 'test', log='serial', trace='trace')
        self.assertFalse(any('ide-cd' in word for word in cold))

    def test_install_flush_count_comes_from_native_qemu_trace(self):
        mod = self.module()
        # Real QEMU format retained in sata-ahci-census-20261015/run6.
        def command(op): return f'ide_bus_exec_cmd IDE exec cmd: bus 0x5ab04e615048; state 0x5ab04e6150d0; cmd 0x{op:02x}\n'
        marker = ''.join(f'serial_write write addr 0x00 val 0x{byte:02x}\n' for byte in b'INSTALL PLAN serial=test')
        with tempfile.TemporaryDirectory() as work:
            trace = pathlib.Path(work)/'install.trace'
            # Firmware flushes do not satisfy the native installation oracle.
            for ops in ([], [0xea], [0xea]*3, [0xe7, 0xea]):
                trace.write_text(command(0xea)*2+marker+''.join(command(op) for op in ops))
                with self.assertRaises(layout.Refused): mod.check_install_flushes(trace)
            trace.write_text(command(0xea)*3+marker+command(0x35)+command(0xea)*2)
            self.assertEqual(mod.check_install_flushes(trace), 2)
            trace.write_text(command(0xea)*2)
            with self.assertRaises(layout.Refused): mod.check_install_flushes(trace)

    def test_qemu_version_is_observed_and_pinned(self):
        mod = self.module()
        with tempfile.TemporaryDirectory() as work:
            binary = pathlib.Path(work)/'version-fixture'
            binary.write_text('#!/bin/sh\nprintf "QEMU emulator version 8.2.2 (fixture)\\n"\n')
            binary.chmod(0o700)
            self.assertEqual(mod.qemu_version(str(binary)), 'QEMU emulator version 8.2.2 (fixture)')
            binary.write_text('#!/bin/sh\nprintf "QEMU emulator version 10.2.1\\n"\n')
            with self.assertRaises(layout.Refused): mod.qemu_version(str(binary))

    def test_runner_death_kills_emulator_child(self):
        # Use a real Linux child and parent-death signals; never invoke QEMU.
        libc = ctypes.CDLL(None, use_errno=True)
        old = ctypes.c_int()
        self.assertEqual(libc.prctl(37, ctypes.byref(old), 0, 0, 0), 0)
        self.assertEqual(libc.prctl(36, 1, 0, 0, 0), 0)  # adopt/reap the orphan
        try:
            for death in (signal.SIGTERM, signal.SIGKILL):
                with self.subTest(signal=death), tempfile.TemporaryDirectory() as work:
                    root = pathlib.Path(work); pidfile = root/'pid'
                    module = pathlib.Path(__file__).with_name('native-installer-e2e.py')
                    child_code = f'import os,pathlib,time; p=pathlib.Path({str(pidfile)!r}); t=p.with_suffix(".tmp"); t.write_text(str(os.getpid())); t.replace(p); time.sleep(30)'
                    parent_code = f'import importlib.util; s=importlib.util.spec_from_file_location("e2e",{str(module)!r}); m=importlib.util.module_from_spec(s); s.loader.exec_module(m); m.run_qemu({[sys.executable, "-c", child_code]!r},open({str(root/"log")!r},"wb"))'
                    parent = subprocess.Popen([sys.executable, '-B', '-I', '-c', parent_code])
                    child = None
                    try:
                        deadline = time.monotonic()+5
                        while not pidfile.exists() and parent.poll() is None and time.monotonic()<deadline: time.sleep(.01)
                        self.assertTrue(pidfile.exists(), 'child failed to start')
                        child = int(pidfile.read_text())
                        os.kill(parent.pid, death); parent.wait(timeout=5)
                        deadline = time.monotonic()+5
                        status = None
                        while time.monotonic()<deadline:
                            reaped, status = os.waitpid(child, os.WNOHANG)
                            if reaped: break
                            time.sleep(.01)
                        self.assertEqual(reaped, child, 'runner left its child alive')
                        child = None
                        self.assertEqual(os.waitstatus_to_exitcode(status), -signal.SIGKILL)
                    finally:
                        if parent.poll() is None: parent.kill(); parent.wait()
                        if child is not None:
                            try: os.kill(child, signal.SIGKILL)
                            except ProcessLookupError: pass
                            os.waitpid(child, 0)
        finally: libc.prctl(36, old.value, 0, 0, 0)

    def test_refuses_tampered_artifact_and_blank_filesystem(self):
        import hashlib, json, zlib
        spec = importlib.util.spec_from_file_location('e2e', pathlib.Path(__file__).with_name('native-installer-e2e.py'))
        mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
        with tempfile.TemporaryDirectory() as work:
            root = pathlib.Path(work)
            names = ('payload.bin','installed.elf','installer.elf','installer.iso')
            for name in names: (root/name).write_bytes(b'fixture')
            digest = hashlib.sha256(b'fixture').hexdigest()
            plan = {'schema':'absd-native-install-plan/1','model':'QEMU HARDDISK',
                    'payload_sha256':digest,'payload_crc32':f'{zlib.crc32(b"fixture"):08x}',
                    'artifacts':{name:digest for name in names}}
            (root/'PLAN.json').write_text(json.dumps(plan))
            self.assertEqual(mod.verify_artifact(root, mod.media.sha(root/'PLAN.json')), plan)
            (root/'installed.elf').write_bytes(b'changed')
            with self.assertRaises(layout.Refused): mod.verify_artifact(root, mod.media.sha(root/'PLAN.json'))
            disk = root/'disk.img'
            with disk.open('wb') as f: f.truncate(3 << 30)
            with self.assertRaises(layout.Refused): mod.inspect_state(disk)

    def test_exit_status_matches_kernel_debug_exit_encoding(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location('e2e', pathlib.Path(__file__).with_name('native-installer-e2e.py'))
        mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
        self.assertTrue(hasattr(mod, 'exit_status'), 'debug-exit status contract is missing')
        self.assertEqual(mod.exit_status(0), 3)
        self.assertEqual(mod.exit_status(2), 11)
        self.assertEqual(mod.exit_status(3), 15)


class DiskInspectionTests(unittest.TestCase):
    """Real host readers on disposable sparse images; no QEMU or inspector mocks.

    Keep production geometry, but allocate only GPT, FAT and tiny filesystem
    records. Each negative isolates one check: the payload agrees with a bad
    GPT or changed ESP, so those failures cannot be credited to the payload.
    """

    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('disk_e2e', pathlib.Path(__file__).with_name('native-installer-e2e.py'))
        cls.mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(cls.mod)
        cls.tmp = tempfile.TemporaryDirectory(prefix='native-installer-readback-')
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.root = pathlib.Path(cls.tmp.name)
        cls.golden = cls.root/'golden.img'
        with cls.golden.open('xb') as handle: handle.truncate(layout.MIN_SECTORS*512)
        cls.guids = {key:str(uuid.UUID(int=i)).upper()
                     for i, key in enumerate(('disk', 'esp', 'absd'), 1)}
        kernel = cls.root/'kernel.elf'
        magic, length = 0xe85250d6, 24
        kernel.write_bytes(struct.pack('<IIIIHHI', magic, 0, length,
                                       (-(magic+length)) & 0xffffffff, 0, 0, 8)+bytes(4096))
        env = cls.mod.media.clean_env(cls.mod.builder.EPOCH)
        profile = layout.load_profile()
        line = layout.kernel_line(['durable=0'], cls.guids['absd'], 'test')
        esp, files, _ = layout.build_esp(cls.root, profile, kernel, layout.grub_config(profile, line),
            '1430-0001', '14300001', '{}\n', cls.mod.builder.EPOCH, env,
            boot_expectation={'partition': cls.guids['absd'], 'serial': 'test', 'options': ['durable=0']})
        cls.plan = {'guids':cls.guids, 'esp_files':files}
        target = layout.Target(cls.golden, writable=True)
        try:
            layout.write_gpt(target, *(cls.guids[key] for key in ('disk', 'esp', 'absd')), env)
            layout.copy_esp(esp, target)
            layout.read_back(target.fd, target.size, cls.guids)
        finally: target.close()
        cls.write_state(cls.golden)
        cls.payload = cls.mod.builder.pack(cls.golden, 'test', cls.mod.builder.MODEL)

    @classmethod
    def write_state(cls, image):
        """Write one valid v3 layout and format-2 file, without a guest writer."""
        ai, fs = cls.mod.absd_image, cls.mod.absd_fs
        half = layout.ABSD_SECTORS//2
        slot, segment = half//4, half//16
        spans = [(1, ai.KIND_ACTIVATION, 1, 2), (2, ai.KIND_LEDGER, 16, slot-16),
                 (3, ai.KIND_GENERATION, half-2*slot, slot), (4, ai.KIND_GENERATION, half-slot, slot),
                 *[(5+i, ai.KIND_LOG, slot+i*segment, segment) for i in range(4)],
                 (9, ai.KIND_FS, half, layout.ABSD_SECTORS-half)]
        descriptor = bytearray(512); descriptor[:8] = ai.LAYOUT_MAGIC
        struct.pack_into('<IIQ', descriptor, 8, 3, len(spans), layout.ABSD_SECTORS)
        for i, span in enumerate(spans): struct.pack_into('<IIQQ', descriptor, 24+i*32, *span)
        struct.pack_into('<Q', descriptor, 504, ai.fnv1a(descriptor[:504]))
        geo = fs.geometry(layout.ABSD_SECTORS-half)
        fs_start = (layout.ABSD_FIRST+half)*512
        content = b'ABSD native installer 143 persistent file v1\n'
        name = b'native-installer-143'
        with image.open('r+b') as handle:
            handle.seek(layout.ABSD_FIRST*512); handle.write(descriptor)
            for seq in (0, 1):
                raw = (b'ABSDFSI2'+struct.pack('<IIQQQIIQQ', 2, 0, 7, seq, 3, geo['data_blocks'], 2,
                        geo['region_sectors'], geo['half_sectors'])
                       +struct.pack('<QQQBBHIQ', 1, 0, 0, 2, 0, 0, 0, 0)
                       +struct.pack('<QQQBBHIQ', 2, 1, len(content), 1, 0, len(name), 1, 0)+name
                       +struct.pack('<I', 0))
                sb = bytearray(512); sb[:8] = b'ABSDFSS2'
                struct.pack_into('<IIQQIIQQQQ', sb, 8, 2, seq, 7, seq, len(raw), 0,
                    geo['region_sectors'], geo['half_sectors'], geo['data_first'], geo['data_blocks'])
                sb[72:104] = hashlib.sha256(raw).digest()
                sb[480:] = hashlib.sha256(sb[:480]).digest()
                handle.seek(fs_start+seq*512); handle.write(sb)
                handle.seek(fs_start+(fs.META_FIRST+seq*geo['half_sectors'])*512); handle.write(raw)
            cls.content_offset = fs_start+geo['data_first']*512
            handle.seek(cls.content_offset); handle.write(content)

    def setUp(self):
        self.work = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory(dir=self.root)))
        self.image = self.work/'disk.img'
        subprocess.run(['cp', '--reflink=auto', '--sparse=always', str(self.golden), str(self.image)], check=True)
        self.artifact = self.work/'artifact'; self.artifact.mkdir()
        (self.artifact/'payload.bin').write_bytes(self.payload)

    def inspect(self):
        checks = {}
        self.mod.inspect(self.image, self.plan, self.artifact, checks)
        self.assert_boot_checks(checks, self.plan)
        return checks

    def assert_boot_checks(self, checks, plan):
        self.assertTrue(plan['esp_files'], 'ESP inventory must not be empty')
        self.assertEqual({key:value['status'] for key, value in checks.items()},
                         {'gpt':'PASS', 'boot_payload':'PASS', 'esp':'PASS'})
        self.assertEqual(checks['esp']['result']['files'],
                         {name:item['sha256'] for name, item in plan['esp_files'].items()})

    def repack(self):
        (self.artifact/'payload.bin').write_bytes(self.mod.builder.pack(self.image, 'test', self.mod.builder.MODEL))

    def test_real_disk_checks_pass(self):
        self.inspect()
        state = self.mod.inspect_state(self.image)
        content = b'ABSD native installer 143 persistent file v1\n'
        self.assertEqual(state, {'path':'/native-installer-143', 'bytes':len(content),
                                 'sha256':hashlib.sha256(content).hexdigest()})

    def test_gpt_difference_is_refused_even_when_payload_matches(self):
        self.inspect()
        with self.image.open('r+b') as handle:
            handle.seek(512+16); crc = handle.read(1)
            handle.seek(512+16); handle.write(bytes([crc[0] ^ 1]))
        self.repack()  # Corrupt GPT bytes agree with the payload; only read_back can refuse.
        checks = {}
        with self.assertRaisesRegex(layout.Refused, 'gpt_primary header CRC mismatch'):
            self.mod.inspect(self.image, self.plan, self.artifact, checks)
        self.assertEqual(checks['gpt']['status'], 'FAIL')
        self.assertNotIn('boot_payload', checks)

    def test_payload_difference_is_refused_with_valid_gpt_and_esp(self):
        self.inspect()
        with self.image.open('r+b') as handle:
            handle.seek(0); handle.write(b'x')  # MBR bootstrap, outside GPT structural fields.
        checks = {}
        with self.assertRaisesRegex(layout.Refused, 'installed boot payload differs'):
            self.mod.inspect(self.image, self.plan, self.artifact, checks)
        self.assertEqual(checks['gpt']['status'], 'PASS')
        self.assertEqual(checks['boot_payload']['status'], 'FAIL')
        self.assertNotIn('esp', checks)

    def test_esp_difference_is_refused_even_when_payload_matches(self):
        self.inspect()
        changed = self.work/'changed.cfg'; changed.write_bytes(b'changed boot configuration\n')
        subprocess.run(['mcopy', '-o', '-i', f'{self.image}@@{layout.ESP_FIRST*512}',
                        str(changed), '::/BOOT/GRUB.CFG'], check=True, capture_output=True)
        self.repack()  # GPT and sparse payload still pass; expected ESP hashes stay fixed.
        checks = {}
        with self.assertRaisesRegex(layout.Refused, 'installed ESP file differs: BOOT/GRUB.CFG'):
            self.mod.inspect(self.image, self.plan, self.artifact, checks)
        self.assertEqual(checks['gpt']['status'], 'PASS')
        self.assertEqual(checks['boot_payload']['status'], 'PASS')
        self.assertEqual(checks['esp']['status'], 'FAIL')

    def test_persisted_file_difference_is_refused_in_valid_filesystem(self):
        self.assertEqual(self.mod.inspect_state(self.image)['path'], '/native-installer-143')
        with self.image.open('r+b') as handle:
            handle.seek(self.content_offset); handle.write(b'X')  # Data only; metadata remains valid.
        self.inspect()
        with self.assertRaisesRegex(layout.Refused, 'independent installed file check failed'):
            self.mod.inspect_state(self.image)

    def test_empty_esp_inventory_fails_test_oracle(self):
        plan = dict(self.plan, esp_files={})
        checks = {}
        self.mod.inspect(self.image, plan, self.artifact, checks)
        # Assert nonemptiness explicitly: equality of two empty inventories is vacuous.
        with self.assertRaisesRegex(AssertionError, 'ESP inventory must not be empty'):
            self.assert_boot_checks(checks, plan)

if __name__ == '__main__': unittest.main()
