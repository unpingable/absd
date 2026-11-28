#!/usr/bin/env python3
"""Real-binutils controls for the canonical boot/full-debug correspondence."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / 'scripts/boot_kernel.py'
ASSEMBLY = r'''
.section .text,"ax"
.global _start
_start: xor %eax, %eax
ret
.section .multiboot,""
.balign 8
.long 0xe85250d6, 0, 48, -(0xe85250d6 + 48)
.short 5, 1
.long 20, 1024, 768, 32, 0
.short 0, 0
.long 8
.section .note.fixture,"",@note
.balign 4
.long 4, 4, 1
.ascii "ABSD"
.long 0x12345678
'''
LINKER = '''ENTRY(_start)
PHDRS { code PT_LOAD FLAGS(5); }
SECTIONS {
 . = 0x100000; .text : { *(.text) } :code
 .multiboot 0 : { *(.multiboot) } :NONE
 .note.fixture 0 : { *(.note.fixture) } :NONE
}
'''


def elf(path):
    result = subprocess.run(['llvm-readobj-18', '--elf-output-style=JSON',
                             '--file-headers', '--program-headers', '--sections', str(path)],
                            capture_output=True, text=True, check=True)
    return json.loads(result.stdout)[0]


def section(path, name):
    return next(x['Section'] for x in elf(path)['Sections'] if x['Section']['Name']['Name'] == name)


class GoldenContract(unittest.TestCase):
    def test_shared_v1_vector(self):
        root = ROOT / 'tests/boot-artifacts-v1'
        self.assertEqual(hashlib.sha256((root / 'kernel.json').read_bytes()).hexdigest(),
                         '725f05c72b14421a61f6a49880b13dc1312799e9e016c937dae8e096a1d162d0')
        result = subprocess.run([sys.executable, '-I', '-B', str(TOOL), 'verify',
                                 '--boot', str(root / 'kernel.boot'), '--debug', str(root / 'kernel.debug'),
                                 '--manifest', str(root / 'kernel.json')], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)


class BootKernel(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / 'fixture.S').write_text(ASSEMBLY)
        (self.root / 'fixture.ld').write_text(LINKER)
        self.full = self.root / 'original.elf'
        self.boot = self.root / 'iso/boot/absd-kernel'
        self.debug = self.root / 'boot.iso.kernel.debug'
        self.receipt = self.root / 'boot.iso.kernel.json'
        subprocess.run(['as', '--64', '-g', str(self.root / 'fixture.S'), '-o', str(self.root / 'fixture.o')],
                       capture_output=True, check=True)
        subprocess.run(['ld', '-T', str(self.root / 'fixture.ld'), str(self.root / 'fixture.o'), '-o', str(self.full)],
                       capture_output=True, check=True)
        self.original = self.full.read_bytes()

    def invoke(self, action, *, boot=None, check=True):
        args = [sys.executable, '-I', '-B', str(TOOL), action,
                '--boot', str(boot or self.boot), '--debug', str(self.debug), '--manifest', str(self.receipt)]
        if action == 'create': args += ['--input', str(self.full)]
        result = subprocess.run(args, capture_output=True, text=True)
        if check: self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result

    def prepared(self):
        self.invoke('create')
        self.invoke('verify')  # every mutation starts from actual accepted media

    def refused(self):
        result = self.invoke('verify', check=False)
        self.assertNotEqual(result.returncode, 0, 'changed boot/full metadata was accepted')
        self.assertIn('refused', result.stderr.lower())

    def flip(self, path, offset):
        data = bytearray(path.read_bytes());data[offset] ^= 1;path.write_bytes(data)

    def test_stripped_input_cannot_be_relabelled_as_full_debug(self):
        subprocess.run(['objcopy', '--strip-debug', str(self.full)], check=True)
        result = self.invoke('create', check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('full DWARF', result.stderr)

    def test_one_build_produces_bound_boot_and_full_debug(self):
        self.prepared()
        self.assertEqual(self.full.read_bytes(), self.original)
        self.assertEqual(self.debug.read_bytes(), self.original)
        self.assertLess(self.boot.stat().st_size, len(self.original))
        self.assertIn('.debug_info', [x['Section']['Name']['Name'] for x in elf(self.full)['Sections']])
        self.assertNotIn('.debug_info', [x['Section']['Name']['Name'] for x in elf(self.boot)['Sections']])
        record = json.loads(self.receipt.read_text())
        digest = hashlib.sha256(self.original).hexdigest()
        self.assertEqual(record['schema'], 'absd-kernel-boot/1')
        self.assertEqual(record['original']['sha256'], digest)
        self.assertEqual(record['debug']['sha256'], digest)
        self.assertEqual(record['boot']['sha256'], hashlib.sha256(self.boot.read_bytes()).hexdigest())
        self.assertEqual(record['transformation'], ['objcopy', '--strip-debug'])
        self.assertEqual(record['identity']['entry'], 0x100000)
        self.assertEqual(record['identity']['loads'], [dict(offset=4096, virtual_address=0x100000,
            physical_address=0x100000, file_bytes=3, memory_bytes=3, flags=5, alignment=4096,
            sha256=hashlib.sha256(b'\x31\xc0\xc3').hexdigest())])
        for name in ['.multiboot', '.note.fixture']:
            self.assertEqual(section(self.full, name)['Address'], 0)
            offset = section(self.boot, name)['Offset']
            self.assertGreaterEqual(offset, 4099)  # outside the sole three-byte PT_LOAD
        subprocess.run(['grub-file', '--is-x86-multiboot2', str(self.boot)], check=True)

    def staged_tree(self, name='iso'):
        tree = self.root / name
        (tree / 'boot/grub').mkdir(parents=True)
        (tree / 'boot/absd-kernel').write_bytes(self.original)
        (tree / 'boot/grub/grub.cfg').write_text(
            'set timeout=0\nmenuentry "fixture" {\nmultiboot2 /boot/absd-kernel\nboot\n}\n')
        return tree

    def iso(self, tree, image, check=True):
        result = subprocess.run([sys.executable, '-I', '-B', str(ROOT / 'scripts/boot_iso.py'), '-o', str(image),
                                 str(tree)], capture_output=True, text=True)
        if check: self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result

    def extracted(self, image):
        out = Path(str(image) + '.extracted')
        subprocess.run(['xorriso', '-osirrox', 'on', '-indev', str(image), '-extract',
                        '/boot/absd-kernel', str(out)], check=True, capture_output=True)
        return out.read_bytes()

    def assert_bound(self, image):
        """The ISO boots the stripped copy bound to its own sidecars."""
        debug, receipt = Path(str(image) + '.kernel.debug'), Path(str(image) + '.kernel.json')
        self.assertEqual(debug.read_bytes(), self.original)
        record = json.loads(receipt.read_text())
        boot = self.extracted(image)
        self.assertEqual(record['boot']['sha256'], hashlib.sha256(boot).hexdigest())
        self.assertEqual(record['original']['sha256'], hashlib.sha256(self.original).hexdigest())
        self.assertLess(len(boot), len(self.original))
        copy = self.root / (image.name + '.boot')
        copy.write_bytes(boot)
        result = subprocess.run([sys.executable, '-I', '-B', str(TOOL), 'verify', '--boot', str(copy),
                                 '--debug', str(debug), '--manifest', str(receipt)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        return boot

    def test_iso_producer_packs_boot_and_retains_full_outside_iso(self):
        tree = self.staged_tree()
        image = self.root / 'ordinary.iso'
        self.iso(tree, image)
        self.assertEqual((tree / 'boot/absd-kernel').read_bytes(), self.original)
        boot = self.assert_bound(image)
        # Repacking unchanged staging keeps the full artifact, never the boot bytes.
        self.iso(tree, image)
        self.assertEqual(self.assert_bound(image), boot)
        self.assertEqual((tree / 'boot/absd-kernel').read_bytes(), self.original)

    def test_one_tree_builds_several_isos_in_either_order(self):
        results = {}
        for order in (('a', 'b'), ('b', 'a')):
            tree = self.staged_tree('tree-' + ''.join(order))
            before = sorted((p.relative_to(tree), p.read_bytes()) for p in tree.rglob('*') if p.is_file())
            out = self.root / ('out-' + ''.join(order))
            out.mkdir()
            for name in order:
                self.iso(tree, out / f'{name}.iso')
                self.assertEqual((tree / 'boot/absd-kernel').read_bytes(), self.original)
            after = sorted((p.relative_to(tree), p.read_bytes()) for p in tree.rglob('*') if p.is_file())
            self.assertEqual(after, before, 'ISO build mutated its input tree')
            self.assertEqual([p.name for p in out.iterdir() if p.name.startswith('.')], [])
            for name in order:
                results.setdefault(name, []).append(self.assert_bound(out / f'{name}.iso'))
        self.assertEqual(results['a'][0], results['a'][1])
        self.assertEqual(results['b'][0], results['b'][1])
        self.assertEqual(results['a'][0], results['b'][0])

    def test_already_stripped_kernel_without_bound_artifact_refuses_unchanged(self):
        tree = self.staged_tree()
        subprocess.run(['objcopy', '--strip-debug', str(tree / 'boot/absd-kernel')], check=True)
        stripped = (tree / 'boot/absd-kernel').read_bytes()
        image = self.root / 'refused.iso'
        result = self.iso(tree, image, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('lacks full DWARF/symbols', result.stderr)
        self.assertFalse(image.exists())
        self.assertEqual((tree / 'boot/absd-kernel').read_bytes(), stripped)

    def test_caller_iso_steps_surface_refusal(self):
        """acpi-test.sh and check-smp-up-prep.sh ISO steps, run on a refused kernel."""
        tree = self.staged_tree()
        subprocess.run(['objcopy', '--strip-debug', str(tree / 'boot/absd-kernel')], check=True)
        for script, function in (('acpi-test.sh', 'build_iso'), ('check-smp-up-prep.sh', 'build_iso')):
            text = (ROOT / 'scripts' / script).read_text()
            body = text[text.index(f'{function}() {{'):]
            body = body[:body.index('\n}\n') + 3]
            harness = (f'set -eu\nboot_iso_tool={ROOT / "scripts/boot_iso.py"}\n{body}'
                       f'{function} "$1" "$2"\necho UNREACHED\n')
            image = self.root / f'{script}.iso'
            result = subprocess.run(['sh', '-c', harness, 'sh', str(image), str(tree)],
                                    capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0, script)
            self.assertNotIn('UNREACHED', result.stdout, script)
            self.assertIn('lacks full DWARF/symbols', result.stderr, script)
            self.assertIn('boot ISO refused', result.stderr, script)

    def test_changed_loaded_byte_refuses(self):
        self.prepared();self.flip(self.boot, section(self.boot, '.text')['Offset'] + 1);self.refused()

    def test_changed_entry_refuses(self):
        self.prepared()
        subprocess.run(['objcopy', '--set-start', '0x100001', str(self.boot)], check=True, capture_output=True)
        self.refused()

    def test_changed_note_outside_load_segments_refuses(self):
        self.prepared();self.flip(self.boot, section(self.boot, '.note.fixture')['Offset'] + 16);self.refused()

    def test_valid_changed_multiboot_header_outside_load_refuses(self):
        self.prepared();self.flip(self.boot, section(self.boot, '.multiboot')['Offset'] + 24)
        subprocess.run(['grub-file', '--is-x86-multiboot2', str(self.boot)], check=True)
        self.refused()

    def test_section_header_extent_corruption_refuses(self):
        self.prepared();data = bytearray(self.boot.read_bytes())
        struct.pack_into('<Q', data, 0x28, len(data) + 4096)  # ELF64 e_shoff, deliberately out of file
        self.boot.write_bytes(data);self.refused()

    def test_debug_artifact_substitution_refuses(self):
        self.prepared();self.debug.write_bytes(self.boot.read_bytes());self.refused()

    def test_receipt_build_identity_substitution_refuses(self):
        self.prepared();record = json.loads(self.receipt.read_text())
        record['original']['sha256'] = record['boot']['sha256']
        self.receipt.write_text(json.dumps(record));self.refused()

    def test_owner_only_original_does_not_produce_public_copies(self):
        self.full.chmod(0o600)
        self.prepared()
        self.assertEqual(self.boot.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.debug.stat().st_mode & 0o777, 0o600)

    def test_original_cannot_be_its_own_boot_destination(self):
        result = self.invoke('create', boot=self.full, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.full.read_bytes(), self.original)


if __name__ == '__main__': unittest.main()
