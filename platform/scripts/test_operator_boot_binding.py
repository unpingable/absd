#!/usr/bin/env python3
"""Structured catalog controls: decoy bytes must never satisfy slot binding."""
import struct
import unittest
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
import operator_boot_binding as binding


def elf(payload=b'', sections=None):
    """A minimal x86_64 ET_EXEC with one PT_LOAD at 0x100000 covering header and
    payload; with `sections` = (symbols, ) a .symtab/.strtab/.shstrtab and the
    section headers follow the segment. `symbols` is [(name, value, size)]."""
    data = bytearray(128 + len(payload))
    data[:7] = b'\x7fELF\x02\x01\x01'
    struct.pack_into('<HH', data, 16, 2, 62)
    struct.pack_into('<Q', data, 32, 64)
    struct.pack_into('<HH', data, 54, 56, 1)
    struct.pack_into('<IIQQQQQQ', data, 64, 1, 4, 0, 0x100000, 0, len(data), len(data), 4096)
    data[128:] = payload
    if sections is None:
        return data
    symbols, = sections
    strtab = bytearray(b'\0')
    symtab = bytearray(24)
    for name, value, size in symbols:
        struct.pack_into('<IBBHQQ', symtab := symtab + bytes(24), len(symtab) - 24, len(strtab), 1, 0, 1, value, size)
        strtab += name.encode() + b'\0'
    shstrtab = b'\0.symtab\0.strtab\0.shstrtab\0'
    while len(data) % 8:
        data += b'\0'
    sym_off = len(data); data += symtab
    str_off = len(data); data += strtab
    shs_off = len(data); data += shstrtab
    while len(data) % 8:
        data += b'\0'
    shoff = len(data)
    headers = [(0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
               (1, 2, 0, 0, sym_off, len(symtab), 2, 1, 8, 24),
               (9, 3, 0, 0, str_off, len(strtab), 0, 0, 1, 0),
               (17, 3, 0, 0, shs_off, len(shstrtab), 0, 0, 1, 0)]
    for header in headers:
        data += struct.pack('<IIQQQQIIQQ', *header)
    struct.pack_into('<Q', data, 40, shoff)
    struct.pack_into('<HHH', data, 58, 64, len(headers), 3)
    return data


PROGRAMS_SYMBOL = '_RNvNtCs2QAjmDViTPL_11absd_kernel12user_program8PROGRAMS'
TABLE_ADDRESS = 0x100000 + 128


def fixture(reserved=(), count=None, empty_named=(), reserved_with_image=(), extra=(), declared_rows=None,
            symbol=PROGRAMS_SYMBOL, symbol_address=TABLE_ADDRESS):
    """A catalog table. Reserved rows are named "reserved" with no image;
    `empty_named` keeps the ABI name with no image, `reserved_with_image`
    keeps the name "reserved" with an image; `count` truncates the table;
    `extra` appends (name, image) rows; the PROGRAMS symbol declares
    `declared_rows` rows (default: every row present)."""
    names = list(binding.NAMES[:count] if count else binding.NAMES)
    rows = [(name, None) for name in names] + list(extra)
    body = bytearray(32 * max(len(binding.NAMES), len(rows)))
    table = 128
    for index, (name, image_override) in enumerate(rows):
        shown = 'reserved' if index in reserved or index in reserved_with_image else name
        np = 0x100000 + 128 + len(body)
        body += shown.encode()
        if image_override is not None:
            image = image_override
        else:
            image = b'' if index in reserved or index in empty_named else elf(name.encode())
        ip = 0x100000 + 128 + len(body)
        body += image
        struct.pack_into('<QQQQ', body, index * 32, np, len(shown), ip, len(image))
    declared = len(rows) if declared_rows is None else declared_rows
    symbols = [(symbol, symbol_address, declared * 32)] if symbol else []
    return elf(body, sections=(symbols,)), table


class CatalogTests(unittest.TestCase):
    def test_real_logger_slot_is_bound_to_its_own_elf(self):
        kernel, _ = fixture()
        result = binding.verify_kernel_catalog(kernel, {'logd': bytes(elf(b'logd'))})
        self.assertEqual([r['index'] for r in result['selected']], [44])
        with self.assertRaises(binding.BindingError):
            binding.verify_kernel_catalog(kernel, {'logd': bytes(elf(b'file-server'))})

    # The kernel keeps slots 18, 40-42 and (since #188 slice 4) every
    # removed suite program empty and named "reserved" in ordinary builds.
    RESERVED = (1, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 18, 19, 20, 21, 22, 23, 24, 25,
                26, 27, 28, 29, 40, 41, 42)

    def test_reserved_empty_rows_are_accepted_and_reported(self):
        kernel, _ = fixture(reserved=self.RESERVED)
        expected = {name: bytes(elf(name.encode())) for name in ('init', 'external-workload', 'file-server', 'logd')}
        result = binding.verify_kernel_catalog(kernel, expected)
        self.assertEqual([r['index'] for r in result['selected']], [0, 30, 38, 44])
        self.assertEqual(result['reserved'], list(self.RESERVED))
        self.assertEqual(result['catalog_entries'], len(binding.NAMES))
        self.assertEqual(binding.verify_kernel_catalog(fixture()[0], expected)['reserved'], [])

    def test_required_production_slots_cannot_be_reserved(self):
        # A reserved empty row may not hide a missing required program,
        # whether or not the caller binds it.
        for name in binding.REQUIRED_AVAILABLE:
            index = binding.NAMES.index(name)
            for bound in ('external-workload', 'logd'):
                if name == bound:
                    continue
                with self.subTest(reserved=name, bound=bound):
                    kernel, _ = fixture(reserved=self.RESERVED + (index,))
                    with self.assertRaisesRegex(binding.BindingError, 'unique complete'):
                        binding.verify_kernel_catalog(kernel, {bound: bytes(elf(bound.encode()))})
        self.assertEqual(set(binding.REQUIRED_AVAILABLE) & {binding.NAMES[i] for i in self.RESERVED}, set())

    def test_every_other_slot_may_be_reserved(self):
        optional = tuple(i for i, name in enumerate(binding.NAMES) if name not in binding.REQUIRED_AVAILABLE)
        kernel, _ = fixture(reserved=optional)
        result = binding.verify_kernel_catalog(kernel, {'external-workload': bytes(elf(b'external-workload'))})
        self.assertEqual(result['reserved'], list(optional))

    def test_a_bound_slot_cannot_be_reserved(self):
        # An optional slot a caller binds anyway is refused as reserved; a
        # required slot never parses as reserved at all.
        kernel, _ = fixture(reserved=(1,))
        with self.assertRaisesRegex(binding.BindingError, 'reserved: hello-a'):
            binding.verify_kernel_catalog(kernel, {'hello-a': bytes(elf(b'hello-a'))})
        kernel, _ = fixture(reserved=(30,))
        with self.assertRaisesRegex(binding.BindingError, 'unique complete'):
            binding.verify_kernel_catalog(kernel, {'external-workload': bytes(elf(b'external-workload'))})

    def test_named_row_without_an_image_is_refused(self):
        kernel, _ = fixture(empty_named=(5,))
        with self.assertRaisesRegex(binding.BindingError, 'unique complete'):
            binding.verify_kernel_catalog(kernel, {'init': bytes(elf(b'init'))})

    def test_reserved_row_with_an_image_is_refused(self):
        kernel, _ = fixture(reserved_with_image=(5,))
        with self.assertRaisesRegex(binding.BindingError, 'unique complete'):
            binding.verify_kernel_catalog(kernel, {'init': bytes(elf(b'init'))})

    def test_reserved_cannot_hide_a_wrong_or_missing_elf(self):
        kernel, table = fixture(reserved=self.RESERVED)
        # A named row whose image is not an ELF, and a named row with the
        # wrong ABI name, are both refused even with reserved rows present.
        bad, table = fixture(reserved=self.RESERVED)
        _, _, ip, _ = struct.unpack_from('<QQQQ', bad, table + 2 * 32)
        bad[ip - 0x100000:ip - 0x100000 + 4] = b'\0\0\0\0'
        with self.assertRaisesRegex(binding.BindingError, 'unique complete'):
            binding.verify_kernel_catalog(bad, {'init': bytes(elf(b'init'))})
        swapped, table = fixture(reserved=self.RESERVED)
        swapped[table + 2 * 32:table + 3 * 32], swapped[table + 3 * 32:table + 4 * 32] = (
            swapped[table + 3 * 32:table + 4 * 32], swapped[table + 2 * 32:table + 3 * 32])
        with self.assertRaisesRegex(binding.BindingError, 'unique complete'):
            binding.verify_kernel_catalog(swapped, {'init': bytes(elf(b'init'))})
        # A reserved row moved to another ABI number is a different catalog.
        moved, table = fixture(reserved=self.RESERVED)
        moved[table + 4 * 32:table + 5 * 32], moved[table + 18 * 32:table + 19 * 32] = (
            moved[table + 18 * 32:table + 19 * 32], moved[table + 4 * 32:table + 5 * 32])
        # Both are reserved rows with equal shape: the binder cannot tell the
        # slot, only that every named row sits at its ABI number.
        binding.verify_kernel_catalog(moved, {'init': bytes(elf(b'init'))})

    def test_short_catalog_is_refused(self):
        kernel, _ = fixture(reserved=self.RESERVED, count=len(binding.NAMES) - 1)
        with self.assertRaisesRegex(binding.BindingError, 'unique complete'):
            binding.verify_kernel_catalog(kernel, {'init': bytes(elf(b'init'))})

    def test_reserved_name_alone_is_not_a_reserved_row(self):
        kernel, table = fixture(reserved=(5,))
        # Give the reserved row a nonzero length: no longer an empty slot.
        np, nl, ip, il = struct.unpack_from('<QQQQ', kernel, table + 5 * 32)
        struct.pack_into('<QQQQ', kernel, table + 5 * 32, np, nl, ip, 1)
        with self.assertRaisesRegex(binding.BindingError, 'unique complete'):
            binding.verify_kernel_catalog(kernel, {'init': bytes(elf(b'init'))})

    def test_inspector_slot_is_the_last_required_row(self):
        # Codex review-09: a 47-row catalog is bound in full, and the inspector
        # binds exactly like the other consumers.
        kernel, _ = fixture()
        self.assertEqual(binding.NAMES[45], 'maintenance-inspector')
        self.assertIn('maintenance-inspector', binding.REQUIRED_AVAILABLE)
        result = binding.verify_kernel_catalog(kernel, {'maintenance-inspector': bytes(elf(b'maintenance-inspector'))})
        self.assertEqual(result['catalog_entries'], 47)
        self.assertEqual([r['index'] for r in result['selected']], [45])
        with self.assertRaisesRegex(binding.BindingError, 'catalog image differs: maintenance-inspector'):
            binding.verify_kernel_catalog(kernel, {'maintenance-inspector': bytes(elf(b'logd'))})

    def test_transport_image_is_optional_and_binds_only_slot_46(self):
        name = "ssh-transport"
        self.assertEqual(binding.NAMES[46], name)
        expected = {name: bytes(elf(name.encode()))}
        present, _ = fixture()
        self.assertEqual(binding.verify_kernel_catalog(present, expected)["selected"][0]["index"], 46)
        absent, _ = fixture(reserved=(46,))
        with self.assertRaisesRegex(binding.BindingError, "slot is reserved: ssh-transport"):
            binding.verify_kernel_catalog(absent, expected)
        with self.assertRaisesRegex(binding.BindingError, "image differs: ssh-transport"):
            binding.verify_kernel_catalog(present, {name: bytes(elf(b"external-workload"))})

    def test_inspector_slot_garbage_is_refused(self):
        # Codex review-09: invalid pointers and lengths in slot 45 passed a 45-name binder.
        kernel, table = fixture()
        struct.pack_into('<QQQQ', kernel, table + 45 * 32, 0x90000000, 7, 0x90000100, 9)
        with self.assertRaisesRegex(binding.BindingError, 'unique complete'):
            binding.verify_kernel_catalog(kernel, {'init': bytes(elf(b'init'))})
        kernel, table = fixture(reserved=(45,))
        with self.assertRaisesRegex(binding.BindingError, 'unique complete'):
            binding.verify_kernel_catalog(kernel, {'init': bytes(elf(b'init'))})

    def test_longer_catalog_is_refused_by_its_declared_extent(self):
        # Codex review-10: the three appended rows a next-row heuristic accepted,
        # and the one it refused. The kernel's PROGRAMS symbol declares 48 rows.
        for name, image in (('future-program', elf(b'future-program')), ('reserved', b''),
                            ('future-program', b''), ('x' * 65, elf(b'x'))):
            with self.subTest(name=name[:16], image=len(image)):
                kernel, _ = fixture(extra=((name, image),))
                with self.assertRaisesRegex(binding.BindingError, 'declares 48 rows, this binder knows 47'):
                    binding.verify_kernel_catalog(kernel, {'init': bytes(elf(b'init'))})

    def test_catalog_extent_comes_from_the_symbol_table(self):
        kernel, _ = fixture()
        self.assertEqual(binding.catalog_extent(kernel), (TABLE_ADDRESS, 47))
        # No symbol table, a missing or duplicated symbol, a size that is not
        # whole rows, or a symbol naming another address: refused, never inferred.
        headerless, _ = fixture()
        struct.pack_into('<Q', headerless, 40, 0)
        struct.pack_into('<HHH', headerless, 58, 0, 0, 0)
        with self.assertRaisesRegex(binding.BindingError, 'catalog symbol absent: no section headers'):
            binding.verify_kernel_catalog(headerless, {'init': bytes(elf(b'init'))})
        with self.assertRaisesRegex(binding.BindingError, 'catalog symbol absent'):
            binding.verify_kernel_catalog(fixture(symbol=None)[0], {'init': bytes(elf(b'init'))})
        with self.assertRaisesRegex(binding.BindingError, 'not the PROGRAMS symbol'):
            binding.verify_kernel_catalog(fixture(symbol_address=TABLE_ADDRESS + 32)[0], {'init': bytes(elf(b'init'))})
        with self.assertRaisesRegex(binding.BindingError, 'declares 45 rows'):
            binding.verify_kernel_catalog(fixture(declared_rows=45)[0], {'init': bytes(elf(b'init'))})
        # The legacy mangling spells the same symbol.
        legacy, _ = fixture(symbol='_ZN11absd_kernel12user_program8PROGRAMS17h0123456789abcdefE')
        self.assertEqual(binding.catalog_extent(legacy)[1], 47)

    def test_exact_named_slots(self):
        kernel, _ = fixture()
        expected = {name: bytes(elf(name.encode())) for name in ('init', 'external-workload', 'file-server')}
        result = binding.verify_kernel_catalog(kernel, expected)
        self.assertEqual([r['index'] for r in result['selected']], [0, 30, 38])

    def test_decoy_image_elsewhere_does_not_bind_slot(self):
        kernel, _ = fixture()
        # Exact requested bytes exist in another legitimate catalog slot.
        with self.assertRaisesRegex(binding.BindingError, 'catalog image differs'):
            binding.verify_kernel_catalog(kernel, {'external-workload': bytes(elf(b'file-server'))})

    def test_pointer_to_unmapped_bytes_rejected(self):
        kernel, table = fixture()
        struct.pack_into('<Q', kernel, table + 30 * 32 + 16, 0x90000000)
        with self.assertRaisesRegex(binding.BindingError, 'unique complete'):
            binding.verify_kernel_catalog(kernel, {'init': bytes(elf(b'init'))})

    def test_catalog_name_order_rejected(self):
        kernel, table = fixture()
        kernel[table:table + 32], kernel[table + 32:table + 64] = kernel[table + 32:table + 64], kernel[table:table + 32]
        with self.assertRaises(binding.BindingError):
            binding.verify_kernel_catalog(kernel, {'init': bytes(elf(b'init'))})

    def test_duplicate_complete_catalog_rejected(self):
        kernel, table = fixture()
        kernel.extend(b'\0' * (-len(kernel) % 8))
        kernel.extend(kernel[table:table + 32 * len(binding.NAMES)])
        struct.pack_into('<QQ', kernel, 64 + 32, len(kernel), len(kernel))
        with self.assertRaisesRegex(binding.BindingError, 'unique complete'):
            binding.verify_kernel_catalog(kernel, {'init': bytes(elf(b'init'))})

    def test_iso_missing_or_malformed_rejected(self):
        for data in (b'', b'\0' * 40000):
            with self.assertRaises(binding.BindingError):
                binding.verify_iso(data, b'kernel', b'grub')


class GrubTests(unittest.TestCase):
    CONFIG = binding.durable_grub(binding.durable_boot_line(0, binding.operator_options(legacy=True)))

    def test_operator_options_requires_one_explicit_policy(self):
        for arguments in ({}, {'poweroff': None}, {'poweroff': False, 'legacy': True}):
            with self.subTest(arguments=arguments), self.assertRaises(TypeError):
                binding.operator_options(**arguments)
        self.assertEqual(binding.operator_options(2, legacy=True), 'net fsd served smp-operator=2')
        self.assertEqual(binding.operator_options(poweroff=False), 'net fsd served no-poweroff usb-keyboard')
        self.assertEqual(binding.operator_options(poweroff=True), 'net fsd served acpi-poweroff usb-keyboard')

    def test_every_durable_iso_grub_matches_its_step_options_and_batch_module(self):
        batch = binding.durable_grub(binding.durable_boot_line(6, 'batch-import')).replace(
            b'  boot\n', b'  module2 /boot/batches.bin absd-import-batches\n  boot\n')
        binding.validate_durable_grub(batch, 6, 'batch-import', True)
        binding.validate_durable_grub(binding.durable_grub(binding.durable_boot_line(4, '')), 4, '')
        for config, args in ((batch, (6, 'batch-import', False)),
                             (binding.durable_grub(binding.durable_boot_line(4, '')), (4, '', True)),
                             (batch.replace(b'absd-import-batches', b'absd-block'), (6, 'batch-import', True)),
                             (binding.durable_grub(binding.durable_boot_line(4, '')).replace(b'  boot\n', b'  set root=hd0\n  boot\n'), (4, ''))):
            with self.subTest(args=args), self.assertRaises(binding.BindingError):
                binding.validate_durable_grub(config, *args)

    def test_the_c7_line_is_accepted_literally_and_nothing_near_it(self):
        line = binding.durable_boot_line(0, binding.operator_options(legacy=True))
        self.assertEqual(line, 'multiboot2 /boot/absd-kernel durable=0 net fsd served nvme-write=absd dev-vm')
        binding.validate_operator_grub(binding.durable_grub(line))
        near = {
            'pre-C7 line': line.removesuffix(' dev-vm'),
            'extra word': line + ' quiet',
            'extra word inside': line.replace('served ', 'served quiet '),
            'missing nvme-write': line.replace(' nvme-write=absd', ''),
            'missing served': line.replace(' served', ''),
            'dev-vm first': line.replace('durable=0 ', 'durable=0 dev-vm ').removesuffix(' dev-vm'),
            'reordered options': line.replace('net fsd served', 'fsd net served'),
            'block word last': line.replace('nvme-write=absd dev-vm', 'dev-vm nvme-write=absd'),
            'doubled space': line.replace(' dev-vm', '  dev-vm'),
            'dev-vm twice': line + ' dev-vm',
            'other step': line.replace('durable=0', 'durable=1'),
        }
        for label, bad in near.items():
            with self.subTest(label), self.assertRaises(binding.BindingError):
                binding.validate_operator_grub(binding.durable_grub(bad))

    def test_canonical_and_comments(self):
        binding.validate_operator_grub(self.CONFIG)
        binding.validate_operator_grub(b'# recorded config\n\n' + self.CONFIG)

    def test_each_count_requires_its_own_canonical_boot_word(self):
        configs = ((1, self.CONFIG),
                   (2, self.CONFIG.replace(b'served nvme', b'served smp-operator=2 nvme')),
                   (4, self.CONFIG.replace(b'served nvme', b'served smp-operator=4 nvme')),
                   (6, self.CONFIG.replace(b'served nvme', b'served smp-operator=6 nvme')))
        for selected in (1, 2, 4, 6):
            for actual, config in configs:
                with self.subTest(selected=selected, actual=actual):
                    if selected == actual:
                        binding.validate_operator_grub(config, selected)
                    else:
                        with self.assertRaises(binding.BindingError):
                            binding.validate_operator_grub(config, selected)
            for words in (b'smp-operator=0', b'smp-operator=1', b'smp-operator=3',
                          b'smp-operator=5', b'smp-operator=7', b'smp-operator=8',
                          b'smp-operator=04', b'smp-operator=4,cores=4',
                          b'smp-operator=2 smp-operator=2', b'smp-operator=4 smp-operator=6',
                          b'smp-operator=6 smp-operator=4'):
                config = self.CONFIG.replace(b'served nvme', b'served ' + words + b' nvme')
                with self.subTest(selected=selected, words=words), self.assertRaises(binding.BindingError):
                    binding.validate_operator_grub(config, selected)
            for first in (2, 4, 6):
                for second in (2, 4, 6):
                    config = self.CONFIG.replace(b'served nvme',
                             f'served smp-operator={first} smp-operator={second} nvme'.encode())
                    with self.subTest(selected=selected, first=first, second=second), self.assertRaises(binding.BindingError):
                        binding.validate_operator_grub(config, selected)

    def test_count_argument_requires_a_supported_integer(self):
        for count in (0, 3, 5, 7, 8, True, False, 1.0, 2.0, '2', None):
            with self.subTest(count=count), self.assertRaises(binding.BindingError):
                binding.validate_operator_grub(self.CONFIG, count)

    def test_additional_loader_commands_refused(self):
        for command in (b'multiboot2 /other', b'module /other', b'configfile /other',
                        b'chainloader /other', b'set root=other', b'boot; reboot'):
            with self.subTest(command=command), self.assertRaises(binding.BindingError):
                binding.validate_operator_grub(self.CONFIG + command + b'\n')

    def test_altered_boot_and_substitution_refused(self):
        for config in (self.CONFIG.replace(b'durable=0', b'durable=1'),
                       self.CONFIG.replace(b'/boot/absd-kernel', b'$kernel'),
                       self.CONFIG.replace(b'  boot', b'  boot; reboot')):
            with self.assertRaises(binding.BindingError):
                binding.validate_operator_grub(config)

    def test_acpi_poweroff_line_is_canonical_in_one_place_only(self):
        self.assertFalse(binding.validate_operator_grub(self.CONFIG)['acpi_poweroff'])
        armed = self.CONFIG.replace(b'served nvme', b'served acpi-poweroff usb-keyboard nvme')
        self.assertTrue(binding.validate_operator_grub(armed)['acpi_poweroff'])
        for count in (2, 4, 6):
            config = self.CONFIG.replace(b'served nvme', f'served acpi-poweroff smp-operator={count} usb-keyboard nvme'.encode())
            self.assertTrue(binding.validate_operator_grub(config, count)['acpi_poweroff'])
            with self.assertRaises(binding.BindingError):
                binding.validate_operator_grub(config)
        for words in (b'smp-operator=2 acpi-poweroff', b'acpi-poweroff acpi-poweroff', b'acpi acpi-poweroff',
                      b'acpi', b'acpi-test', b'acpi-reset-qemu', b'acpi-poweroff halt-on-exit', b'acpi-poweroff=1'):
            config = self.CONFIG.replace(b'served nvme', b'served ' + words + b' nvme')
            with self.subTest(words=words), self.assertRaises(binding.BindingError):
                binding.validate_operator_grub(config, 2 if b'smp' in words else 1)
        with self.assertRaises(binding.BindingError):
            binding.validate_operator_grub(self.CONFIG.replace(b'durable=0 net', b'durable=0 acpi-poweroff net'))


class NativeBootProfileTests(unittest.TestCase):
    PLAN = {
        'policy': 'consent-bound-overwrite', 'boot_line': 'physical',
        'serial': 'SER_7', 'ahci': 'a4:1d.7', 'nic': 'e3:00.0',
        'kernel_source': 'a' * 40, 'platform_source': 'b' * 40,
        'payload_sha256': 'c' * 64, 'payload_crc32': '0123abcd',
        'model': 'Test drive', 'sectors': 6291456,
    }
    NATIVE = (b"""insmod all_video
insmod gfxterm
set gfxmode=1024x768,auto
set gfxpayload=keep
terminal_output gfxterm
set default=0
set timeout=30
""" + b'echo kernel_source=' + b'a' * 40
              + b'\necho platform_source=' + b'b' * 40
              + b'\necho payload_sha256=' + b'c' * 64 + b"""
echo serial=SER_7 model=Test drive sectors=6291456
menuentry 'ABSD installer: INSPECT ONLY (writes nothing)' --id inspect {
    multiboot2 /boot/installer.elf native-install dma-contain=ahci@a4:1d.7 ahci-write=SER_7 halt-on-exit install-payload=0123abcd
    module2 /boot/payload.bin absd-install-payload
    boot
}
menuentry 'ABSD installer: INSTALL (erase exact disk; press e, type the token)' --id commit {
    multiboot2 /boot/installer.elf native-install dma-contain=ahci@a4:1d.7 ahci-write=SER_7 halt-on-exit install-payload=0123abcd install-overwrite=TYPETOKEN
    module2 /boot/payload.bin absd-install-payload
    boot
}
""")
    GUID = '65f1ba2f-cf09-4589-b7bd-d72be33a2e87'
    INSTALLED = b"""insmod all_video
set gfxmode=1024x768,auto
set gfxpayload=keep
set default=0
set timeout=5
menuentry 'ABSD' --id absd {
    multiboot2 /BOOT/KERNEL.ELF durable=0 net fsd served dma-contain=ahci@a4:1d.7,rtl8125@e3:00.0 net-rtl8125 halt-on-exit block-partition=65f1ba2f-cf09-4589-b7bd-d72be33a2e87 ahci-write=SER_7
    boot
}
"""

    def test_native_media_binds_complete_menu_to_plan(self):
        def check(cfg, plan):
            return binding.validate_operator_grub(cfg, profile='native-installer', plan=plan)
        check(self.NATIVE, self.PLAN)
        check(self.NATIVE.replace(b'a4:1d.7', b'32:07.2').replace(b'SER_7', b'DISK-42'),
              dict(self.PLAN, ahci='32:07.2', serial='DISK-42'))
        for old, new in (
            (b'dma-contain=ahci@a4:1d.7', b'dma-contain=ahci@a4:1d.6'),
            (b'ahci-write=SER_7', b'ahci-write=SER_7 ahci-write=OTHER'),
            (b'install-payload=0123abcd', b'install-payload=1123abcd'),
            (b'TYPETOKEN', b'cafebabe'),
            (b'set default=0', b'set default=1'),
            (b'absd-install-payload', b'absd-block'),
            (b'    boot', b'    set root=(hd1)\n    boot'),
        ):
            with self.subTest(new=new), self.assertRaises(binding.BindingError):
                check(self.NATIVE.replace(old, new, 1), self.PLAN)
        for address in ('00:20.0', 'a4:1d.8', '1:a4:1d.7'):
            with self.subTest(address=address), self.assertRaises(binding.BindingError):
                check(self.NATIVE.replace(b'a4:1d.7', address.encode()), dict(self.PLAN, ahci=address))

    def test_installed_media_binds_partition_serial_and_options(self):
        plan = dict(self.PLAN, guids={'absd': self.GUID.upper()})

        def check(cfg, spec=plan):
            return binding.validate_operator_grub(cfg, profile='installed-system', plan=spec)

        check(self.INSTALLED)
        other = 'b72e642c-e379-4265-aeca-e159828eaa25'
        check(self.INSTALLED.replace(self.GUID.encode(), other.encode()).replace(b'SER_7', b'DISK-9'),
              dict(plan, serial='DISK-9', guids={'absd': other}))
        for old, new in (
            (self.GUID.encode(), other.encode()),
            (b'ahci-write=SER_7', b'ahci-write=DISK-9'),
            (b'net-rtl8125', b'net-rtl8125 block-module'),
            (b'rtl8125@e3:00.0', b'rtl8125@e3:00.1'),
            (b'    boot', b'    module2 /boot/extra.bin absd-block\n    boot'),
            (b'/BOOT/KERNEL.ELF', b'/BOOT/OTHER.ELF'),
        ):
            with self.subTest(new=new), self.assertRaises(binding.BindingError):
                check(self.INSTALLED.replace(old, new))
        with self.assertRaises(binding.BindingError):
            check(self.INSTALLED, dict(plan, guids={'absd': '00000000-0000-0000-0000-000000000000'}))
        with self.assertRaises(binding.BindingError):
            check(self.NATIVE)
        with self.assertRaises(binding.BindingError):
            binding.validate_operator_grub(self.INSTALLED)


class OrderlyEndTests(unittest.TestCase):
    S5 = b'ACPI S5 POWEROFF pm1a=0x604 slp-typa=0 pm1b=0x0 slp-typb=0\n'
    BOOT = b'ABSD KERNEL BOOT\nACPI POWEROFF ARMED\nSSH LISTENING\n'

    def test_debug_exit_halt_and_s5_power_off(self):
        self.assertEqual(binding.orderly_end(3, b''), 'halt')
        self.assertEqual(binding.orderly_end(0, self.BOOT + self.S5), 'poweroff')
        self.assertEqual(binding.orderly_end(0, self.BOOT + self.S5.replace(b'\n', b'\r\n')), 'poweroff')

    def test_status_zero_needs_a_clean_s5_in_the_latest_boot(self):
        for status, console in (
                (0, b''),                                      # SIGTERM'd QEMU exits 0 too
                (0, self.BOOT),                                # no S5 line
                (0, self.S5 + self.BOOT),                      # S5 only before this boot
                (0, self.BOOT + self.S5 + b'ACPI S5 POWEROFF FAILED fallback=halt\n'),
                (0, self.BOOT + b'ABSD PANIC x\n' + self.S5),
                (0, self.BOOT + b'KERNEL FAULT vector=13\n' + self.S5),
                (0, self.BOOT + b'echo ACPI S5 POWEROFF pm1a=0x604 slp-typa=0 pm1b=0x0 slp-typb=0\n'),
                (0, self.BOOT + self.S5.replace(b'slp-typa=0', b'slp-typa=9')),
                (1, self.BOOT + self.S5), (7, self.BOOT + self.S5), (-15, self.BOOT + self.S5),
                (130, self.BOOT + self.S5), (None, self.BOOT + self.S5)):
            with self.subTest(status=status, console=console):
                self.assertIsNone(binding.orderly_end(status, console))


if __name__ == '__main__':
    unittest.main()
