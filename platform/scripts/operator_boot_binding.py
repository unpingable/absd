#!/usr/bin/env python3
"""Inspect the operator kernel's actual loadable program catalog and ISO files.

This checks binary structure, not compiler correctness or runtime execution.
The catalog layout is the observed x86_64 Rust EmbeddedProgram layout of the
supported kernel: two (pointer, length) pairs, name then image. Fail closed if
that layout changes. The caller separately binds clean source, builds and launch.
"""
import hashlib
import re
import struct

NAMES = ('init', 'hello-a', 'hello-b', 'exit7', 'fault', 'fpu', 'trap', 'privileged', 'heap', 'unmapped', 'overflow', 'cell', 'shared', 'readonly', 'watcher', 'piper', 'sleeper', 'shell', 'fuzz', 'multi-handle', 'stack-grow', 'stack-jump', 'orphaner', 'supervised-worker', 'recovery-worker', 'service-client', 'client-service-worker', 'alloc-probe', 'isolation', 'input-stream', 'external-workload', 'block-probe', 'external-reader', 'owner-1', 'owner-2', 'owner-3', 'owner-4', 'nic-probe', 'file-server', 'machine-probe', 'hostile-probe', 'rt-probe', 'fpu-mxcsr', 'smp-user', 'logd', 'maintenance-inspector')

RESERVED_NAME = b'reserved'
# The slots an ordinary production kernel always embeds (kernel #188 slice 4:
# the production consumers and the four demonstrations). Only the other slots
# may be reserved, so a reserved empty row can never hide a missing required
# program, bound by the caller or not.
REQUIRED_AVAILABLE = ('init', 'hello-b', 'exit7', 'trap', 'sleeper', 'shell', 'external-workload',
                      'block-probe', 'external-reader', 'owner-1', 'owner-2', 'owner-3', 'owner-4',
                      'nic-probe', 'file-server', 'machine-probe', 'smp-user', 'logd',
                      # #63 slice 1, slot 45: init's private inspector of the maintenance
                      # target. Like logd, a production kernel always embeds an image there:
                      # the supplied inspector, or the default workload image without one.
                      'maintenance-inspector')


class BindingError(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise BindingError(message)


def digest(data):
    return {'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}


def load_segments(data):
    require(len(data) >= 64 and data[:7] == b'\x7fELF\x02\x01\x01', 'ELF64 little endian required')
    require(struct.unpack_from('<HH', data, 16) == (2, 62), 'x86_64 ET_EXEC required')
    offset = struct.unpack_from('<Q', data, 32)[0]
    size, count = struct.unpack_from('<HH', data, 54)
    require(size == 56 and 0 < count <= 128 and offset + size * count <= len(data), 'ELF program headers')
    loads = []
    for i in range(count):
        kind, flags, start, address, _, length, memory, _ = struct.unpack_from('<IIQQQQQQ', data, offset + i * size)
        if kind == 1:
            require(start + length <= len(data) and length <= memory and address + memory < 2**64, 'ELF LOAD bounds')
            loads.append((start, address, length, flags))
    require(loads, 'ELF LOAD missing')
    return loads


def mapped_slice(data, loads, address, length):
    require(length > 0 and address + length < 2**64, 'empty or overflowing catalog slice')
    matches = [(off + address - va, flags) for off, va, size, flags in loads
               if va <= address and address + length <= va + size]
    require(len(matches) == 1, 'catalog slice must have one file-backed LOAD mapping')
    off, flags = matches[0]
    return data[off:off + length], off, flags


ROW_BYTES = 32


def catalog_extent(kernel):
    """(address, rows) of the kernel's own `PROGRAMS` static, from its ELF symbol table.

    The compiler emits the static's exact size, so the row count is the
    kernel's declaration of its catalog length, not an inference from the
    bytes that follow the table. A kernel without the symbol is refused:
    the table's extent cannot be established.
    """
    shoff = struct.unpack_from('<Q', kernel, 40)[0]
    shentsize, shnum, shstrndx = struct.unpack_from('<HHH', kernel, 58)
    require(shoff and shentsize == 64 and 0 < shnum <= 4096 and shoff + shentsize * shnum <= len(kernel),
            'catalog symbol absent: no section headers')
    sections = [struct.unpack_from('<IIQQQQIIQQ', kernel, shoff + i * shentsize) for i in range(shnum)]
    symtabs = [sh for sh in sections if sh[1] == 2]
    require(len(symtabs) == 1, 'catalog symbol absent: one symbol table required')
    _, _, _, _, sym_off, sym_size, link, _, _, entsize = symtabs[0]
    require(entsize == 24 and sym_off + sym_size <= len(kernel) and link < shnum, 'symbol table shape')
    str_off, str_size = sections[link][4], sections[link][5]
    require(str_off + str_size <= len(kernel), 'string table shape')
    found = []
    for at in range(sym_off, sym_off + sym_size, 24):
        name_off, info, _, _, value, size = struct.unpack_from('<IBBHQQ', kernel, at)
        if info & 0xf != 1:  # STT_OBJECT
            continue
        end = kernel.find(b'\0', str_off + name_off, str_off + str_size)
        name = kernel[str_off + name_off:end]
        if name.endswith(b'12user_program8PROGRAMS') or b'12user_program8PROGRAMS17h' in name:
            found.append((value, size))
    require(len(found) == 1, 'catalog symbol absent: exactly one user_program::PROGRAMS required')
    value, size = found[0]
    require(size % ROW_BYTES == 0 and size > 0, 'catalog symbol size is not whole rows')
    return value, size // ROW_BYTES


def verify_kernel_catalog(kernel, expected):
    """Bind named catalog slots to exact ELF bytes; require the full unique catalog.

    expected maps catalog names (init, external-workload, file-server) to bytes.
    Every catalog row is checked, including rows not selected by this boot; the
    table's extent is the kernel's own PROGRAMS symbol (`catalog_extent`).
    """
    require(expected and set(expected) <= set(NAMES), 'unknown or empty expected catalog slots')
    loads = load_segments(kernel)
    candidates = set()
    for off, va, size, _ in loads:
        at = kernel.find(b'init', off, off + size)
        while at >= 0:
            pointer = struct.pack('<QQ', va + at - off, 4)
            for table_off, table_va, table_size, _ in loads:
                pos = kernel.find(pointer, table_off, table_off + table_size)
                while pos >= 0:
                    if pos % 8 == 0 and pos + 32 * len(NAMES) <= table_off + table_size:
                        candidates.add((pos, table_va + pos - table_off))
                    pos = kernel.find(pointer, pos + 1, table_off + table_size)
            at = kernel.find(b'init', at + 1, off + size)
    found = []
    for pos, address in candidates:
        rows = []
        try:
            for index, name in enumerate(NAMES):
                np, nl, ip, il = struct.unpack_from('<QQQQ', kernel, pos + index * 32)
                actual_name, _, _ = mapped_slice(kernel, loads, np, nl)
                if actual_name == RESERVED_NAME and il == 0 and name not in REQUIRED_AVAILABLE:
                    # A slot the kernel build keeps unavailable: its ABI
                    # number is fixed, its name is "reserved" and it has no
                    # image at all. Nothing may be bound to it.
                    rows.append((name, None, {'index': index, 'name': name, 'reserved': True}))
                    continue
                require(actual_name == name.encode(), 'catalog name/order')
                image, image_off, _ = mapped_slice(kernel, loads, ip, il)
                load_segments(image)
                rows.append((name, image, {'index': index, 'name': name, 'address': ip,
                                           'file_offset': image_off, **digest(image)}))
            found.append((pos, address, rows))
        except (BindingError, struct.error):
            continue
    require(len(found) == 1, 'unique complete loadable program catalog required')
    pos, address, rows = found[0]
    # The kernel's own declaration of the table: the PROGRAMS symbol must
    # be this table and have exactly the known number of rows, so a longer
    # catalog is refused by its declared length, never truncated to the
    # names this binder knows.
    symbol_address, symbol_rows = catalog_extent(kernel)
    require(symbol_address == address, 'catalog table is not the PROGRAMS symbol')
    require(symbol_rows == len(NAMES), f'catalog declares {symbol_rows} rows, this binder knows {len(NAMES)}')
    selected = []
    for name, image, receipt in rows:
        if name in expected:
            require(image is not None, 'catalog slot is reserved: ' + name)
            require(image == expected[name], 'catalog image differs: ' + name)
            selected.append(receipt)
    return {'kernel': digest(kernel), 'catalog_file_offset': pos, 'catalog_address': address,
            'catalog_entries': len(NAMES), 'selected': selected,
            'reserved': [r['index'] for _, image, r in rows if image is None],
            'limit': 'Exact loadable catalog slices; assumes trusted source/compiler/loader and separately bound launch.'}


def iso_payload(data):
    """Read the actual ISO9660/Rock Ridge critical file extents, without mounting."""
    pvd = data[16 * 2048:17 * 2048]
    require(len(pvd) == 2048 and pvd[:7] == b'\x01CD001\x01', 'ISO critical member binding failed')
    require(struct.unpack_from('<H', pvd, 128)[0] == struct.unpack_from('>H', pvd, 130)[0] == 2048, 'ISO critical member binding failed')

    def contents(record):
        require(len(record) >= 34, 'ISO critical member binding failed')
        at, length = (struct.unpack_from('<I', record, 2)[0], struct.unpack_from('<I', record, 10)[0])
        require(at == struct.unpack_from('>I', record, 6)[0] and length == struct.unpack_from('>I', record, 14)[0], 'ISO critical member binding failed')
        require(at * 2048 + length <= len(data), 'ISO critical member binding failed')
        return data[at * 2048:at * 2048 + length]

    def child(directory, wanted):
        require(len(directory) >= 34, 'ISO directory record bounds')
        require(directory[25] & 2, 'ISO critical member binding failed')
        raw, at, found = (contents(directory), 0, [])
        while at < len(raw):
            size = raw[at]
            if not size:
                at = (at // 2048 + 1) * 2048
                continue
            record = raw[at:at + size]
            require(len(record) == size and size >= 34, 'ISO critical member binding failed')
            at += size
            n = record[32]
            require(33 + n <= len(record), 'ISO name bounds')
            name = record[33:33 + n].split(b';', 1)[0].lower()
            extra = 33 + n + (n % 2 == 0)
            while extra + 4 <= len(record):
                kind, length = (record[extra:extra + 2], record[extra + 2])
                require(length >= 4 and extra + length <= len(record), 'ISO critical member binding failed')
                if kind == b'NM':
                    require(length >= 5, 'ISO Rock Ridge name bounds')
                if kind == b'NM' and record[extra + 4] == 0:
                    name = record[extra + 5:extra + length]
                extra += length
            if name == wanted:
                found.append(record)
        require(len(found) == 1, 'ISO critical directory/file missing or duplicated')
        return found[0]
    root = pvd[156:156 + pvd[156]]
    directory = child(root, b'boot')
    image = child(directory, b'absd-kernel')
    config = child(child(directory, b'grub'), b'grub.cfg')
    require(not image[25] & 2 and (not config[25] & 2), 'ISO critical member binding failed')
    kernel, boot = contents(image), contents(config)
    require(kernel and data.count(kernel) == 1, 'ISO critical member binding failed')
    return kernel, boot


def _iso_binding(data, kernel, boot):
    actual_kernel, actual_boot = iso_payload(data)
    require(actual_kernel == kernel and actual_boot == boot, 'ISO critical member binding failed')
    return {'kernel': digest(actual_kernel), 'grub_config': digest(actual_boot)}


def verify_iso(iso, kernel, grub):
    """Compare critical ISO9660/Rock Ridge file bytes, without mounting."""
    try:
        return _iso_binding(iso, kernel, grub)
    except (IndexError, struct.error) as error:
        raise BindingError('ISO critical member binding failed: ' + str(error)) from error


def validate_operator_grub(config, cpus=1):
    """Accept only the canonical operator boot command sequence.

    Standalone comments and blank lines are harmless; every other line must
    match the supported Makefile durable=0 served configuration exactly after
    surrounding whitespace is removed. No GRUB substitutions or extra commands.
    """
    require(isinstance(config, bytes), 'GRUB config must be bytes')
    try:
        text = config.decode('ascii')
    except UnicodeDecodeError as error:
        raise BindingError('GRUB config must be ASCII') from error
    require(all(ord(c) >= 32 or c in '\t\n\r' for c in text) and '\x7f' not in text,
            'GRUB config contains control characters')
    require('\r' not in text.replace('\r\n', ''), 'GRUB config contains bare carriage return')
    meaningful = [line.strip() for line in text.splitlines()
                  if line.strip() and not line.lstrip().startswith('#')]
    require(type(cpus) is int and cpus in (1, 2, 4, 6), 'unsupported operator CPU count')
    option = f' smp-operator={cpus}' if cpus > 1 else ''
    # Two canonical served lines: the operator recipe's default arms ACPI S5
    # power-off (`acpi-poweroff`, OPERATOR_OPTIONS); the halt-only line is
    # the `--no-acpi-poweroff` build and every ISO built before that default.
    for poweroff in ('', ' ' + POWEROFF_WORD):
        expected = ['insmod all_video', 'set timeout=0',
                    'menuentry "ABSD durable step" {',
                    'multiboot2 /boot/absd-kernel durable=0 net fsd served' + poweroff + option + ' nvme-write=absd',
                    'boot', '}']
        if meaningful == expected:
            return {'config': digest(config), 'commands': meaningful, 'acpi_poweroff': bool(poweroff)}
    raise BindingError('GRUB config differs from canonical operator boot commands')


POWEROFF_WORD = 'acpi-poweroff'
# Kernel src/acpi_boot.rs poweroff_if_armed: printed immediately before the
# PM1 SLP_EN writes, only on an orderly (code 0) end with S5 armed.
S5_LINE = re.compile(rb'(?m)^ACPI S5 POWEROFF pm1a=0x[0-9a-f]+ slp-typa=[0-7] pm1b=0x[0-9a-f]+ slp-typb=[0-7]\r?$')
# Any of these in the ending boot means the end was not an orderly power-off.
NOT_ORDERLY = (b'ACPI S5 POWEROFF FAILED', b'ABSD PANIC', b'KERNEL FAULT vector=')
BOOT_LINE = b'ABSD KERNEL BOOT'


def orderly_end(status, console):
    """How a served operator boot ended: 'halt' (debug-exit status 3),
    'poweroff' (status 0 and the latest boot segment of `console` holds the
    kernel's S5 line and no failure or distress marker), else None. QEMU
    also exits 0 on SIGTERM/SIGINT, so status 0 alone is never a power-off."""
    if status == 3:
        return 'halt'
    if status != 0 or BOOT_LINE not in console:
        return None
    segment = console.rsplit(BOOT_LINE, 1)[1]
    if S5_LINE.search(segment) and not any(marker in segment for marker in NOT_ORDERLY):
        return 'poweroff'
    return None
