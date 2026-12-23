#!/usr/bin/env python3
"""Inspect the operator kernel's actual loadable program catalog and ISO files.

This checks binary structure, not compiler correctness or runtime execution.
The catalog layout is the observed x86_64 Rust EmbeddedProgram layout of the
supported kernel: two (pointer, length) pairs, name then image. Fail closed if
that layout changes. The caller separately binds clean source, builds and launch.
"""
import hashlib
import json
import re
import struct
import zlib

NAMES = ('init', 'hello-a', 'hello-b', 'exit7', 'fault', 'fpu', 'trap', 'privileged', 'heap', 'unmapped', 'overflow', 'cell', 'shared', 'readonly', 'watcher', 'piper', 'sleeper', 'shell', 'fuzz', 'multi-handle', 'stack-grow', 'stack-jump', 'orphaner', 'supervised-worker', 'recovery-worker', 'service-client', 'client-service-worker', 'alloc-probe', 'isolation', 'input-stream', 'external-workload', 'block-probe', 'external-reader', 'owner-1', 'owner-2', 'owner-3', 'owner-4', 'nic-probe', 'file-server', 'machine-probe', 'hostile-probe', 'rt-probe', 'fpu-mxcsr', 'smp-user', 'logd', 'maintenance-inspector', 'ssh-transport')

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


def iso_files(data, *paths):
    """The bytes of each named regular file (a path under the ISO root, such
    as 'boot/grub/grub.cfg'), read from the actual ISO9660/Rock Ridge
    extents without mounting. Each path component must name exactly one
    entry."""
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
    files = []
    for path in paths:
        record = root
        for part in path.split('/'):
            record = child(record, part.encode('ascii'))
        require(not record[25] & 2, 'ISO critical member binding failed')
        files.append(contents(record))
    return files


def iso_payload(data):
    """The kernel and grub.cfg a durable ISO carries."""
    kernel, boot = iso_files(data, 'boot/absd-kernel', 'boot/grub/grub.cfg')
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


# The kernel's durable boot line, the one definition every checker and
# fixture here uses. Kernel Makefile, durable-iso recipe:
#   multiboot2 /boot/absd-kernel durable=$(DURABLE_STEP) $(DURABLE_OPTIONS) $(BLOCK_SELECT) dev-vm
# (`dev-vm` since kernel db2bea62; inert without the hypervisor bit, kernel
# bind_plan test the_dev_vm_word_changes_nothing_without_the_hypervisor_bit).
# The words are the recipe's own, spacing included: an empty DURABLE_OPTIONS
# leaves two spaces. The ISOs operator_image.kernel_iso and maintenance-native
# build are checked against it on their own bytes (validate_durable_grub);
# check-operator-boot-line.py --kernel checks the Makefile with the
# disposable NVMe drive selected by the operator ISO recipe.
DURABLE_BLOCK_DEVICE = 'nvme'
DURABLE_BLOCK_SELECT = 'nvme-write=absd'
DURABLE_TAIL_WORD = 'dev-vm'


def durable_boot_line(step, options, block_select=DURABLE_BLOCK_SELECT):
    """The exact GRUB kernel line for the supplied disk selection.

    Operator media selects the fixture NVMe disk. Maintenance media
    passes an empty selector.
    """
    return f'multiboot2 /boot/absd-kernel durable={step} {options} {block_select} {DURABLE_TAIL_WORD}'


def operator_options(cpus=1, poweroff=None, *, legacy=False):
    """Require a power policy, or explicitly reconstruct an unmarked legacy line."""
    if legacy is True and poweroff is None:
        word = ''
    elif legacy is False and type(poweroff) is bool:
        word = ' ' + POWEROFF_WORD if poweroff else ' no-poweroff'
    else:
        raise TypeError('select poweroff=True, poweroff=False, or legacy=True')
    return 'net fsd served' + word + (f' smp-operator={cpus}' if cpus > 1 else '') + ('' if legacy else ' usb-keyboard')


def durable_grub(boot_line):
    """The whole grub.cfg `make durable-iso` writes around `boot_line`."""
    return ('insmod all_video\nset timeout=0\nmenuentry "ABSD durable step" {\n  '
            + boot_line + '\n  boot\n}\n').encode('ascii')


def grub_commands(config):
    """The meaningful GRUB lines: ASCII, no control characters; standalone
    comments and blank lines dropped, surrounding whitespace removed."""
    require(isinstance(config, bytes), 'GRUB config must be bytes')
    try:
        text = config.decode('ascii')
    except UnicodeDecodeError as error:
        raise BindingError('GRUB config must be ASCII') from error
    require(all(ord(c) >= 32 or c in '\t\n\r' for c in text) and '\x7f' not in text,
            'GRUB config contains control characters')
    require('\r' not in text.replace('\r\n', ''), 'GRUB config contains bare carriage return')
    return [line.strip() for line in text.splitlines()
            if line.strip() and not line.lstrip().startswith('#')]


def validate_durable_grub(config, step, options, batch_input=False, *,
                          block_select=DURABLE_BLOCK_SELECT, operator_module=False):
    """One ISO's own grub.cfg against the recipe (used by
    operator_image.kernel_iso and maintenance-native): exactly the kernel
    recipe's command sequence for this step, these options and this
    BLOCK_SELECT, the RAM operator module and the batch module only when
    given, nothing else."""
    expected = ['insmod all_video', 'set timeout=0', 'menuentry "ABSD durable step" {',
                durable_boot_line(step, options, block_select)]
    if operator_module:
        expected.append('module2 /boot/absd-operator.img absd-block')
    if batch_input:
        expected.append('module2 /boot/batches.bin absd-import-batches')
    expected += ['boot', '}']
    meaningful = grub_commands(config)
    require(meaningful == expected, f'durable ISO GRUB config differs from step {step} with options {options!r}')
    return {'config': digest(config), 'commands': meaningful}


DMA_BDF = r'[0-9a-fA-F]{2}:[01][0-9a-fA-F]\.[0-7]'
AHCI_SERIAL = re.compile(r'[A-Za-z0-9._-]{1,20}')
DISK_OPTIONS = ('block-partition=', 'ahci-write=', 'ahci-disk=', 'nvme-write=', 'nvme-disk=',
                'virtio-blk=', 'virtio-blk-write=')
INSTALLER_ID_FIELDS = (('kernel_source', 40), ('platform_source', 40), ('payload_sha256', 64))


def pci_bdf(value):
    require(isinstance(value, str) and re.fullmatch(DMA_BDF, value), 'expected PCI BB:DD.F')
    return value.lower()


def hex_value(value, digits):
    require(isinstance(value, str) and re.fullmatch(r'[0-9a-f]{%d}' % digits, value),
            f'expected {digits} lowercase hexadecimal digits')
    return value


def installer_identity_line(serial, model, sectors):
    require(isinstance(model, str) and re.fullmatch(r'[!-~](?:[ -~]{0,38}[!-~])?', model),
            'invalid installer disk model')
    require(type(sectors) is int and sectors > 0, 'invalid installer disk size')
    # The model is operator input and can contain GRUB metacharacters.
    label = f'serial={serial} model={model} sectors={sectors}'
    if re.fullmatch(r'[A-Za-z0-9 ._+,:/@=-]+', model):
        return f'echo {label}'
    escaped = re.sub(r'["\\$]', lambda match: '\\' + match[0], label)
    return f'echo "{escaped}"'


def _installer_entry(label, line):
    return [label, f'multiboot2 /boot/installer.elf {line}',
            'module2 /boot/payload.bin absd-install-payload', 'boot', '}']


def _native_commands(plan, mode='media', overwrite=None):
    if plan.get('schema') == 'absd-native-install-plan/2':
        require(mode == 'media' and overwrite is None and plan['policy'] == 'attended-only'
                and plan['boot_line'] == 'physical', 'invalid guided installer profile')
        crc = hex_value(plan['payload_crc32'], 8)
        commands = ['insmod all_video', 'set gfxmode=1024x768,auto', 'set gfxpayload=keep',
                    'set default=install', 'set timeout_style=menu', 'set timeout=60']
        for title, name, extra in [('Install ABSD', 'install', ''),
                                   ('Require device memory protection', 'strict', ' strict-isolation')]:
            commands.extend([
                f"menuentry '{title}' --id {name} {{",
                'set firmware_arg=', 'if [ "$grub_platform" = pc ]; then', 'set firmware_arg=install-bios', 'fi',
                'set source_arg=', 'set loader_arg=', """if regexp ',' "$root"; then""",
                'if probe --part-uuid --set=source_id ($root); then',
                'set source_arg="install-source=$source_id"', 'fi', 'fi',
                """if regexp --set=1:loader_dev '^[(]([^)]*,[^)]*)[)]' "$cmdpath"; then""",
                'if probe --part-uuid --set=loader_id ($loader_dev); then',
                'set loader_arg="loader-source=$loader_id"', 'fi', 'fi',
                f'multiboot2 /boot/installer.elf native-install dma-contain=storage halt-on-exit{extra} '
                f'install-payload={crc} install-overwrite=GUIDED $source_arg $loader_arg $firmware_arg',
                'module2 /boot/payload.bin absd-install-payload', 'boot', '}'])
        return commands
    serial = plan['serial']
    require(isinstance(serial, str) and AHCI_SERIAL.fullmatch(serial), 'invalid AHCI serial')
    identity = [f'echo {key}={hex_value(plan[key], digits)}' for key, digits in INSTALLER_ID_FIELDS]
    crc = hex_value(plan['payload_crc32'], 8)
    policy = plan.get('policy', 'whole-disk-blank-only')
    if policy == 'whole-disk-blank-only':
        require(mode in ('media', 'pilot-commit') and overwrite is None, 'wrong pilot installer menu mode')
        select = f'ahci-disk={serial}'
        title = 'INSPECT ONLY'
        if mode == 'pilot-commit':
            select = f'ahci-write={serial} install-consent={crc}'
            title = 'ERASE blank exact disk'
        if plan.get('negcap'):
            select += f' dma-experimental dma-uncontained=ahci@{pci_bdf(plan["negcap_ahci"])}'
        return ['serial --unit=0 --speed=115200', 'terminal_input serial console',
                'terminal_output serial console', 'set timeout=0', *identity,
                *_installer_entry(f"menuentry 'ABSD native installer: {title}' {{", f'native-install {select}')]

    require(policy == 'consent-bound-overwrite', 'unsupported installer policy')
    variant = plan['boot_line']
    require(variant in ('physical', 'rehearsal'), 'unsupported served installer variant')
    target = f' dma-contain=ahci@{pci_bdf(plan["ahci"])}' if variant == 'physical' else ''
    line = f'native-install{target} ahci-write={serial} halt-on-exit install-payload={crc}'
    if mode == 'rehearsal-commit':
        require(variant == 'rehearsal', 'pre-filled overwrite token requires rehearsal')
        return ['set timeout=0', *_installer_entry(
            "menuentry 'ABSD installer: INSTALL (rehearsal commit)' {",
            f'{line} install-overwrite={hex_value(overwrite, 8)}')]
    require(overwrite is None and (mode == 'media' or (mode == 'rehearsal-placeholder' and variant == 'rehearsal')),
            'wrong served installer menu mode')
    default, timeout = (0, 30) if mode == 'media' else (1, 0)
    return ['insmod all_video', 'insmod gfxterm', 'set gfxmode=1024x768,auto',
            'set gfxpayload=keep', 'terminal_output gfxterm', f'set default={default}',
            f'set timeout={timeout}', *identity, installer_identity_line(serial, plan['model'], plan['sectors']),
            *_installer_entry("menuentry 'ABSD installer: INSPECT ONLY (writes nothing)' --id inspect {", line),
            *_installer_entry("menuentry 'ABSD installer: INSTALL (erase exact disk; press e, type the token)' --id commit {",
                              f'{line} install-overwrite=TYPETOKEN')]


def _installed_commands(*, plan=None, options=(), partition=None, serial=None):
    if plan is not None:
        require(not options and partition is None and serial is None, 'choose installed plan or explicit inputs')
        if plan.get('schema') == 'absd-native-install-plan/2':
            require(plan['policy'] == 'attended-only' and plan['boot_line'] == 'physical',
                    'invalid guided installed profile')
            # The template determines whether this generation reserves a
            # probe field. The installer supplies the location on the target.
            probe = ' root-probe=--:--.-'
            if not plan.get('installed_line_template', '').endswith(probe):
                probe = ''
            return ['insmod all_video', 'set gfxmode=1024x768,auto', 'set gfxpayload=keep',
                    'set default=0', 'set timeout=5', 'function start_absd {',
                    'multiboot2 /BOOT/KERNEL.ELF durable=0 net fsd served dma-contain=storage halt-on-exit '
                    'acpi-poweroff $@ block-partition=00000000-0000-0000-0000-000000000000'
                    ' root-bind=v1.00000000-0000-0000-0000-000000000000.' + '0' * 64 + probe, 'boot', '}',
                    "menuentry 'ABSD' --id absd {", 'start_absd smp-operator=auto', '}',
                    "menuentry 'Safe mode (local login, network off)' --id absd-safe {",
                    'start_absd smp-operator=auto safe-mode', '}',
                    "menuentry 'Repair login profile (recovery password)' --id absd-rescue {",
                    'start_absd smp-operator=auto safe-mode rescue-media', '}',
                    "menuentry 'ABSD with one processor' --id absd-one {", 'start_absd', '}']
        serial, partition = plan['serial'], plan['guids']['absd']
        policy = plan.get('policy', 'whole-disk-blank-only')
        require(policy in ('consent-bound-overwrite', 'whole-disk-blank-only'), 'unsupported installer policy')
        options = ['durable=0']
        if policy == 'consent-bound-overwrite':
            options += ['net', 'fsd', 'served']
            variant = plan['boot_line']
            require(variant in ('physical', 'rehearsal'), 'unsupported served installer variant')
            if variant == 'physical':
                ahci, nic = pci_bdf(plan['ahci']), pci_bdf(plan['nic'])
                require(ahci != nic, 'AHCI and NIC must select distinct PCI functions')
                options += [f'dma-contain=ahci@{ahci},rtl8125@{nic}', 'net-rtl8125']
            options.append('halt-on-exit')
        elif plan.get('negcap'):
            options += ['dma-experimental', f'dma-uncontained=ahci@{pci_bdf(plan["negcap_ahci"])}']
    require(isinstance(serial, str) and AHCI_SERIAL.fullmatch(serial), 'invalid AHCI serial')
    require(isinstance(partition, str) and re.fullmatch(
        r'[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}', partition)
        and partition != '00000000-0000-0000-0000-000000000000', 'invalid installed partition GUID')
    for word in options:
        require(not word.startswith(DISK_OPTIONS) and word not in ('block-module', 'native-install')
                and not word.startswith(('install-overwrite=', 'install-consent=', 'install-payload=')),
                f'installed-system boot option conflicts with partition selection: {word!r}')
        require(re.fullmatch(r'[A-Za-z0-9._=-]+', word) or re.fullmatch(
            rf'dma-(?:contain|uncontained)=(?:[a-z0-9]+@{DMA_BDF})(?:,[a-z0-9]+@{DMA_BDF})*', word),
            f'invalid installed-system boot option: {word!r}')
    line = ' '.join(['multiboot2', '/BOOT/KERNEL.ELF', *options, f'block-partition={partition.lower()}',
                     f'ahci-write={serial}'])
    return ['insmod all_video', 'set gfxmode=1024x768,auto', 'set gfxpayload=keep',
            'set default=0', 'set timeout=5', "menuentry 'ABSD' --id absd {", line, 'boot', '}']


def validate_native_installer_iso(data, plan):
    """Validate the shipped ISO against an independently pinned outer plan."""
    try:
        boot, kernel, payload, embedded_plan = iso_files(
            data, 'boot/grub/grub.cfg', 'boot/installer.elf', 'boot/payload.bin', 'PLAN.json')
        planned = {key: value for key, value in plan.items() if key != 'artifacts'}
        require(embedded_plan == (json.dumps(planned, indent=2, sort_keys=True) + '\n').encode(),
                'installer ISO embedded plan differs from pinned plan')
        result = validate_operator_grub(boot, profile='native-installer', plan=plan)
        require(digest(kernel) == plan['installer_kernel'], 'installer ISO kernel differs from plan')
        require(digest(payload)['sha256'] == plan['payload_sha256']
                and f'{zlib.crc32(payload):08x}' == plan['payload_crc32'], 'installer ISO payload differs from plan')
        require(digest(data)['sha256'] == plan['artifacts']['installer.iso'], 'installer ISO digest differs from plan')
    except (IndexError, KeyError, TypeError, struct.error) as error:
        raise BindingError(f'invalid native installer ISO or plan: {error}') from error
    return result


NATIVE_PROFILES = ('native-installer', 'installed-system')


def check_native_media(media, profile, plan_path, expected_plan_sha256):
    """Offline check of an ISO or an extracted installed GRUB.CFG."""
    try:
        plan_bytes = plan_path.read_bytes()
        require(digest(plan_bytes)['sha256'] == hex_value(expected_plan_sha256, 64),
                'installer plan digest mismatch')
        plan = json.loads(plan_bytes)
        require(plan['schema'] in ('absd-native-install-plan/1', 'absd-native-install-plan/2'), 'unsupported installer plan schema')
        data = media.read_bytes()
        if profile == 'native-installer':
            return validate_native_installer_iso(data, plan)
        require(profile == 'installed-system', 'unsupported native boot profile')
        result = validate_operator_grub(data, profile=profile, plan=plan)
        inventory = 'esp_template_files' if plan['schema'].endswith('/2') else 'esp_files'
        require(result['config'] == plan[inventory]['BOOT/GRUB.CFG'], 'installed GRUB.CFG differs from plan')
        return result
    except BindingError:
        raise
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise BindingError(f'invalid native media or plan: {error}') from error


def validate_operator_grub(config, cpus=1, *, profile='vm-operator', **expectations):
    """Validate the complete menu against the explicitly selected profile.

    Native media uses structured plan inputs. An installed system can use
    those same inputs or the disk builder's independently selected options,
    partition GUID and serial. The default is the served VM operator menu.
    """
    meaningful = grub_commands(config)
    if profile in NATIVE_PROFILES:
        expected = _native_commands if profile == 'native-installer' else _installed_commands
        try:
            commands = expected(**expectations)
        except (KeyError, TypeError, AttributeError) as error:
            raise BindingError(f'invalid {profile} expectations: {error}') from error
        require(meaningful == commands, f'GRUB config differs from {profile} boot commands')
        return {'config': digest(config), 'commands': meaningful}
    require(profile == 'vm-operator' and not expectations, 'invalid VM operator GRUB profile')
    return _validate_vm_operator(config, meaningful, cpus)


def _validate_vm_operator(config, meaningful, cpus):
    require(type(cpus) is int and cpus in (1, 2, 4, 6), 'unsupported operator CPU count')
    # Preserve the original halt contract of historical unmarked ISOs.
    # New halt-only builds must explicitly suppress the kernel's S5 default.
    policies = ((operator_options(cpus, poweroff=False), False),
                (operator_options(cpus, poweroff=True), True),
                (operator_options(cpus, legacy=True), False))
    for options, poweroff in policies:
        expected = ['insmod all_video', 'set timeout=0',
                    'menuentry "ABSD durable step" {',
                    durable_boot_line(0, options),
                    'boot', '}']
        if meaningful == expected:
            return {'config': digest(config), 'commands': meaningful, 'acpi_poweroff': poweroff}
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
