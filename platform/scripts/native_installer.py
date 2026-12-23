#!/usr/bin/env python3
"""Build native installer media (#143) with the existing #28 ESP tools.

Physical media use ABSDINS2. The kernel discovers disks, asks for consent
and builds GPT at installation time. The exact-disk ABSDINS1 interfaces
are retained for the QEMU pilot and historical rehearsal tools.

The builder writes private regular files only. The native kernel performs target disk I/O.
"""
import argparse
import hashlib
import json
import mmap
import os
import pathlib
import shutil
import struct
import subprocess
import sys
import re
import uuid
import zlib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import absd_fs
import absd_image
import install_disk as layout
import media
import media_operator
import operator_boot_binding as ob
import release_record

HEADER = 128
MODEL = 'QEMU HARDDISK'
EPOCH = 1793836800  # 2026-11-05 UTC, fixed for this software pilot
PAYLOAD_MODULE = 'absd-install-payload'
# IDENTIFY model: up to 40 printable ASCII bytes, no leading/trailing space
# (the kernel compares the trimmed string).
MODEL_SHAPE = re.compile(r'[!-~](?:[ -~]{0,38}[!-~])?')
SERVED_WORDS = ['durable=0', 'net', 'fsd', 'served']
# Never in installer media (review L3): host keys, seeds, tokens, private keys.
PRIVATE_PATH = re.compile(r'seed|private|token|_rsa$|_ed25519$|\.key$', re.I)
# The throwaway rehearsal key and the 2g rehearsal image's local-login
# verifier (lane opus-igner-seams-20261129): never in a physical image.
REHEARSAL_KEYS = {'6bfb6d7df9c2735b109823b3549a49379eb08e6bca60cb4b9a8aaeeb7ce554bf'}
REHEARSAL_VERIFIERS = {'a2671e1336c05d34227d31b0cb87acf1919c1122eb559199a4046bc471e3597e'}
# Overwrite policy erase regions (kernel src/native_installer.rs).
TOKEN_HEAD = 2048
TOKEN_TAIL = 33


def check_model(model):
    if not MODEL_SHAPE.fullmatch(model):
        raise layout.Refused('unsupported native target identity')
    return model


def installed_words(variant):
    if variant == 'physical':
        return SERVED_WORDS + ['dma-contain=storage', 'halt-on-exit', 'acpi-poweroff', 'smp-operator=auto']
    if variant == 'rehearsal':
        return SERVED_WORDS + ['halt-on-exit']
    raise layout.Refused('boot line variant must be physical or rehearsal')


def installer_words(variant, serial=None):
    if variant == 'physical' and serial is None:
        return ['native-install', 'dma-contain=storage', 'halt-on-exit']
    if variant == 'rehearsal' and serial:
        return ['native-install', f'ahci-write={serial}', 'halt-on-exit']
    raise layout.Refused('only rehearsal media take a target serial')


def token(read, serial, model, sectors, payload):
    """Host mirror of the kernel's overwrite token (src/native_installer.rs):
    CRC32 over ABSDTOK1, serial (20, zero padded), model (40), sectors (u64
    LE), LBA 0..2048, LBA N-33..N and the payload CRC32 (u32 LE). `read(lba,
    count)` returns count sectors. Used to cross-check the inspect boot."""
    crc = zlib.crc32(b'ABSDTOK1')
    crc = zlib.crc32(serial.encode('ascii').ljust(20, b'\0'), crc)
    crc = zlib.crc32(model.encode('ascii').ljust(40, b'\0'), crc)
    crc = zlib.crc32(struct.pack('<Q', sectors), crc)
    crc = zlib.crc32(read(0, TOKEN_HEAD), crc)
    crc = zlib.crc32(read(sectors-TOKEN_TAIL, TOKEN_TAIL), crc)
    return zlib.crc32(struct.pack('<I', zlib.crc32(payload)), crc)


def image_token(image, serial, model, payload):
    size = layout.lstat_target(image).st_size
    with open(image, 'rb') as handle:
        def read(lba, count):
            return layout.pread_exact(handle.fileno(), lba*512, count*512)
        return token(read, serial, model, size//512, payload)


def pack(image, serial, model, state=False):
    if not layout.SERIAL.fullmatch(serial):
        raise layout.Refused('unsupported native target identity')
    check_model(model)
    size = layout.lstat_target(image).st_size
    header = bytearray(HEADER)
    header[:8] = b'ABSDINS1'
    struct.pack_into('<Q', header, 8, size//512)
    header[20:20+len(serial)] = serial.encode('ascii')
    header[40:40+len(model)] = model.encode('ascii')
    count = 0
    body = bytearray()
    # Never put a record across the primary commit boundary (LBA 34). The
    # state partition is described only for a served payload (S3).
    spans = [(0, 34*512), (34*512, layout.ABSD_FIRST*512)]
    if state:
        spans.append((layout.ABSD_FIRST*512, layout.ABSD_END*512))
    zero = bytes(4096)
    with open(image, 'rb') as handle:
        for start, end in [*spans, (size-33*512, size)]:
            handle.seek(start)
            for at in range(start, end, 4096):
                data = handle.read(min(4096, end-at))
                if data != zero[:len(data)]:
                    body.extend(struct.pack('<QII', at//512, len(data), 0))
                    body.extend(data)
                    count += 1
    struct.pack_into('<I', header, 16, count)
    return bytes(header + body)


def records(payload):
    at = HEADER
    count, = struct.unpack_from('<I', payload, 16)
    for _ in range(count):
        lba, length, reserved = struct.unpack_from('<QII', payload, at)
        if reserved or not 0 < length <= 4096 or length % 512 or at+16+length > len(payload):
            raise layout.Refused('invalid sparse record')
        yield lba, payload[at+16:at+16+length]
        at += 16+length
    if at != len(payload):
        raise layout.Refused('trailing payload bytes')


def require_installer_iso(data, config, kernel, payload, plan, *, mode, overwrite):
    """The installer's boot contract on the ISO's own bytes: grub.cfg is
    exactly the generated config, the installer kernel and payload are
    exactly the staged ones."""
    paths = ('boot/grub/grub.cfg', 'boot/installer.elf', 'boot/payload.bin', 'PLAN.json')
    try:
        found = ob.iso_files(data, *paths)
        ob.validate_operator_grub(found[0], profile='native-installer', plan=plan, mode=mode, overwrite=overwrite)
    except (ob.BindingError, IndexError, struct.error) as error:
        raise layout.Refused(f'installer.iso: {error}') from error
    want = [config.encode('ascii'), kernel, payload, (json.dumps(plan, indent=2, sort_keys=True)+'\n').encode()]
    for path, got, expected in zip(paths, found, want):
        if got != expected:
            raise layout.Refused(f'installer.iso {path} is not the generated one')
    if ob.digest(found[1]) != plan['installer_kernel']:
        raise layout.Refused('installer.iso kernel differs from plan')
    if ob.digest(found[2])['sha256'] != plan['payload_sha256'] or f'{zlib.crc32(found[2]):08x}' != plan['payload_crc32']:
        raise layout.Refused('installer.iso payload differs from plan')


def bind_artifacts(out, validated_iso):
    """The artifact digests PLAN.json and SHA256SUMS bind. installer.iso's
    is the validated digest iso() carries, never a fresh hash, and it is
    admitted only while the file still holds those bytes."""
    artifacts = {name:media.sha(out/name) for name in ('payload.bin','installed.elf','installer.elf')}
    if media.sha(out/'installer.iso') != validated_iso:
        raise layout.Refused('installer.iso is not the validated ISO')
    artifacts['installer.iso'] = validated_iso
    return artifacts


def publish_records(out, plan):
    """PLAN.json and SHA256SUMS, both from the recorded digests (PLAN.json's
    own from the bytes written), then a readback of every recorded file
    before the build reports success: extra evidence, not the admission."""
    plan_bytes = (json.dumps(plan, indent=2, sort_keys=True)+'\n').encode()
    (out/'PLAN.json').write_bytes(plan_bytes)
    recorded = dict(plan['artifacts'], **{'PLAN.json': hashlib.sha256(plan_bytes).hexdigest()})
    (out/'SHA256SUMS').write_text(''.join(f'{digest}  {name}\n' for name, digest in recorded.items()))
    for name, digest in recorded.items():
        if media.sha(out/name) != digest:
            raise layout.Refused(f'{name} is not the recorded {digest}')
    return recorded


def iso(kernel, output, config, work, plan, payload, *, mode='media', overwrite=None):
    """Build `output` (which must not exist), validate its own bytes and
    return their digest; PLAN.json and SHA256SUMS bind it."""
    output = pathlib.Path(output)
    if output.exists() or output.is_symlink():
        raise layout.Refused(f'{output} exists: an installer ISO is built fresh')
    tree = work/'iso'
    (tree/'boot/grub').mkdir(parents=True)
    shutil.copyfile(kernel, tree/'boot/installer.elf')
    shutil.copyfile(payload, tree/'boot/payload.bin')
    (tree/'boot/grub/grub.cfg').write_text(config)
    (tree/'PLAN.json').write_text(json.dumps(plan, indent=2, sort_keys=True)+'\n')
    # Reuse #28's frozen-clock/EFI-free-space normalization, including its
    # deterministic FAT serial. Ordinary grub-mkrescue is not reproducible.
    built = work/'installer.iso'
    media_operator.build_iso(tree, built, EPOCH,
        {"iso": {"locales": "", "efi_serial_prefix": "1430"}},
        media.sha(kernel)[:40], media.git(media.ROOT, 'rev-parse', 'HEAD').decode().strip(),
        work/'normalize')
    # Read once: these bytes are validated, hashed and written to OUT
    # (validated_artifact.admit); nothing reopens a path for the digest.
    import validated_artifact as va
    kernel_bytes = pathlib.Path(kernel).read_bytes()
    payload_bytes = pathlib.Path(payload).read_bytes()
    try:
        return va.admit(built.read_bytes(), output,
                        lambda data: require_installer_iso(data, config, kernel_bytes, payload_bytes,
                                                           plan, mode=mode, overwrite=overwrite),
                        carry_record=False)
    except va.Refused as error:
        raise layout.Refused(str(error)) from None


def config(serial, crc, commit=False, plan=None, *, negcap=False):
    extra = ''
    if negcap:
        from negcap import DISK_WORDS
        extra = ' '+DISK_WORDS
    consent = f' install-consent={crc:08x}' if commit else ''
    select = 'ahci-write' if commit else 'ahci-disk'
    identity = '' if plan is None else '\n'.join(
        'echo '+key+'='+plan[key] for key in ('kernel_source','platform_source','payload_sha256'))
    return f'''serial --unit=0 --speed=115200
terminal_input serial console
terminal_output serial console
set timeout=0
{identity}
menuentry 'ABSD native installer: {"ERASE blank exact disk" if commit else "INSPECT ONLY"}' {{
    multiboot2 /boot/installer.elf native-install {select}={serial}{consent}{extra}
    module2 /boot/payload.bin {PAYLOAD_MODULE}
    boot
}}
'''


def served_config(variant, serial, plan, default=0):
    """Only the uncontained rehearsal uses a preset target or boot token."""
    if variant == 'physical':
        if serial is not None or default:
            raise layout.Refused('physical selection is interactive')
        return guided_config(plan['payload_crc32'])
    words = ' '.join(installer_words(variant, serial)) + f" install-payload={plan['payload_crc32']}"
    identity = '\n'.join('echo '+key+'='+plan[key]
                         for key in ('kernel_source', 'platform_source', 'payload_sha256'))
    return f'''insmod all_video
insmod gfxterm
set gfxmode=1024x768,auto
set gfxpayload=keep
terminal_output gfxterm
set default={default}
set timeout={30 if default == 0 else 0}
{identity}
{ob.installer_identity_line(serial, plan['model'], plan['sectors'])}
menuentry 'ABSD installer: INSPECT ONLY (writes nothing)' --id inspect {{
    multiboot2 /boot/installer.elf {words}
    module2 /boot/payload.bin {PAYLOAD_MODULE}
    boot
}}
menuentry 'ABSD installer: INSTALL (erase exact disk; press e, type the token)' --id commit {{
    multiboot2 /boot/installer.elf {words} install-overwrite=TYPETOKEN
    module2 /boot/payload.bin {PAYLOAD_MODULE}
    boot
}}
'''


def commit_config(variant, serial, token_value, payload_crc):
    """A one-entry commit menu with the token filled in, for the rehearsal
    runner only (never shipped; physical media require interactive consent)."""
    if variant != 'rehearsal':
        raise layout.Refused('prefilled confirmation is rehearsal-only')
    words = ' '.join(installer_words(variant, serial)) + f' install-payload={payload_crc}'
    return f'''set timeout=0
menuentry 'ABSD installer: INSTALL (rehearsal commit)' {{
    multiboot2 /boot/installer.elf {words} install-overwrite={token_value:08x}
    module2 /boot/payload.bin {PAYLOAD_MODULE}
    boot
}}
'''


def require_clean(repo):
    if media.git(repo, 'status', '--porcelain', '--untracked-files=all'):
        raise layout.Refused('dirty source tree: '+str(repo))


def operator_input(path):
    """The served state partition's content: a 2g-profile operator image
    (scripts/operator_image.py) and its MANIFEST, exactly 2 GiB."""
    image = pathlib.Path(path).resolve()
    if image.is_symlink() or not image.is_file() or image.stat().st_size != layout.ABSD_SECTORS*512:
        raise layout.Refused('operator image must be a regular 2 GiB (2g profile) file')
    manifest = image.with_name('MANIFEST')
    if not manifest.is_file():
        raise layout.Refused('operator image has no MANIFEST beside it')
    text = manifest.read_text()
    files = dict(line.split(' ', 2)[2:0:-1] for line in text.splitlines() if line.startswith('file '))
    for needed in ('/etc/network.conf', '/ssh/authorized_keys', '/absd/selected'):
        if needed not in files:
            raise layout.Refused('operator image MANIFEST lacks '+needed)
    # Installer media are not secret: nothing private may ride in the image.
    private = [path for path in files if PRIVATE_PATH.search(path)]
    if private:
        raise layout.Refused('operator image MANIFEST lists private material: '+', '.join(private))
    return image, {'sha256': media.sha(image), 'manifest_sha256': media.sha(manifest),
                   'network_conf_sha256': files['/etc/network.conf'],
                   'hostname_sha256': files.get('/etc/hostname'),
                   'authorized_keys_sha256': files['/ssh/authorized_keys'],
                   'local_login_sha256': files.get('/ssh/local-login')}


def check_physical_credentials(state, keys):
    """A physical image carries the operator's key, named on the command
    line, and nothing from the rehearsal (review M3)."""
    if keys is None:
        raise layout.Refused('--boot-line physical requires --authorized-keys (the operator key the image must hold)')
    digest = media.sha(pathlib.Path(keys))
    if digest != state['authorized_keys_sha256']:
        raise layout.Refused('operator image authorized_keys is not --authorized-keys')
    if digest in REHEARSAL_KEYS:
        raise layout.Refused('operator image carries the throwaway rehearsal key')
    if state['local_login_sha256'] in REHEARSAL_VERIFIERS:
        raise layout.Refused('operator image carries the rehearsal local-login verifier: build it fresh')


def check_operator_login_shell(image, shell):
    expected = shell.read_bytes()
    if not expected:
        raise layout.Refused('empty reference login shell')
    import operator_image
    try:
        files = operator_image.tree(image)
        release = release_record.parse_selected(files[release_record.SELECTED])
        for name in ('/bin/absd-sh', '/bin/sh'):
            path = release_record.physical(name, release)
            if files.get(path) != expected:
                raise layout.Refused(f'login shell {path} missing or differs from {shell}')
    except (OSError, ValueError, KeyError, absd_fs.Refused) as error:
        raise layout.Refused(f'cannot check operator login shell: {error}') from error


def check_login_shell(fd, shell):
    """sshd starts both native interactive shell names with -l. A release
    label such as dev can also name older shells that reject this flag."""
    try:
        expected = shell.read_bytes()
        if not expected:
            raise layout.Refused('empty reference login shell')
        with mmap.mmap(fd, layout.ABSD_SECTORS*512, access=mmap.ACCESS_READ,
                       offset=layout.ABSD_FIRST*512) as data:
            regions = absd_image.parse_layout_sector(data[:512], layout.ABSD_SECTORS)
            if regions is None:
                raise layout.Refused('login shell requires an operator layout')
            span = absd_image.region_of_kind(regions, absd_image.KIND_FS)
            region = absd_fs.Region.of_bytes(data, span.first, span.sectors)
            state = absd_fs.select(region)
            if state is None:
                raise layout.Refused('login shell requires a formatted filesystem')
            tree = absd_fs.tree(region, state)
            selection = absd_fs.content(region, state, tree[release_record.SELECTED])
            release = release_record.parse_selected(selection)
            for name in ('/bin/absd-sh', '/bin/sh'):
                path = release_record.physical(name, release)
                record = tree.get(path)
                if (not record or record['dir'] or record['size'] != len(expected)
                        or absd_fs.content(region, state, record) != expected):
                    raise layout.Refused(f'login shell {path} missing or differs from {shell}')
    except (OSError, ValueError, KeyError, absd_fs.Refused) as error:
        raise layout.Refused(f'cannot check operator login shell: {error}') from error


def copy_state(image, target, shell=None):
    """The operator image's data extents into the state partition (the
    target is a fresh sparse file, so holes need no write)."""
    src = os.open(image, os.O_RDONLY | os.O_CLOEXEC)
    try:
        for lo, hi in layout.data_extents(src, 0, layout.ABSD_SECTORS*512):
            at = lo
            while at < hi:
                block = layout.pread_exact(src, at, min(layout.MIB, hi-at))
                if os.pwrite(target.fd, block, layout.ABSD_FIRST*512+at) != len(block):
                    raise OSError('short write')
                at += len(block)
    finally:
        os.close(src)
    check_login_shell(target.fd, shell or media.ROOT/'commands/absd-sh')


# Both firmware paths load this same GRUB.CFG. Keep both substitutions
# and the end of the command together in a single ESP payload record.
ZERO_GUID = str(uuid.UUID(int=0))
BIND_TEMPLATE = ' root-bind=v1.' + ZERO_GUID + '.' + '0' * 64
ROOT_TEMPLATE = 'block-partition=' + ZERO_GUID + BIND_TEMPLATE + ' root-probe=--:--.-'
PORTABLE_ROOT = ' '.join(['multiboot2', '/BOOT/KERNEL.ELF', *installed_words('physical'),
                          ROOT_TEMPLATE])


def guided_boot_plan():
    return dict(schema='absd-native-install-plan/2', boot_line='physical',
                policy='attended-only', installed_line_template=PORTABLE_ROOT)


def installed_menu(profile):
    line = PORTABLE_ROOT.replace(' smp-operator=auto ', ' $@ ')
    return profile['grub']['portable_config'].format(kernel_line=line)


def bios_loader(stage, env):
    """GRUB i386-pc disk image in the GPT BIOS Boot partition.

    Keep a template sector at LBA 34. Only its boot code is copied
    to the protective MBR, after the entire installation verifies.
    The empty drive in the prefix inherits the BIOS boot drive. GPT
    entry one is our ESP, with the same GRUB.CFG as the EFI path.
    """
    boot = bytearray(pathlib.Path('/usr/lib/grub/i386-pc/boot.img').read_bytes())
    output = stage/'core.img'
    subprocess.run([media.tool('grub-mkimage'), '-O', 'i386-pc', '-p', '(,gpt1)/BOOT',
                    '-o', str(output), 'biosdisk', 'part_gpt', 'fat', 'normal', 'configfile',
                    'multiboot2', 'all_video', 'gfxterm', 'echo', 'halt'], check=True, env=env)
    core = bytearray(output.read_bytes())
    # Check the pinned boot.img kernel-sector field and diskboot.img
    # blocklist before relocating their default LBAs 1 and 2 together.
    if (len(boot) != 512 or boot[510:] != b'\x55\xaa' or
            boot[0x66:0x68] != b'\xeb\x05' or struct.unpack_from('<QB', boot, 92) != (1, 0xff)):
        raise layout.Refused('unexpected GRUB PC boot sector')
    sectors = (len(core)+511)//512
    if (sectors < 2 or 35+sectors > layout.ESP_FIRST or
            core[488:500] != bytes(12) or struct.unpack_from('<QHH', core, 500) != (2, sectors-1, 0x820)):
        raise layout.Refused('invalid or oversized GRUB PC core')
    # As in grub-bios-setup for hard disks, enable the drive check
    # for firmware reporting a floppy drive number in DL.
    boot[0x66:0x68] = b'\x90\x90'
    struct.pack_into('<Q', boot, 92, 35)
    struct.pack_into('<Q', core, 500, 36)
    boot[440:510] = bytes(70)
    return bytes(boot + core.ljust(sectors*512, b'\0'))


def portable_payload(esp, state, bios=b'', *, observed=None):
    """ABSDINS2. Optional contiguous BIOS run, then sparse ESP and state."""
    payload = bytearray(HEADER)
    payload[:8] = b'ABSDINS2'
    marker = ROOT_TEMPLATE.encode() + b'\n'
    bindings = 0
    search = b'search --no-floppy --fs-uuid --set=root 0000-0000'
    patch = loader = None
    # Pinned FAT32 template. Both volume IDs and GRUB's embedded lookup
    # are filled together at install, never from a build identity.
    with esp.open('rb') as handle:
        for sector in (0, 6):
            handle.seek(sector * 512)
            boot = handle.read(512)
            if (boot[50:52] != b'\x06\x00' or boot[66:71] != b'\x29' + bytes(4)
                    or boot[510:] != b'\x55\xaa'):
                raise layout.Refused('invalid FAT32 serial template')
    count = 0
    for at in range(0, len(bios), 4096):
        data = bios[at:at+4096]
        payload.extend(struct.pack('<QII', 34+at//512, len(data), 0))
        payload.extend(data)
        count += 1
    for path, first, capacity in [(esp, layout.ESP_FIRST, layout.ESP_SECTORS),
                                  (state, layout.ABSD_FIRST, layout.ABSD_SECTORS)]:
        size = path.stat().st_size
        if size % 512 or size > capacity * 512:
            raise layout.Refused('invalid partition extent')
        with path.open('rb') as handle:
            for at in range(0, size, 4096):
                data = layout.pread_exact(handle.fileno(), at, min(4096, size-at))
                if first == layout.ABSD_FIRST and observed is not None:
                    observed.update(data)
                if data == bytes(len(data)):
                    continue
                if first == layout.ESP_FIRST and search in data:
                    if loader is not None or data.count(search) != 1:
                        raise layout.Refused('ambiguous loader placeholder')
                    loader = first*512 + at + data.index(search) + len(search) - 9
                if first == layout.ESP_FIRST:
                    bindings += data.count(BIND_TEMPLATE.encode())
                if first == layout.ESP_FIRST and marker in data:
                    if patch is not None or data.count(marker) != 1:
                        raise layout.Refused('ambiguous root placeholder')
                    patch = first*512 + at + data.index(marker) + len(b'block-partition=')
                payload.extend(struct.pack('<QII', first+at//512, len(data), 0))
                payload.extend(data)
                count += 1
    if patch is None or bindings != 1:
        raise layout.Refused('missing or split root placeholder')
    if loader is None:
        raise layout.Refused('missing or split loader placeholder')
    struct.pack_into('<QIQ', payload, 8, patch, count, loader)
    return bytes(payload)


def guided_config(crc):
    entries = []
    for title, entry_id, extra in (
        ('Install ABSD', 'install', ''),
        ('Require device memory protection', 'strict', ' strict-isolation'),
    ):
        entries.append(f"""menuentry '{title}' --id {entry_id} {{
    set firmware_arg=
    if [ "$grub_platform" = pc ]; then
        set firmware_arg=install-bios
    fi
    set source_arg=
    set loader_arg=
    if regexp ',' "$root"; then
        if probe --part-uuid --set=source_id ($root); then
            set source_arg="install-source=$source_id"
        fi
    fi
    if regexp --set=1:loader_dev '^[(]([^)]*,[^)]*)[)]' "$cmdpath"; then
        if probe --part-uuid --set=loader_id ($loader_dev); then
            set loader_arg="loader-source=$loader_id"
        fi
    fi
    multiboot2 /boot/installer.elf {" ".join(installer_words('physical'))}{extra} install-payload={crc} install-overwrite=GUIDED $source_arg $loader_arg $firmware_arg
    module2 /boot/payload.bin {PAYLOAD_MODULE}
    boot
}}
""")
    return '''insmod all_video
set gfxmode=1024x768,auto
set gfxpayload=keep
set default=install
set timeout_style=menu
set timeout=60
''' + ''.join(entries)


BIOS_TARGET = dict(outcome='install')

DISK_IDENTITY = {
    'blank': {'outcome': 'refuse',
              'diagnostic': 'Skipped a disk with no model or serial number.'},
    'duplicate': {'outcome': 'refuse',
                  'diagnostic': 'Skipped disks with matching serial numbers.'},
}

# Fixed-length contents of reserved files, replaced during attended setup.
SETUP_FILES = {
    '/etc/network.conf': b'# ABSD network setup v1'.ljust(65),
    '/ssh/local-login': b'# ABSD local setup v1'.ljust(87),
    '/ssh/authorized_keys': b'# No remote keys enrolled'.ljust(109),
    '/etc/hostname': b'# ABSD hostname setup v1'.ljust(64),
}


def check_setup_files(files):
    if any(files.get(path) != value for path, value in SETUP_FILES.items()):
        raise layout.Refused('local setup requires neutral network, login, SSH and hostname files')
    if any(path.startswith('/ssh/') and path not in SETUP_FILES for path in files):
        raise layout.Refused('unexpected SSH state in setup image')


def exact_payload(stage, args, ids, model, env, esp, state):
    raw = stage/'disk.img'
    with raw.open('xb') as handle: handle.truncate(args.sectors*512)
    target = layout.Target(raw, writable=True)
    try:
        layout.write_gpt(target, ids['disk'], ids['esp'], ids['absd'], env)
        layout.copy_esp(esp, target)
        if state is not None:
            copy_state(state[0], target, getattr(args, 'operator_shell', None))
        os.fsync(target.fd)
        layout.read_back(target.fd, target.size, ids)
    finally: target.close()
    return pack(raw, args.serial, model, state=state is not None)


def build(args):
    repo = pathlib.Path(args.kernel_repo).resolve()
    require_clean(media.ROOT)
    require_clean(repo)
    if getattr(args, 'local_setup', False) and args.boot_line != 'physical':
        raise layout.Refused('local setup requires physical media')
    portable = args.boot_line == 'physical'
    served = args.operator_image is not None
    negative = getattr(args, 'negcap', False)
    if portable:
        if not args.operator_image or getattr(args, 'negcap', False):
            raise layout.Refused('physical requires a served operator image')
        if any(v is not None for v in (args.serial, args.model, args.sectors)):
            raise layout.Refused('physical media discover storage at boot. Omit disk arguments')
    else:
        if args.serial is None:
            raise layout.Refused('the QEMU pilot requires an explicit serial')
        if args.sectors is None:
            args.sectors = (3 << 30)//512
        if negative and (served or args.sectors != (3 << 30)//512):
            raise layout.Refused('negcap requires the 3 GiB blank pilot')
        if not layout.SERIAL.fullmatch(args.serial) or args.sectors < layout.MIN_SECTORS:
            raise layout.Refused('invalid exact-disk plan')
        model = check_model(args.model or MODEL)
    if served != (args.boot_line is not None):
        raise layout.Refused('--operator-image and --boot-line go together')
    state = operator_input(args.operator_image) if served else None
    if served:
        shell = getattr(args, 'operator_shell', None) or media.ROOT/'commands/absd-sh'
        check_operator_login_shell(state[0], shell)
    if portable:
        image, metadata = state
        setup = getattr(args, 'local_setup', False)
        if setup:
            if args.authorized_keys:
                raise layout.Refused('local setup does not take remote keys')
            import operator_image
            files = operator_image.tree(image)
            check_setup_files(files)
            if operator_image.config_generation.SELECTOR in files:
                raise layout.Refused('local setup requires an unconfigured state')
            for path, key in zip(SETUP_FILES, ('network_conf_sha256', 'local_login_sha256', 'authorized_keys_sha256', 'hostname_sha256'), strict=True):
                if hashlib.sha256(files[path]).hexdigest() != metadata[key]:
                    raise layout.Refused('setup files disagree with MANIFEST')
        else:
            check_physical_credentials(metadata, args.authorized_keys)
    out = pathlib.Path(args.out).resolve()
    out.mkdir()  # new directory, never overwrite evidence
    kernel = pathlib.Path(args.kernel).resolve()
    env = media.clean_env(EPOCH)
    profile = layout.load_profile(bios=portable)
    pins = media.check_pins(profile, env=env)
    installer_kernel = pathlib.Path(args.installer_kernel or args.kernel).resolve()
    # Validate the private copies that feed both media paths.
    shutil.copyfile(kernel, out/'installed.elf')
    shutil.copyfile(installer_kernel, out/'installer.elf')
    kernel = out/'installed.elf'
    checked = layout.check_kernel(kernel, args.kernel_sha256, env)
    installer_kernel = out/'installer.elf'
    installer_checked = layout.check_kernel(installer_kernel, args.installer_kernel_sha256 or
                                            (args.kernel_sha256 if args.installer_kernel is None else None), env)
    stage = out/'stage'
    stage.mkdir()
    if portable:
        volume = '00000000'
        boot_plan = guided_boot_plan()
        install = {'schema': 'absd-native-install/2', 'kernel': checked, 'operator_image': metadata}
        description = json.dumps(install, sort_keys=True)+'\n'
        grub = installed_menu(profile)
    else:
        identity = f'{checked["sha256"]}:{args.serial}:{args.sectors}:{EPOCH}'
        if served:
            identity += f':{model}:{state[1]["sha256"]}:{args.boot_line}'
        ids = {name: str(uuid.uuid5(uuid.NAMESPACE_URL, identity+':'+name)).upper() for name in ('disk','esp','absd')}
        volume = hashlib.sha256(identity.encode()).hexdigest()[:8].upper()
        policy = 'consent-bound-overwrite' if served else 'whole-disk-blank-only'
        boot_plan = {'policy':policy, 'serial':args.serial, 'guids':ids}
        if served:
            boot_plan.update(boot_line=args.boot_line)
        words = installed_words(args.boot_line) if served else ['durable=0']
        if negative:
            from negcap import DISK_AHCI, DISK_WORDS
            words.extend(DISK_WORDS.split())
            boot_plan.update(negcap=True, negcap_ahci=DISK_AHCI)
        line = layout.kernel_line(words, ids['absd'], args.serial)
        grub = layout.grub_config(profile, line)
        description = json.dumps({'schema':'absd-native-install/1', 'guids':ids, 'kernel':checked,
                              'serial':args.serial, 'model':model, 'sectors':args.sectors,
                              **({'boot_line':args.boot_line, 'operator_image':state[1]} if served else {})},
                             sort_keys=True)+'\n'
    esp, files, _ = layout.build_esp(stage, profile, kernel, grub, volume[:4]+'-'+volume[4:],
                                    volume, description, EPOCH, env, boot_expectation={'plan': boot_plan})
    if files['BOOT/KERNEL.ELF'] != checked:
        raise layout.Refused('installed kernel differs from pin')
    if portable:
        # Bind the state bytes as they enter the payload, including sparse zeros.
        observed = hashlib.sha256()
        payload = portable_payload(esp, image, bios_loader(stage, env), observed=observed)
        if observed.hexdigest() != metadata['sha256']:
            raise layout.Refused('operator image changed while building')
        crc = f'{zlib.crc32(payload):08x}'
        config_text = guided_config(crc)
        plan = dict(install, schema='absd-native-install-plan/2', boot_line='physical',
                    disk_identity=DISK_IDENTITY, bios_target=BIOS_TARGET, local_setup=setup,
                    minimum_sectors=layout.MIN_SECTORS, logical_sector_bytes=512,
                    policy='attended-only', payload_module=PAYLOAD_MODULE,
                    kernel_source=media.git(repo, 'rev-parse', 'HEAD').decode().strip(),
                    platform_source=media.git(media.ROOT, 'rev-parse', 'HEAD').decode().strip(),
                    payload_crc32=crc, payload_sha256=hashlib.sha256(payload).hexdigest(),
                    layout=dict(bios_first=34, bios_end_exclusive=layout.ESP_FIRST,
                                esp_first=layout.ESP_FIRST, esp_sectors=layout.ESP_SECTORS,
                                absd_first=layout.ABSD_FIRST, absd_sectors=layout.ABSD_SECTORS),
                    erase=[[0, layout.ABSD_END], ['N-33', 'N']], pins=pins,
                    installer_kernel=installer_checked, esp_template_files=files, installed_line_template=PORTABLE_ROOT,
                    installer_line=config_text.split('/boot/installer.elf ')[1].splitlines()[0])
    else:
        payload = exact_payload(stage, args, ids, model, env, esp, state)
        crc = zlib.crc32(payload)
        plan = {**boot_plan, 'schema':'absd-native-install-plan/1', 'model':model, 'sectors':args.sectors,
                'logical_sector_bytes':512,
                'layout':{'esp_first':layout.ESP_FIRST, 'esp_sectors':layout.ESP_SECTORS,
                          'absd_first':layout.ABSD_FIRST, 'absd_sectors':layout.ABSD_SECTORS},
                'kernel':checked, 'installer_kernel':installer_checked,
                'payload_sha256':hashlib.sha256(payload).hexdigest(), 'payload_crc32':f'{crc:08x}',
                'payload_module':PAYLOAD_MODULE, 'installed_kernel_line':line,
                'esp_files':files, 'pins':pins,
                'kernel_source':media.git(repo, 'rev-parse', 'HEAD').decode().strip(),
                'platform_source':media.git(media.ROOT, 'rev-parse', 'HEAD').decode().strip()}
        if served:
            plan.update({
                'boot_line':args.boot_line, 'operator_image':state[1],
                'installer_line':' '.join(installer_words(args.boot_line, args.serial)) + f' install-payload={crc:08x}',
                'token':{'algorithm':'crc32', 'over':['ABSDTOK1', 'serial[20]', 'model[40]', 'sectors u64le',
                         f'LBA 0..{TOKEN_HEAD}', f'LBA N-{TOKEN_TAIL}..N', 'payload crc32 u32le'],
                         'computed':'by the inspect boot on the disk; recomputed before the first write'},
                'erase':[[0, layout.ABSD_END], ['N-33', 'N']],
                'limits':['Rehearsal installs uncontained onto QEMU\'s emulated disk',
                          'Token and CRC32 detect mistakes, not an adversary; trusted media required; Secure Boot deferred',
                          'LBA 4720640..N-34 is never written and keeps its bytes',
                          'INCOMPLETE leaves an unbootable disk; a retry needs a new inspect token']})
        else:
            plan['limits'] = ['QEMU emulated AHCI only; no physical admission', 'No SSH/network enrollment in this pilot',
                              'CRC32 is corruption detection; trusted media required; Secure Boot deferred',
                              'Interrupted/nonempty disks refuse retry; no data migration or resume']
        config_text = served_config(args.boot_line, args.serial, plan) if served else config(args.serial, crc, plan=plan, negcap=negative)
    (out/'payload.bin').write_bytes(payload)
    validated = iso(out/'installer.elf', out/'installer.iso', config_text, stage/'media', plan, out/'payload.bin')
    plan['artifacts'] = bind_artifacts(out, validated)
    for name, expected in [('installed.elf', checked['sha256']), ('installer.elf', installer_checked['sha256']),
                           ('payload.bin', plan['payload_sha256'])]:
        if plan['artifacts'][name] != expected:
            raise layout.Refused(f'{name} changed before publication')
    publish_records(out, plan)
    shutil.rmtree(stage)  # private staging, no retained consumer
    print('INSTALLER ARTIFACT '+str(out))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--negcap', action='store_true', help='q35 blank pilot with explicit AHCI selection')
    p.add_argument('--kernel', required=True)
    p.add_argument('--kernel-sha256', required=True)
    p.add_argument('--kernel-repo', required=True)
    p.add_argument('--serial', help='QEMU pilot only')
    p.add_argument('--sectors', type=int)
    p.add_argument('--model', help='QEMU pilot only')
    p.add_argument('--local-setup', action='store_true', help='physical: configure the network and enroll locally during installation')
    p.add_argument('--authorized-keys', help='physical: the operator authorized_keys the image must hold')
    p.add_argument('--operator-image', help='2g operator image for the state partition (served install)')
    p.add_argument('--operator-shell', type=pathlib.Path,
                   help='absd-sh from the served platform build (default: commands/absd-sh)')
    p.add_argument('--boot-line', choices=('physical', 'rehearsal'),
                   help='installed GRUB.CFG and installer line variant (served install)')
    p.add_argument('--installer-kernel', help='kernel the installer media boots (default --kernel, the served kernel)')
    p.add_argument('--installer-kernel-sha256')
    p.add_argument('--out', required=True)
    args = p.parse_args()
    if args.operator_shell and not args.operator_image:
        p.error('--operator-shell requires --operator-image')
    try: build(args)
    except layout.Refused as error: p.exit(2, f'INSTALLER REFUSED {error}\n')

if __name__ == '__main__': main()
