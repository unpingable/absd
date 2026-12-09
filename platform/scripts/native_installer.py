#!/usr/bin/env python3
"""Build native installer media (#143) with the existing #28 ESP tools.

Two kinds of artifact, one payload format (ABSDINS1, a Multiboot2 module):
- pilot (no --operator-image): the blank-disk QEMU pilot; the installed kernel
  carries the install_persist fixture and the state partition stays blank.
- served (--operator-image, Igner install plan S3/S4): the installed disk is
  the ESP with GRUB and the served kernel plus partition 2 holding a 2g
  operator image (network.conf, the operator key). The installer media boot
  inspect by default on the graphics console; the commit entry needs the
  owner's token typed at install-overwrite= (Igner has no UART).

The builder writes private regular files only. The native kernel performs target disk I/O.
"""
import argparse
import hashlib
import json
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
import install_disk as layout
import media
import media_operator

HEADER = 128
MODEL = 'QEMU HARDDISK'
EPOCH = 1793836800  # 2026-11-05 UTC, fixed for this software pilot
PAYLOAD_MODULE = 'absd-install-payload'
# IDENTIFY model: up to 40 printable ASCII bytes, no leading/trailing space
# (the kernel compares the trimmed string).
MODEL_SHAPE = re.compile(r'[!-~](?:[ -~]{0,38}[!-~])?')
# docs/hardware/IGNER-CONTAINMENT.md: Igner's SATA controller and RTL8125.
IGNER_AHCI = '05:00.1'
IGNER_RTL8125 = '01:00.0'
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


def installed_words(variant, nic=IGNER_RTL8125):
    """The installed GRUB.CFG's options before block-partition=/ahci-write=.
    The variants differ only in device words, as igner-ram-iso.py's do: the
    rehearsal boots QEMU's emulated disk and e1000 without containment."""
    if variant == 'physical':
        return SERVED_WORDS + [f'dma-contain=ahci@{IGNER_AHCI},rtl8125@{nic}', 'net-rtl8125', 'halt-on-exit']
    if variant == 'rehearsal':
        return SERVED_WORDS + ['halt-on-exit']
    raise layout.Refused('boot line variant must be physical or rehearsal')


def installer_words(variant, serial):
    """The installer line. Physical (S1): contained, exactly the AHCI target
    the kernel admits for native-install, the payload's disk, halt-on-exit.
    Rehearsal: the same without the device word, so QEMU's emulated disk is
    written uncontained (only an emulated model is ever written that way)."""
    if variant == 'physical':
        return ['native-install', f'dma-contain=ahci@{IGNER_AHCI}', f'ahci-write={serial}', 'halt-on-exit']
    if variant == 'rehearsal':
        return ['native-install', f'ahci-write={serial}', 'halt-on-exit']
    raise layout.Refused('boot line variant must be physical or rehearsal')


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


def iso(kernel, output, config, work, plan=None, payload=None):
    tree = work/'iso'
    (tree/'boot/grub').mkdir(parents=True)
    shutil.copyfile(kernel, tree/'boot/installer.elf')
    if payload is not None:
        shutil.copyfile(payload, tree/'boot/payload.bin')
    (tree/'boot/grub/grub.cfg').write_text(config)
    if plan is not None:
        (tree/'PLAN.json').write_text(json.dumps(plan, indent=2, sort_keys=True)+'\n')
    # Reuse #28's frozen-clock/EFI-free-space normalization, including its
    # deterministic FAT serial. Ordinary grub-mkrescue is not reproducible.
    media_operator.build_iso(tree, output, EPOCH,
        {"iso": {"locales": "", "efi_serial_prefix": "1430"}},
        media.sha(kernel)[:40], media.git(media.ROOT, 'rev-parse', 'HEAD').decode().strip(),
        work/'normalize')


def config(serial, crc, commit=False, plan=None):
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
    multiboot2 /boot/installer.elf native-install {select}={serial}{consent}
    module2 /boot/payload.bin {PAYLOAD_MODULE}
    boot
}}
'''


def served_config(variant, serial, plan, default=0):
    """The served installer's GRUB menu on the graphics console. Inspect is
    the default and writes nothing. The commit entry carries a placeholder
    the kernel refuses (`token-word`): the owner presses `e` and types the
    token the inspect boot printed. The rehearsal variant differs only in the
    device word. Both entries carry the payload CRC the kernel checks
    (`install-payload=`). `default` other than 0 is for the rehearsal only."""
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
echo serial={serial} model={plan['model']} sectors={plan['sectors']}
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
    runner only (never shipped; the owner types the token on Igner)."""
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


def copy_state(image, target):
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


def build(args):
    repo = pathlib.Path(args.kernel_repo).resolve()
    require_clean(media.ROOT)
    require_clean(repo)
    served = args.operator_image is not None
    if served != (args.boot_line is not None):
        raise layout.Refused('--operator-image and --boot-line go together')
    if args.model is None and args.boot_line == 'physical':
        raise layout.Refused('--boot-line physical requires --model (the preflight IDENTIFY model)')
    model = check_model(args.model or MODEL)
    out = pathlib.Path(args.out).resolve()
    out.mkdir()  # new directory, never overwrite evidence
    kernel = pathlib.Path(args.kernel).resolve()
    env = media.clean_env(EPOCH)
    profile = layout.load_profile()
    pins = media.check_pins(profile, env=env)
    checked = layout.check_kernel(kernel, args.kernel_sha256, env)
    installer_kernel = pathlib.Path(args.installer_kernel or args.kernel).resolve()
    installer_checked = layout.check_kernel(installer_kernel, args.installer_kernel_sha256 or
                                            (args.kernel_sha256 if args.installer_kernel is None else None), env)
    if not layout.SERIAL.fullmatch(args.serial) or args.sectors < layout.MIN_SECTORS:
        raise layout.Refused('invalid exact-disk plan')
    state = operator_input(args.operator_image) if served else None
    if args.boot_line == 'physical':
        check_physical_credentials(state[1], args.authorized_keys)
    identity = f'{checked["sha256"]}:{args.serial}:{args.sectors}:{EPOCH}'
    if served:
        identity += f':{model}:{state[1]["sha256"]}:{args.boot_line}'
    ids = {name: str(uuid.uuid5(uuid.NAMESPACE_URL, identity+':'+name)).upper() for name in ('disk','esp','absd')}
    volume = hashlib.sha256(identity.encode()).hexdigest()[:8].upper()
    stage = out/'stage'; stage.mkdir()
    words = installed_words(args.boot_line, args.nic) if served else ['durable=0']
    line = layout.kernel_line(words, ids['absd'], args.serial)
    grub = layout.grub_config(profile, line)
    install = json.dumps({'schema':'absd-native-install/1', 'guids':ids, 'kernel':checked,
                          'serial':args.serial, 'model':model, 'sectors':args.sectors,
                          **({'boot_line':args.boot_line, 'operator_image':state[1]} if served else {})},
                         sort_keys=True)+'\n'
    esp, files, _ = layout.build_esp(stage, profile, kernel, grub, volume[:4]+'-'+volume[4:],
                                    volume, install, EPOCH, env)
    raw = stage/'disk.img'
    with raw.open('xb') as handle: handle.truncate(args.sectors*512)
    target = layout.Target(raw, writable=True)
    try:
        layout.write_gpt(target, ids['disk'], ids['esp'], ids['absd'], env)
        layout.copy_esp(esp, target)
        if served:
            copy_state(state[0], target)
        os.fsync(target.fd)
        layout.read_back(target.fd, target.size, ids)
    finally: target.close()
    payload = pack(raw, args.serial, model, state=served)
    (out/'payload.bin').write_bytes(payload)
    crc = zlib.crc32(payload)
    plan = {'schema':'absd-native-install-plan/1', 'serial':args.serial, 'model':model, 'sectors':args.sectors,
            'logical_sector_bytes':512,
            'policy':'consent-bound-overwrite' if served else 'whole-disk-blank-only', 'guids':ids,
            'layout':{'esp_first':layout.ESP_FIRST, 'esp_sectors':layout.ESP_SECTORS,
                      'absd_first':layout.ABSD_FIRST, 'absd_sectors':layout.ABSD_SECTORS},
            'kernel':checked, 'installer_kernel':installer_checked,
            'payload_sha256':hashlib.sha256(payload).hexdigest(), 'payload_crc32':f'{crc:08x}',
            'payload_module':PAYLOAD_MODULE, 'installed_kernel_line':line,
            'esp_files':files, 'pins':pins,
            'kernel_source':media.git(repo, 'rev-parse', 'HEAD').decode().strip(),
            'platform_source':media.git(media.ROOT, 'rev-parse', 'HEAD').decode().strip()}
    if served:
        other = 'rehearsal' if args.boot_line == 'physical' else 'physical'
        plan.update({
            'boot_line':args.boot_line, 'nic':args.nic, 'operator_image':state[1],
            'other_variant_kernel_line':layout.kernel_line(installed_words(other, args.nic), ids['absd'], args.serial),
            'installer_line':' '.join(installer_words(args.boot_line, args.serial)) + f' install-payload={crc:08x}',
            'token':{'algorithm':'crc32', 'over':['ABSDTOK1', 'serial[20]', 'model[40]', 'sectors u64le',
                     f'LBA 0..{TOKEN_HEAD}', f'LBA N-{TOKEN_TAIL}..N', 'payload crc32 u32le'],
                     'computed':'by the inspect boot on the disk; recomputed before the first write'},
            'erase':[[0, layout.ABSD_END], ['N-33', 'N']],
            'limits':['Containment admits native-install only on ahci@05:00.1; the rehearsal variant installs uncontained onto QEMU\'s emulated disk',
                      'Token and CRC32 detect mistakes, not an adversary; trusted media required; Secure Boot deferred',
                      'LBA 4720640..N-34 is never written and keeps its bytes',
                      'INCOMPLETE leaves an unbootable disk; a retry needs a new inspect token']})
    else:
        plan['limits'] = ['QEMU emulated AHCI only; no physical admission', 'No SSH/network enrollment in this pilot',
                          'CRC32 is corruption detection; trusted media required; Secure Boot deferred',
                          'Interrupted/nonempty disks refuse retry; no data migration or resume']
    shutil.copyfile(kernel, out/'installed.elf')
    shutil.copyfile(installer_kernel, out/'installer.elf')
    config_text = served_config(args.boot_line, args.serial, plan) if served else config(args.serial, crc, plan=plan)
    iso(out/'installer.elf', out/'installer.iso', config_text, stage/'media', plan, out/'payload.bin')
    plan['artifacts'] = {name:media.sha(out/name) for name in ('payload.bin','installed.elf','installer.elf','installer.iso')}
    (out/'PLAN.json').write_text(json.dumps(plan, indent=2, sort_keys=True)+'\n')
    (out/'SHA256SUMS').write_text(''.join(f'{media.sha(out/name)}  {name}\n' for name in (*plan['artifacts'], 'PLAN.json')))
    shutil.rmtree(stage)  # private staging, no retained consumer
    print('INSTALLER ARTIFACT '+str(out))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel', required=True)
    p.add_argument('--kernel-sha256', required=True)
    p.add_argument('--kernel-repo', required=True)
    p.add_argument('--serial', required=True)
    p.add_argument('--sectors', type=int, default=(3 << 30)//512)
    p.add_argument('--model', help='the exact IDENTIFY model (preflight); required for --boot-line physical, '
                   'otherwise the QEMU pilot\'s')
    p.add_argument('--authorized-keys', help='physical: the operator authorized_keys the image must hold')
    p.add_argument('--operator-image', help='2g operator image for the state partition (served install)')
    p.add_argument('--boot-line', choices=('physical', 'rehearsal'),
                   help='installed GRUB.CFG and installer line variant (served install)')
    p.add_argument('--nic', default=IGNER_RTL8125, help='RTL8125 BDF on the physical installed line')
    p.add_argument('--installer-kernel', help='kernel the installer media boots (default --kernel, the served kernel)')
    p.add_argument('--installer-kernel-sha256')
    p.add_argument('--out', required=True)
    args = p.parse_args()
    try: build(args)
    except layout.Refused as error: p.exit(2, f'INSTALLER REFUSED {error}\n')

if __name__ == '__main__': main()
