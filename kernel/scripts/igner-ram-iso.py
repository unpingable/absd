#!/usr/bin/env python3
"""Construct and inspect private Igner RAM media. Never publishes or flashes."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

# Load the sibling explicitly: callers also use Python's isolated (-I) mode.
_module_spec = importlib.util.spec_from_file_location('ram_module', Path(__file__).with_name('ram_module.py'))
ram_module = importlib.util.module_from_spec(_module_spec)
_module_spec.loader.exec_module(ram_module)


def digest(path):
    with open(path, 'rb') as handle:
        return hashlib.file_digest(handle, 'sha256').hexdigest()


def boot_lines(nic):
    if not re.fullmatch(r'[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7]', nic):
        raise ValueError('expected one PCI bus:slot.function')
    common = 'durable=0 net fsd served block-module'
    return (f'{common} dma-contain=rtl8125@{nic} net-rtl8125 halt-on-exit',
            f'{common} halt-on-exit')


def grub_config(physical, rehearsal):
    return f'''insmod all_video
serial --unit=0 --speed=115200
terminal_input console serial
terminal_output console serial
set timeout=10
set default=0
menuentry "Igner physical RAM boot" {{
  echo "ABSD PHYSICAL ENTRY selected"
  multiboot2 /boot/absd-kernel {physical}
  module2 /boot/absd-operator.img absd-block
  boot
}}
menuentry "QEMU rehearsal" --hotkey=r {{
  echo "ABSD REHEARSAL ENTRY selected"
  multiboot2 /boot/absd-kernel {rehearsal}
  module2 /boot/absd-operator.img absd-block
  boot
}}
'''


def kernel_identity(data):
    records = re.findall(rb'ABSD KERNEL IDENTITY revision=([a-f0-9]{40}) tracked=(clean|modified|unknown)\n', data)
    if len(set(records)) != 1 or not records or records[0][1] != b'clean':
        raise ValueError('kernel must carry one clean source identity')
    return 'ABSD KERNEL IDENTITY revision=' + records[0][0].decode() + ' tracked=clean'


def check_boot_log(text, receipt):
    lines = text.splitlines()
    if 'ABSD REHEARSAL ENTRY selected' not in text or 'ABSD PHYSICAL ENTRY selected' in text:
        raise ValueError('wrong or unobserved GRUB entry')
    for marker in (receipt['kernel_identity'], 'BLOCK BACKEND ram'):
        if marker not in lines:
            raise ValueError('missing exact boot marker: ' + marker)
    if not any(line.startswith('BLOCK MODULE start=') for line in lines):
        raise ValueError('missing RAM module')
    if not any(line.startswith('sshd: host key ') and receipt['host_fingerprint'] in line.split()
               for line in lines):
        raise ValueError('host fingerprint mismatch or missing')
    if any('BLOCK BACKEND ' in line and line != 'BLOCK BACKEND ram' for line in lines):
        raise ValueError('unexpected block backend')


def private_file(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError(f'expected owned private regular file: {path}')


def private_media_reason(image):
    """Why `image` is credential-bearing private media, or None.

    Positive markers only, never permissions: a personalization receipt
    beside the image with the PRIVATE-NEVER-PUBLISH disposition, or that
    marker file in its directory.
    """
    image = Path(image)
    image.stat()
    directory = image.resolve().parent
    if (directory / 'PRIVATE-NEVER-PUBLISH').exists():
        return 'PRIVATE-NEVER-PUBLISH marker beside the image'
    try:
        receipt = json.loads((directory / 'receipt.json').read_text())
    except (OSError, ValueError):
        return None
    if isinstance(receipt, dict) and receipt.get('disposition') == 'PRIVATE-NEVER-PUBLISH':
        return 'PRIVATE-NEVER-PUBLISH personalization receipt beside the image'
    return None


def write_private(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())


def validate_image(image, receipt, platform):
    if not (platform / 'scripts/igner_image.py').is_file():
        raise ValueError('platform checkout must contain scripts/igner_image.py (--platform / IGNER_PLATFORM)')
    sys.path.insert(0, str(platform / 'scripts'))
    import igner_image
    import absd_fs
    import release
    private_file(image)
    if receipt.get('schema') != 1 or receipt.get('disposition') != 'PRIVATE-NEVER-PUBLISH':
        raise ValueError('not a private personalization receipt')
    if digest(image) != receipt['image_sha256']:
        raise ValueError('personalization image hash mismatch')
    region, selected, tree, files = igner_image.snapshot(image)
    key = tree.get(igner_image.KEY)
    if not key or key['dir'] or key['size'] != 32:
        raise ValueError('missing or malformed host seed')
    seed = absd_fs.content(region, selected, key)
    if (release.host_public_key(seed) != receipt['host_public_key'] or
            release.host_key_fingerprint(seed) != receipt['host_fingerprint']):
        raise ValueError('personalization public key mismatch')
    del files[igner_image.KEY]
    if files != receipt['non_key_files']:
        raise ValueError('personalization non-key content mismatch')
    return igner_image


def build(kernel, image, personalization, out, platform, nic):
    receipt = json.loads(personalization.read_text())
    helpers = validate_image(image, receipt, platform)
    identity = kernel_identity(kernel.read_bytes())
    physical, rehearsal = boot_lines(nic)
    with helpers.private_output(out):
        write_private(out / 'PRIVATE-NEVER-PUBLISH', b'Private host key inside ISO and staged image. Never publish or transfer under source-only authorization.\n')
        tree = out / 'tree'
        (tree / 'boot/grub').mkdir(parents=True, mode=0o700)
        fd = os.open(tree / 'boot/absd-kernel', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'wb') as dest, kernel.open('rb') as src:
            shutil.copyfileobj(src, dest, 1024 * 1024)
        config = grub_config(physical, rehearsal)
        write_private(tree / 'boot/grub/grub.cfg', config.encode())
        if ram_module.build(image, tree / 'boot/absd-operator.img') != receipt['image_sha256']:
            raise ValueError('image changed during staging')
        module_hash = digest(tree / 'boot/absd-operator.img')
        kernel_hash = digest(tree / 'boot/absd-kernel')
        if kernel_identity((tree / 'boot/absd-kernel').read_bytes()) != identity:
            raise ValueError('kernel identity changed during staging')
        iso = out / 'absd-igner-ram.iso'
        # All outputs, including a partially built ISO, are private from creation.
        old_umask = os.umask(0o077)
        try:
            with (out / 'grub-mkrescue.log').open('xb') as log:
                subprocess.run([sys.executable, '-I', str(Path(__file__).with_name('boot_iso.py')), '-o', str(iso), str(tree)], stdout=log, stderr=subprocess.STDOUT, check=True)
        finally:
            os.umask(old_umask)
        private_file(iso)
        # boot_iso.py leaves the staged full ELF untouched; the ISO carries the
        # stripped copy its bound manifest names.
        boot_record = json.loads(Path(str(iso) + '.kernel.json').read_text())['boot']
        result = dict(receipt, kernel_sha256=boot_record['sha256'],
                      kernel_original_sha256=kernel_hash,
                      kernel_debug_sha256=digest(Path(str(iso) + '.kernel.debug')),
                      kernel_boot_manifest_sha256=digest(Path(str(iso) + '.kernel.json')),
                      kernel_identity=identity,
                      module_sha256=module_hash,
                      iso_sha256=digest(iso), physical_boot_line=physical,
                      rehearsal_boot_line=rehearsal, nic=nic,
                      grub_config_sha256=hashlib.sha256(config.encode()).hexdigest(),
                      boot_claim='not yet booted',
                      rehearsal_difference='Same ISO and payload; QEMU entry removes only dma-contain=rtl8125@BDF and net-rtl8125. QEMU e1000 instead of physical RTL8125.')
        # Inspect the finished ISO before writing a success receipt.
        inspect(iso, result, out)
        write_private(out / 'iso-receipt.json', (json.dumps(result, indent=2, sort_keys=True) + '\n').encode())
        shutil.rmtree(tree)
        return result


def inspect(iso, receipt, scratch):
    private_file(iso)
    if digest(iso) != receipt['iso_sha256']:
        raise ValueError('ISO hash mismatch')
    physical, rehearsal = boot_lines(receipt['nic'])
    if (physical != receipt['physical_boot_line'] or rehearsal != receipt['rehearsal_boot_line']):
        raise ValueError('unauthorized boot-line delta')
    # The exclusively created temporary directory owns only extracted copies.
    with tempfile.TemporaryDirectory(prefix='igner-inspect-', dir=scratch) as temp:
        root = Path(temp)
        for name in ('absd-kernel', 'absd-operator.img', 'grub/grub.cfg'):
            dest = root / Path(name).name
            subprocess.run(['xorriso', '-osirrox', 'on', '-indev', str(iso), '-extract',
                            '/boot/' + name, str(dest)], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, check=True)
        if digest(root / 'absd-kernel') != receipt['kernel_sha256']:
            raise ValueError('ISO kernel payload mismatch')
        if digest(root / 'absd-operator.img') != receipt.get('module_sha256', receipt['image_sha256']):
            raise ValueError('ISO image payload mismatch')
        if 'module_sha256' in receipt and ram_module.source_digest(root / 'absd-operator.img') != receipt['image_sha256']:
            raise ValueError('ISO image payload mismatch')
        if kernel_identity((root / 'absd-kernel').read_bytes()) != receipt['kernel_identity']:
            raise ValueError('ISO kernel identity mismatch')
        config = (root / 'grub.cfg').read_bytes()
        if (config != grub_config(physical, rehearsal).encode() or
                hashlib.sha256(config).hexdigest() != receipt['grub_config_sha256']):
            raise ValueError('ISO boot configuration mismatch')
    if digest(iso) != receipt['iso_sha256']:
        raise ValueError('ISO changed during inspection')


def platform_path(value):
    if not value.strip():
        raise argparse.ArgumentTypeError('--platform / IGNER_PLATFORM must name the platform checkout')
    return Path(value)


def main():
    if len(sys.argv) == 3 and sys.argv[1] == '--refuse-private':
        # The generic Makefile module path (DURABLE_MODULE) calls this.
        try:
            reason = private_media_reason(sys.argv[2])
        except OSError as error:
            sys.exit(f'igner-ram-iso: cannot read module image: {error}')
        if reason:
            sys.exit(f'igner-ram-iso: refusing {sys.argv[2]} in the generic build path: {reason}. '
                     'Credential-bearing images go through `make igner-ram-iso` (private output directory).')
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel', type=Path, required=True)
    parser.add_argument('--image', type=Path, required=True)
    parser.add_argument('--personalization-receipt', type=Path, required=True)
    parser.add_argument('--output-dir', type=Path, required=True)
    parser.add_argument('--platform', type=platform_path, required=True)
    parser.add_argument('--nic', default='01:00.0')
    args = parser.parse_args()
    try:
        result = build(args.kernel, args.image, args.personalization_receipt, args.output_dir, args.platform, args.nic)
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        parser.exit(1, f'igner-ram-iso: {error}\n')
    print(json.dumps({k: result[k] for k in ('iso_sha256', 'kernel_identity', 'host_fingerprint')}))


if __name__ == '__main__':
    main()
