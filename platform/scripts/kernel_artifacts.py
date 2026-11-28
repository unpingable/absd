#!/usr/bin/env python3
"""Consume absd-kernel-boot/1 without a source checkout or another ELF parser.

The kernel producer checks GRUB metadata when it packages the original ELF.
A portable consumer binds the full original and replays the exact permitted
GNU objcopy operation; no other modification of the boot bytes is accepted.
"""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

SCHEMA = 'absd-kernel-boot/1'


def sidecars(iso):
    return Path(str(iso) + '.kernel.debug'), Path(str(iso) + '.kernel.json')


def identity(path):
    data = Path(path).read_bytes()
    return dict(sha256=hashlib.sha256(data).hexdigest(), bytes=len(data))


def verify(boot, debug, manifest):
    boot, debug, manifest = map(Path, (boot, debug, manifest))
    for path in (boot, debug, manifest):
        if path.is_symlink() or not path.is_file():
            raise ValueError(f'kernel artifact is not a regular non-symlink file: {path}')
    if len({(path.stat().st_dev, path.stat().st_ino) for path in (boot, debug, manifest)}) != 3:
        raise ValueError('kernel artifact inode aliases')
    record = json.loads(manifest.read_text())
    if not isinstance(record, dict) or record.get('schema') != SCHEMA or record.get('transformation') != ['objcopy', '--strip-debug']:
        raise ValueError('unsupported boot-artifact record')
    full, stripped = identity(debug), identity(boot)
    if record.get('original') != full or record.get('debug') != full or record.get('boot') != stripped:
        raise ValueError('kernel original/debug/boot identity mismatch')
    with tempfile.TemporaryDirectory(prefix='absd-release-kernel-') as temp:
        expected = Path(temp) / 'boot.elf'
        subprocess.run(['objcopy', '--strip-debug', str(debug), str(expected)], check=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if expected.read_bytes() != boot.read_bytes():
            raise ValueError('boot is not exact GNU --strip-debug output')
    return record


def copy_sidecars(source_iso, destination_iso):
    """Fixed sibling names, never destinations supplied by a manifest."""
    for source, destination in zip(sidecars(source_iso), sidecars(destination_iso)):
        if source.is_symlink() or not source.is_file():
            raise ValueError(f'missing full-debug kernel artifact: {source}')
        shutil.copy2(source, destination)
