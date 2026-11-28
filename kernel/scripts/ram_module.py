#!/usr/bin/env python3
"""Stage an ABSD disk as a RAM module with an optional, constant-cost end check.

Only the staged copy changes: ABSDLAY1's first region's reserved word at 48
is ABSDRAM1, its existing FNV checksum is refreshed, and a trailer is appended.
A source without ABSDLAY1 is copied unchanged for legacy/unverified admission.
The kernel hides that trailer from the block device. No filesystem geometry
or persistent disk format changes. This detects tail loss, not middle damage.
"""
import argparse
import os
from pathlib import Path
import hashlib
import struct


def checksum(data):
    value = 0xCBF29CE484222325
    for byte in data:
        value = ((value ^ byte) * 0x100000001B3) & ((1 << 64) - 1)
    return value


def build(source, destination):
    source, destination = Path(source), Path(destination)
    with source.open('rb') as src:
        header = bytearray(src.read(512))
        size = os.fstat(src.fileno()).st_size
        marked = header[:8] == b'ABSDLAY1'
        if marked:
            if (len(header) != 512 or struct.unpack_from('<II', header, 8) != (3, 9)
                    or struct.unpack_from('<Q', header, 504)[0] != checksum(header[:504])):
                raise ValueError('invalid v3 layout header')
            if header[48:56] != bytes(8):
                raise ValueError('layout already marked or reserved word occupied')
            if size != struct.unpack_from('<Q', header, 16)[0] * 512 or size < 512:
                raise ValueError('layout declared length differs from source length')
        # No layout declaration: preserve the old raw/unformatted module path.
        original = hashlib.sha256(header)
        if marked:
            header[48:56] = b'ABSDRAM1'
            struct.pack_into('<Q', header, 504, checksum(header[:504]))
        # Exclusive and private from creation, including interrupted output.
        fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'wb') as dest:
            dest.write(header)
            while chunk := src.read(1024 * 1024):
                original.update(chunk)
                dest.write(chunk)
            if dest.tell() != size or src.read(1):
                raise ValueError('source length changed during staging')
            if marked:
                dest.write(b'ABSDEND1' + struct.pack('<QQ', size, ~size & ((1 << 64) - 1)) + bytes(488))
            dest.flush()
            os.fsync(dest.fileno())
        return original.hexdigest()


def source_digest(module):
    """Recover the source digest for private-media payload inspection.

    Hash the logical disk with its original zero reserved word/checksum;
    never hash the trailer as disk content. Nothing is extracted or written.
    """
    with Path(module).open('rb') as src:
        header = bytearray(src.read(512))
        if (len(header) != 512 or header[:8] != b'ABSDLAY1'
                or header[48:56] != b'ABSDRAM1'
                or struct.unpack_from('<Q', header, 504)[0] != checksum(header[:504])):
            raise ValueError('invalid RAM module layout')
        size = struct.unpack_from('<Q', header, 16)[0] * 512
        if size < 512 or os.fstat(src.fileno()).st_size != size + 512:
            raise ValueError('invalid RAM module length')
        header[48:56] = bytes(8)
        struct.pack_into('<Q', header, 504, checksum(header[:504]))
        original = hashlib.sha256(header)
        remaining = size - 512
        while remaining:
            chunk = src.read(min(remaining, 1024 * 1024))
            if not chunk:
                raise ValueError('truncated RAM module')
            original.update(chunk)
            remaining -= len(chunk)
        expected = b'ABSDEND1' + struct.pack('<QQ', size, ~size & ((1 << 64) - 1)) + bytes(488)
        if src.read(513) != expected:
            raise ValueError('RAM module sentinel mismatch')
        return original.hexdigest()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('destination', type=Path)
    args = parser.parse_args()
    try:
        build(args.source, args.destination)
    except (ValueError, OSError) as error:
        parser.exit(1, f'ram-module: {error}\n')
