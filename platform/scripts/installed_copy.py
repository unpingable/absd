"""Offline regular-file experiment for interrupted guided disk updates.

A sector is either old or new. One FAT directory sector stays empty until
all other sectors verify. No claim about devices, torn writes or caches.
"""
import argparse
import fcntl
import hashlib
import os
from pathlib import Path
import re
import stat
import struct
import subprocess


SECTOR = 512
CHUNK = 1024 * 1024
LIMIT = 512 * CHUNK
HEADER = struct.Struct('<8sQQQQ32s32s')
EXTENT = struct.Struct('<QI')
MAGIC = b'ABSDCP01'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def regular(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
            and info.st_nlink == 1, 'need an owned standalone regular file')
    return info


def boot_directory(path, layout):
    """Only the guided FAT32 profile with a single-cluster /BOOT."""
    regular(path)
    start = layout['esp_first']
    with path.open('rb') as f:
        f.seek(start * SECTOR)
        b = f.read(SECTOR)
    require(b[82:90] == b'FAT32   ' and b[11:14] == b'\x00\x02\x01'
            and b[16] == 2 and b[510:] == b'\x55\xaa', 'unsupported ESP')
    out = subprocess.check_output(['mshowfat', '-i', f'{path}@@{start * SECTOR}', '::/BOOT'])
    entry = re.fullmatch(rb'::/BOOT <([0-9]+)>\s*', out)
    require(entry and int(entry[1]) >= 2, 'need single-cluster BOOT directory')
    reserved = int.from_bytes(b[14:16], 'little')
    fat = int.from_bytes(b[36:40], 'little')
    offset = reserved + 2 * fat + int(entry[1]) - 2
    require(reserved and fat and offset < layout['esp_sectors'], 'invalid BOOT extent')
    with path.open('rb') as f:
        f.seek((start + offset) * SECTOR)
        data = f.read(SECTOR)
    names = []
    for i in range(0, len(data), 32):
        if data[i] == 0:
            break
        if data[i] != 0xe5 and data[i+11] != 0x0f:
            names.append(data[i:i+11])
    require(names[:2] == [b'.          ', b'..         '] and b'GRUB    CFG' in names
            and b'KERNEL  ELF' in names, 'wrong BOOT directory')
    return start + offset


def record(src, candidate, output, gate, ranges):
    """Export only changed sectors and the BOOT directory, with both endpoints."""
    info = os.fstat(src.fileno())
    size = info.st_size
    require(size == regular(candidate).st_size and size % SECTOR == 0
            and 0 <= gate < size // SECTOR, 'invalid geometry')
    old, new = hashlib.sha256(), hashlib.sha256()
    records = bytearray()
    src.seek(0)
    with candidate.open('rb') as dst:
        for base in range(0, size, CHUNK):
            a, b = src.read(CHUNK), dst.read(CHUNK)
            require(len(a) == len(b) == min(CHUNK, size-base), 'short input')
            old.update(a)
            new.update(b)
            if a == b and not base <= gate * SECTOR < base + len(a):
                continue
            for i in range(0, len(a), SECTOR):
                sector = (base+i)//SECTOR
                x, y = a[i:i+SECTOR], b[i:i+SECTOR]
                if sector != gate and x == y:
                    continue
                require(any(lo <= sector < hi for lo, hi in ranges), 'change outside update area')
                records.extend(EXTENT.pack(sector, SECTOR))
                records.extend(x)
                records.extend(y)
                require(len(records) + HEADER.size <= LIMIT, 'change set too large')
    require(old.digest() != new.digest(), 'no change to publish')
    header = HEADER.pack(MAGIC, info.st_dev, info.st_ino, size, gate, old.digest(), new.digest())
    with output.open('xb', buffering=0) as f:
        os.fchmod(f.fileno(), 0o600)
        require(f.write(header) == len(header) and f.write(records) == len(records), 'short record')
        os.fsync(f.fileno())
    fd = os.open(output.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    digest = hashlib.sha256(header)
    digest.update(records)
    return digest.hexdigest()


def inspect(disk, records, size, gate, marker, before, after):
    """Reconstruct both images from the unchanged bytes and the pinned delta."""
    old, new = hashlib.sha256(), hashlib.sha256()
    original = updated = True
    fenced = False
    disk.seek(0)
    for base in range(0, size, CHUNK):
        data = disk.read(CHUNK)
        require(len(data) == min(CHUNK, size-base), 'short disk')
        x, y = bytearray(data), bytearray(data)
        for pos in range(base, base+len(data), SECTOR):
            if pos not in records:
                continue
            i = pos-base
            now = data[i:i+SECTOR]
            a, b = records[pos]
            original &= now == a
            updated &= now == b
            if pos == gate and now == marker:
                fenced = True
            else:
                require(now == a or now == b, 'unexpected sector contents')
            x[i:i+SECTOR], y[i:i+SECTOR] = a, b
        old.update(x)
        new.update(y)
    require(old.digest() == before and new.digest() == after, 'disk or update inputs changed')
    require(fenced or original or updated, 'unfenced partial update')
    return 'fenced' if fenced else 'before' if original else 'after'


def apply(path, delta, pin, action, observe=lambda event: None, *, recover_copy=False):
    require(action in ('inspect', 'finish', 'restore'), 'unknown action')
    info = regular(path)
    require(HEADER.size < regular(delta).st_size <= LIMIT, 'invalid update size')
    data = delta.read_bytes()
    require(hashlib.sha256(data).hexdigest() == pin, 'unexpected update digest')
    magic, dev, ino, size, sector, before, after = HEADER.unpack_from(data)
    require(magic == MAGIC and size == info.st_size and size % SECTOR == 0
            and before != after, 'wrong geometry or format')
    same = (dev, ino) == (info.st_dev, info.st_ino)
    require(same or recover_copy, 'wrong target')
    gate = sector * SECTOR
    # FAT end-of-directory first byte. The rest binds this outage to this update.
    marker = b'\0' + bytes.fromhex(pin) + bytes(SECTOR-33)
    records = {}
    at = HEADER.size
    while at < len(data):
        require(at + EXTENT.size + 2*SECTOR <= len(data), 'short update')
        lba, count = EXTENT.unpack_from(data, at)
        at += EXTENT.size
        pos = lba * SECTOR
        require(count == SECTOR and pos < size and pos not in records, 'invalid update sector')
        records[pos] = data[at:at+SECTOR], data[at+SECTOR:at+2*SECTOR]
        at += 2*SECTOR
    require(gate in records and all(block[0] for block in records[gate]), 'missing BOOT sector')
    with path.open('r+b', buffering=0) as disk:
        fd = disk.fileno()
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(os.path.samestat(info, os.fstat(fd)), 'changed target')
        def check():
            require(os.path.samestat(info, regular(path)) and os.fstat(fd).st_size == size,
                    'target replaced or resized')
            return inspect(disk, records, size, gate, marker, before, after)
        def put(pos, block):
            require(os.pwrite(fd, block, pos) == len(block), 'short write')
        state = check()
        # A restored file may have a different host identity. Require the
        # update-specific fence and both reconstructed full-disk digests.
        if not same:
            require(state == 'fenced', 'replacement lacks the exact recovery fence')
        if action == 'inspect':
            return state
        target = int(action == 'finish')
        end = ('before', 'after')[target]
        if state == end:
            os.fsync(fd)
            return state
        require(state != 'after', 'already published, use a fresh rollback from current data')
        if state == 'before':
            put(gate, marker)
        os.fsync(fd)
        require(os.pread(fd, SECTOR, gate) == marker, 'boot fence readback')
        observe('fenced')
        for pos, pair in records.items():
            if pos != gate and os.pread(fd, SECTOR, pos) != pair[target]:
                put(pos, pair[target])
                observe('extent')
        os.fsync(fd)
        require(check() == 'fenced' and all(os.pread(fd, SECTOR, p) == pair[target]
                for p, pair in records.items() if p != gate), 'unverified offline state')
        observe('verified')
        put(gate, records[gate][target])
        os.fsync(fd)
        require(check() == end, 'publication readback failed')
        observe('published')
        return end


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['inspect', 'finish', 'restore'])
    parser.add_argument('disk', type=Path)
    parser.add_argument('delta', type=Path)
    parser.add_argument('--sha256', required=True)
    parser.add_argument('--recover-copy', action='store_true',
                        help='allow a different file identity only for an exact fenced recovery')
    args = parser.parse_args()
    try:
        print(apply(args.disk, args.delta, args.sha256, args.action, recover_copy=args.recover_copy))
    except (ValueError, OSError) as error:
        parser.exit(1, f'offline copy stopped: {error}\n')
