#!/usr/bin/env python3
"""Checks the block-probe image on the host after QEMU has exited.

The guest's own readback shares QEMU's process with the writes; this check
does not. It requires the bytes the probe wrote through `block_write_many`
(sectors 64..72), through `block_write` right after them (72..80), a
three-sector `block_write_many` at 96..99, and the device's end to be on
the image: the long-read fixture (three fixed 128-sector regions and the
last 128 sectors) where the device is long enough for it, the
single-sector tail pattern (the last four sectors) where it is not; and
the sectors around each written span to be still zero.
"""
import sys

SECTOR = 512
MULTI = 8
MULTI_BASE = 64
PARTIAL_BASE = 96
PARTIAL = 3
LONG = 128
LONG_REGION = 1024
LONG_OTHER = 1152
LONG_THIRD = 1312


def pattern(lba, index):
    return ((lba * 31 + index * 7) & 0xff) | 1


def long_pattern(lba, index):
    mask = 0xffffffffffffffff
    mixed = lba * SECTOR + index
    mixed = ((mixed ^ (mixed >> 30)) * 0xbf58476d1ce4e5b9) & mask
    mixed = ((mixed ^ (mixed >> 27)) * 0x94d049bb133111eb) & mask
    return ((mixed ^ (mixed >> 31)) & 0xff) | 1


def long_regions(sectors):
    """Where the probe writes its long-read fixture on a device this long."""
    if sectors < LONG_THIRD + 2 * LONG + 4:
        return ()
    return (LONG_REGION, LONG_OTHER, LONG_THIRD, sectors - LONG)


def long_sector(lba):
    return bytes(long_pattern(lba, offset) for offset in range(SECTOR))


def long_fixture_repeats(sectors):
    """True when some run of eight bytes occurs twice in the long-read fixture.

    The probe relies on this being false: bytes taken from another place in
    the regions then never compare equal over such a run.
    """
    data = b"".join(long_sector(lba) for base in long_regions(sectors) for lba in range(base, base + LONG))
    seen = set()
    for start in range(len(data) - 7):
        run = data[start:start + 8]
        if run in seen:
            return True
        seen.add(run)
    return False


def multi_pattern(base, index):
    return pattern(base + index // SECTOR, index % SECTOR) | 0x80


def main(path):
    with open(path, "rb") as handle:
        image = handle.read()
    if len(image) % SECTOR:
        sys.exit(f"block-probe-image-check: {path}: not whole sectors")
    sectors = len(image) // SECTOR
    failures = []

    def expect(name, lba, expected):
        actual = image[lba * SECTOR:(lba + 1) * SECTOR]
        if actual != expected:
            failures.append(f"{name}: sector {lba} differs")

    for span, base in (("block_write_many", MULTI_BASE), ("block_write", MULTI_BASE + MULTI)):
        for index in range(MULTI):
            expected = bytes(multi_pattern(base, index * SECTOR + offset) for offset in range(SECTOR))
            expect(span, base + index, expected)
    for index in range(PARTIAL):
        expected = bytes(multi_pattern(PARTIAL_BASE, index * SECTOR + offset) for offset in range(SECTOR))
        expect("partial block_write_many", PARTIAL_BASE + index, expected)
    for lba in (MULTI_BASE - 1, MULTI_BASE + 2 * MULTI, PARTIAL_BASE - 1, PARTIAL_BASE + PARTIAL):
        expect("untouched", lba, bytes(SECTOR))
    regions = long_regions(sectors)
    if regions:
        # The long reads' patterned regions; the last one replaced the tail.
        for base in regions:
            for lba in range(base, base + LONG):
                expect("long read fixture", lba, long_sector(lba))
        for lba in (LONG_REGION - 1, LONG_OTHER + LONG, LONG_THIRD - 1, LONG_THIRD + LONG, sectors - LONG - 1):
            expect("untouched", lba, bytes(SECTOR))
        if long_fixture_repeats(sectors):
            failures.append("long read fixture: a run of eight bytes repeats")
    else:
        for lba in range(sectors - 4, sectors):
            expect("tail", lba, bytes(pattern(lba, offset) for offset in range(SECTOR)))
        expect("untouched", sectors - 5, bytes(SECTOR))
    if failures:
        sys.exit("block-probe-image-check: " + "; ".join(failures))
    print(f"block-probe-image-check: multi-sector and single-sector spans present on {path}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: block-probe-image-check.py IMAGE")
    main(sys.argv[1])
