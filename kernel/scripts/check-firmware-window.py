#!/usr/bin/env python3
"""Refuse a kernel ELF that loads any byte into a firmware reset-read window.

Firmware reads those pages after a warm reset before writing them, and RAM
keeps the kernel's bytes across the reset (src/firmware_window.rs). The
windows are read from src/firmware_window.rs, so this check and the kernel
agree. Every PT_LOAD [vaddr, vaddr + memsz) must miss every window.

Usage: check-firmware-window.py ELF...
       check-firmware-window.py --self-test
"""
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PT_LOAD = 1


def windows(source=ROOT / "src/firmware_window.rs"):
    text = source.read_text()
    match = re.search(r"pub const RESET_READ: \[\(u64, u64\); \d+\] = \[(.*?)\];", text, re.S)
    if not match:
        raise SystemExit("check-firmware-window: RESET_READ not found in " + str(source))
    pairs = re.findall(r"\(\s*(0x[0-9a-f_]+)\s*,\s*(0x[0-9a-f_]+)\s*\)", match[1])
    found = [(int(a.replace("_", ""), 16), int(b.replace("_", ""), 16)) for a, b in pairs]
    if not found or any(a >= b for a, b in found):
        raise SystemExit("check-firmware-window: malformed RESET_READ")
    return found


def loads(image):
    if image[:4] != b"\x7fELF" or image[4] != 2 or image[5] != 1:
        raise ValueError("not a little-endian ELF64")
    phoff = struct.unpack_from("<Q", image, 0x20)[0]
    size, count = struct.unpack_from("<HH", image, 0x36)
    for index in range(count):
        kind, _, _, vaddr, _, _, memsz, _ = struct.unpack_from("<IIQQQQQQ", image, phoff + size * index)
        if kind == PT_LOAD and memsz:
            yield vaddr, vaddr + memsz


def overlaps(image, reset_read):
    return [(seg, win) for seg in loads(image) for win in reset_read if seg[0] < win[1] and win[0] < seg[1]]


def elf(segments):
    """A minimal ELF64 with the given (vaddr, memsz) PT_LOADs."""
    header = bytearray(64)
    header[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<QHH", header, 0x20, 64, 0, 0)
    struct.pack_into("<HH", header, 0x36, 56, len(segments))
    table = b"".join(struct.pack("<IIQQQQQQ", PT_LOAD, 4, 0, v, v, 0, m, 0x1000) for v, m in segments)
    return bytes(header) + table


def self_test():
    reset_read = windows()
    assert (0x800000, 0x820000) in reset_read, reset_read
    clear = elf([(0x100000, 0x700000), (0x820000, 0x900000)])
    assert overlaps(clear, reset_read) == []
    # The R4 layouts: writable data loaded straight across the window.
    assert overlaps(elf([(0x100000, 0x52f000), (0x62f000, 0xa8c224)]), reset_read)
    # Boundaries are half-open: ending at the start or starting at the end is fine.
    assert overlaps(elf([(0x7ff000, 0x1000), (0x820000, 0x1000)]), reset_read) == []
    assert overlaps(elf([(0x7ff000, 0x1001)]), reset_read)
    assert overlaps(elf([(0x81ffff, 0x10)]), reset_read)
    # A loaded segment wholly inside the window.
    assert overlaps(elf([(0x812000, 0x100)]), reset_read)
    # A NOBITS-only tail (memsz past filesz) counts: the loader zero-fills it
    # and the kernel writes it.
    assert overlaps(elf([(0x700000, 0x200000)]), reset_read)
    print("check-firmware-window: self-test ok")


def main(argv):
    if argv == ["--self-test"]:
        self_test()
        return 0
    if not argv:
        print(__doc__, file=sys.stderr)
        return 2
    reset_read = windows()
    status = 0
    for path in argv:
        found = overlaps(Path(path).read_bytes(), reset_read)
        for (start, end), (low, high) in found:
            print(f"check-firmware-window: {path}: PT_LOAD {start:#x}..{end:#x} reaches "
                  f"firmware reset-read window {low:#x}..{high:#x}", file=sys.stderr)
            status = 1
        if not found:
            print(f"check-firmware-window: {path}: no loaded byte in a reset-read window", file=sys.stderr)
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
