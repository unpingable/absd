#!/usr/bin/env python3
"""The FreeBSD fixture is what docs/FREEBSD.md says it is.

Checks tests/fixtures/freebsd/sha256 against its pinned hash and against the
properties that make it a FreeBSD-built static executable rather than a
relabelled one: the FreeBSD OS/ABI byte and ABI note, a non-PIE static image
linked at 2 MiB, FreeBSD's clang and LLD in .comment, and no GNU or Linux
marker anywhere in the file.
"""
import hashlib
import pathlib
import struct
import sys

PINNED = "614443dd3d4d85f1b0c4da330c72f880e948fc62fdd769c43a06b594691f6fbb"
path = pathlib.Path(__file__).resolve().parent.parent / "tests/fixtures/freebsd/sha256"
data = path.read_bytes()


def refuse(reason):
    sys.exit(f"freebsd fixture: {reason}")


if hashlib.sha256(data).hexdigest() != PINNED:
    refuse("hash differs from the pinned executable")
if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
    refuse("not a little-endian ELF64 file")
if data[7] != 9:
    refuse("OS/ABI byte is not FreeBSD")
kind, machine = struct.unpack_from("<HH", data, 16)
if kind != 2 or machine != 62:
    refuse("not a non-PIE x86-64 executable")
phoff, = struct.unpack_from("<Q", data, 32)
phentsize, phnum = struct.unpack_from("<HH", data, 54)
loads = []
note = False
for index in range(phnum):
    p_type, _flags, offset, vaddr, _paddr, filesz, _memsz, _align = struct.unpack_from(
        "<IIQQQQQQ", data, phoff + index * phentsize
    )
    if p_type in (2, 3):
        refuse("dynamic or interpreted executable")
    if p_type == 1:
        loads.append(vaddr)
    if p_type == 4 and b"FreeBSD\0" in data[offset:offset + filesz]:
        note = True
if not loads or min(loads) != 0x200000:
    refuse("not linked at 2 MiB")
if not note:
    refuse("no FreeBSD ABI note")
for marker in (b"FreeBSD clang version", b"Linker: LLD"):
    if marker not in data:
        refuse(f"missing toolchain marker {marker!r}")
for marker in (b"GCC: (", b"GNU C", b"GLIBC", b"glibc", b"Linux"):
    if marker in data:
        refuse(f"foreign toolchain or library marker {marker!r}")
print(f"FREEBSD FIXTURE OK sha256={PINNED[:16]} abi=freebsd static=2MiB toolchain=freebsd-clang-lld")
