#!/usr/bin/env python3
"""Pin the low-region guest children to their assembly sources.

Reassembles each fixture child at 2 MiB and compares the bytes with the
CHILD array of the program that carries it. Needs GNU as and ld.
"""
import pathlib
import re
import subprocess
import sys
import tempfile

root = pathlib.Path(__file__).resolve().parent.parent
for assembly, program in (
    ("tests/fixtures/low-region/attack.S", "user/src/bin/low_region.rs"),
    ("tests/fixtures/foreign-v3/child.S", "user/src/bin/foreign_v3.rs"),
):
    rust = (root / program).read_text()
    match = re.search(r"static CHILD: \[u8; (\d+)\] = \[(.*?)\];", rust, re.S)
    if not match:
        sys.exit(f"{program}: CHILD array not found")
    pinned = bytes(int(value, 16) for value in re.findall(r"0x([0-9a-f]{2})", match.group(2)))
    if len(pinned) != int(match.group(1)):
        sys.exit(f"{program}: CHILD length disagrees with its type")
    with tempfile.TemporaryDirectory() as scratch:
        obj = pathlib.Path(scratch) / "child.o"
        raw = pathlib.Path(scratch) / "child.bin"
        subprocess.run(["as", "--64", "-o", str(obj), str(root / assembly)], check=True)
        subprocess.run(
            ["ld", "-Ttext=0x200000", "--oformat", "binary", "-o", str(raw), str(obj)],
            check=True,
        )
        built = raw.read_bytes()
    if built != pinned:
        sys.exit(f"{program}: assembled bytes differ from the pinned CHILD array")
    print(f"LOW REGION FIXTURE OK {assembly} bytes={len(built)}")
