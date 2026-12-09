#!/usr/bin/env python3
"""Judge the kernel's side of one memory-object boot from its serial log.

The program's own output is compared byte for byte by the external-test
target. This checks what only the kernel can say: how each object ended,
that exactly one process took a page fault, and that nothing stopped.
"""

import re
import sys
from pathlib import Path

END = re.compile(
    r"MEM END reason=([a-z-]+) id=\d+ generation=\d+ custodian=\d+ "
    r"frames=(\d+) handles=(\d+) mappings=(\d+)"
)
WANTED = {"three-process": "unreferenced", "creator-exit": "custodian-ended"}


def main() -> None:
    if len(sys.argv) != 3 or sys.argv[1] not in WANTED:
        raise SystemExit("usage: check-memory-object-serial.py three-process|creator-exit SERIAL")
    run, text = sys.argv[1], Path(sys.argv[2]).read_text(errors="replace")
    lines = text.splitlines()
    for stop in ("ABSD PANIC", "KERNEL FAULT vector="):
        if any(stop in line for line in lines):
            raise SystemExit(f"memory-object {run}: {stop!r} in the serial log")
    ends = [END.fullmatch(line) for line in lines if line.startswith("MEM END ")]
    if len(ends) != 1 or ends[0] is None:
        raise SystemExit(f"memory-object {run}: expected exactly one well-formed MEM END line")
    if ends[0].group(1) != WANTED[run]:
        raise SystemExit(f"memory-object {run}: object ended as {ends[0].group(1)}")
    if int(ends[0].group(2)) < 4:
        raise SystemExit(f"memory-object {run}: {ends[0].group(2)} frames released, fewer than 4")
    faults = [line for line in lines if line.startswith("USER FAULT pid=")]
    if len(faults) != 1:
        raise SystemExit(f"memory-object {run}: {len(faults)} user fault records, expected 1")
    print(f"memory-object {run}: kernel records agree")


if __name__ == "__main__":
    main()
