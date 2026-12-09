#!/usr/bin/env python3
"""Check the exact native fault records for anonymous RO/NONE protection."""

import re
import sys
from pathlib import Path

SPAWN = re.compile(r"SPAWN OK pid=(\d+) parent=(\d+) program=external-workload")
FAULT = re.compile(
    r"USER FAULT pid=[1-9][0-9]* vector=(?:0|[1-9][0-9]*) "
    r"address=0x[0-9a-f]{16} error=0x[0-9a-f]{16}"
)
ADDRESS = "0x0000008010000000"


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("usage: check-executable-memory-serial.py SERIAL")
    lines = Path(sys.argv[1]).read_text(errors="replace").splitlines()
    spawns = [SPAWN.fullmatch(line) for line in lines if line.startswith("SPAWN OK ")]
    spawns = [match for match in spawns if match is not None]
    if len(spawns) != 3:
        raise SystemExit(f"executable-memory: {len(spawns)} external spawns, expected 3")
    if len({int(spawn.group(1)) for spawn in spawns}) != 3:
        raise SystemExit("executable-memory: manager and fault probes must have distinct PIDs")
    manager = spawns[0].group(1)
    if any(spawn.group(2) != manager for spawn in spawns[1:]):
        raise SystemExit("executable-memory: a fault probe was not the manager's child")

    expected = [
        f"USER FAULT pid={spawn.group(1)} vector=14 address={ADDRESS} error=0x{error:016x}"
        for spawn, error in zip(spawns[1:], (4, 7), strict=True)
    ]
    faults = [line for line in lines if line.lstrip().startswith("USER FAULT")]
    for fault in faults:
        if FAULT.fullmatch(fault) is None:
            raise SystemExit(f"executable-memory: malformed USER FAULT record {fault!r}")
    if faults != expected:
        raise SystemExit(
            f"executable-memory: fault records differ ({len(faults)} found, "
            f"{len(expected)} expected)\nexpected:\n"
            + "\n".join(expected)
            + "\nactual:\n"
            + "\n".join(faults)
        )
    parent_exit = f"USER EXIT pid={manager} status=0"
    if parent_exit not in lines[lines.index(expected[1]) + 1 :]:
        raise SystemExit("executable-memory: the parent did not exit cleanly after both probes")
    print("executable-memory: exact NONE/RO fault records and parent survival agree")


if __name__ == "__main__":
    main()
