#!/usr/bin/env python3
"""Correlate scenario 1's two reader PIDs with their AP serial evidence."""

import re
import subprocess
import sys
from pathlib import Path

READER = re.compile(rb"^RUNTIME S1 READER pid=([0-9]+)$", re.MULTILINE)
ADMITTED = re.compile(rb"^SMP OPERATOR ADMITTED cpus=([0-9]+) ", re.MULTILINE)
TOPOLOGY = re.compile(rb"^SMP OPERATOR TOPOLOGY enabled=([0-9]+) ", re.MULTILINE)
MANAGER = re.compile(
    rb"^SPAWN OK pid=([0-9]+) parent=1 program=external-workload$", re.MULTILINE
)
S5_OK = re.compile(rb"^RUNTIME S5 OK$", re.MULTILINE)


def require_evidence(serial, role, pid, cpu):
    for kind in (b"PLACE", b"TRAP"):
        pattern = (
            rb"^SMP OPERATOR "
            + kind
            + rb" cpu=([0-9]+) pid="
            + str(pid).encode()
            + rb" epoch=[0-9]+$"
        )
        evidence = list(re.finditer(pattern, serial, re.MULTILINE))
        if len(evidence) > 1:
            raise ValueError(f"{role}={pid} contradictory {kind.decode()} records")
        if len(evidence) != 1 or int(evidence[0].group(1)) != cpu:
            raise ValueError(f"{role}={pid} missing unique {kind.decode()} on cpu={cpu}")


def verify(serial, output):
    admitted = ADMITTED.findall(serial)
    if len(admitted) != 1:
        raise ValueError(f"expected one two-CPU or four-CPU admission, got {len(admitted)}")
    cpu_count = int(admitted[0])
    if cpu_count not in (2, 4):
        raise ValueError(f"unsupported admission count {cpu_count}")
    topology = TOPOLOGY.findall(serial)
    if len(topology) > 1 or (topology and int(topology[0]) != cpu_count):
        raise ValueError("topology mismatch")
    managers = [int(match) for match in MANAGER.findall(serial)]
    if len(managers) != 1:
        raise ValueError(f"expected one runtime manager, got {managers}")
    manager = managers[0]
    require_evidence(serial, "manager", manager, 0)

    readers = [int(match) for match in READER.findall(output)]
    if readers:
        if len(readers) != 2 or len(set(readers)) != 2:
            raise ValueError(f"expected two distinct readers, got {readers}")
    elif S5_OK.search(output):
        children = re.findall(
            rb"^SPAWN OK pid=([0-9]+) parent="
            + str(manager).encode()
            + rb" program=external-workload$",
            serial,
            re.MULTILINE,
        )
        if len(children) != 1:
            raise ValueError(f"expected one S5 reader, got {children}")
        readers = [int(children[0])]
    else:
        raise ValueError("expected scenario 1 or scenario 5 output")
    assignments = (
        [(1, readers[0])]
        if len(readers) == 1
        else (((1, readers[0]), (1, readers[1])) if cpu_count == 2 else zip((1, 2), readers))
    )
    for cpu, pid in assignments:
        require_evidence(serial, "reader", pid, cpu)
    reader_text = ",".join(str(reader) for reader in readers)
    print(
        f"RUNTIME PLACEMENT OK manager={manager} readers={reader_text} admitted={cpu_count}"
    )


def main(path):
    checker = Path(__file__).with_name("check-external-output.py")
    output = subprocess.run(
        [sys.executable, "-I", str(checker), "--print", path],
        check=True,
        stdout=subprocess.PIPE,
    ).stdout
    verify(Path(path).read_bytes(), output)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: check-runtime-memory-smp-placement.py SERIAL")
    try:
        main(sys.argv[1])
    except (ValueError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"RUNTIME PLACEMENT REFUSED {error}") from error
