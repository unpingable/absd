#!/usr/bin/env python3
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
MARKER = re.compile(r"FOREIGN BOUND CHILD pid=([0-9]+) incarnation=([0-9]+)")
CHUNK = re.compile(r"EXTERNAL OUTPUT CHUNK offset=([0-9a-f]{16}) data=([0-9a-f]*)")


def frame(workload, records=""):
    payload = workload.encode()
    digest = 0x811C9DC5
    for byte in payload:
        digest = ((digest ^ byte) * 0x01000193) & 0xFFFFFFFF
    lines = ["EXTERNAL OUTPUT BEGIN encoding=hex"]
    for offset in range(0, len(payload), 19):
        if offset == 19 and records:
            lines.extend(records.splitlines())
        chunk = payload[offset : offset + 19]
        lines.append(f"EXTERNAL OUTPUT CHUNK offset={offset:016x} data={chunk.hex()}")
    lines.append(f"EXTERNAL OUTPUT END bytes={len(payload)} digest={digest:08x}")
    return "\n".join(lines) + "\n"


def spawn_source_guard():
    source = (ROOT / "user/src/bin/foreign_bound.rs").read_text()
    assert "SpawnHandleCopy::console(start.console.raw(), RIGHT_WRITE)" in source
    assert "SPAWN_CONSOLE" not in source


def decoded_workload(lines):
    output = bytearray()
    for line in lines:
        match = CHUNK.fullmatch(line)
        if match is None:
            continue
        assert int(match.group(1), 16) == len(output), "non-contiguous workload output"
        output.extend(bytes.fromhex(match.group(2)))
    return output.decode("ascii")


def check(text):
    lines = text.splitlines()
    workload = decoded_workload(lines)
    markers = list(MARKER.finditer(workload))
    assert len(markers) == 1, "expected one descendant identity marker"
    pid, incarnation = (int(value) for value in markers[0].groups())
    foreign = f"FOREIGN END pid={pid} incarnation={incarnation} cause=supervisor-lost"
    assert lines.count(foreign) == 1, "expected one exact supervisor-lost record"
    assert sum("cause=supervisor-lost" in line for line in lines) == 1, "unexpected loss record"
    subtree = re.compile(
        rf"BOUND END CAUSE pid={pid} incarnation={incarnation} "
        r"cause=subtree origin=[0-9]+ origin_incarnation=[0-9]+"
    )
    assert sum(subtree.fullmatch(line) is not None for line in lines) == 1, "missing subtree cause"
    terminal = f"BOUND END TERMINAL pid={pid} outcome=killed"
    assert lines.count(terminal) == 1, "expected one exact terminal record"
    assert workload.splitlines().count("FOREIGN BOUND NATIVE OK") == 1, "outer fixture did not finish"
    return pid, incarnation


def self_test():
    workload = "FOREIGN BOUND CHILD pid=7 incarnation=11\nFOREIGN BOUND NATIVE OK\n"
    records = (
        "FOREIGN END pid=7 incarnation=11 cause=supervisor-lost\n"
        "BOUND END CAUSE pid=7 incarnation=11 cause=subtree origin=6 origin_incarnation=10\n"
        "BOUND END TERMINAL pid=7 outcome=killed\n"
    )
    valid = frame(workload, records)
    assert check(valid) == (7, 11)
    invalid = [
        valid.replace("FOREIGN END", "FOREIGN END pid=8 incarnation=11", 1),
        valid.replace("FOREIGN END pid=7 incarnation=11 cause=supervisor-lost\n", ""),
        valid.replace(
            "FOREIGN END pid=7 incarnation=11 cause=supervisor-lost\n",
            "FOREIGN END pid=7 incarnation=11 cause=supervisor-lost\n"
            "FOREIGN END pid=7 incarnation=11 cause=supervisor-lost\n",
        ),
        valid.replace("pid=7 incarnation=11 cause=subtree", "pid=8 incarnation=11 cause=subtree"),
        valid.replace("BOUND END TERMINAL pid=7 outcome=killed\n", ""),
        frame(workload + "FOREIGN BOUND CHILD pid=8 incarnation=12\n", records),
        records + workload,
    ]
    for text in invalid:
        try:
            check(text)
        except AssertionError:
            pass
        else:
            raise AssertionError("invalid serial log accepted")
    spawn_source_guard()
    print("FOREIGN BOUND SERIAL SELF TEST OK framed=1 refused=7 spawn-console=handle-record")


def main():
    if len(sys.argv) == 2 and sys.argv[1] == "--self-test":
        self_test()
        return
    if len(sys.argv) != 2:
        raise SystemExit("usage: check-foreign-bound-serial.py SERIAL_LOG | --self-test")
    pid, incarnation = check(pathlib.Path(sys.argv[1]).read_text())
    print(
        f"FOREIGN BOUND SERIAL OK pid={pid} incarnation={incarnation} "
        "foreign=1 subtree=1 terminal=1"
    )


if __name__ == "__main__":
    main()
