#!/usr/bin/env python3
"""C kit capacity check for a diverging case whose ABSD output ends in a
native limit (c/tests/kit/absd-expected/<program>.capacity).

The case's pinned regex (<program>.re) judges the output's shape: the refusal
lines exactly, any allocation index. This judges the rest. Correctness: the
.capacity file names the workload (`workload=alloc`), whose allocation
sequence is deterministic, so replaying it to the observed refusal index
gives the refused size, live bytes, kept count and checksum the output must
show; interior-byte corruption surfaces in the checksum (alloc.c checks only
each block's first byte). Capacity: the live heap at the first refused
allocation, measured in this boot, written to MEASURED, and compared with the
anchored baseline. More than MAX_DROP_PERCENT below the baseline fails the
cell.

The baseline is anchored (C8 for alloc), never ratcheted to the latest
measurement: successive small drops must add up to a failure. Only a reviewed
change replaces it, and the file says why.

  c-kit-capacity.py check BASELINE OUTPUT MEASURED
  c-kit-capacity.py --self-test
"""
import os as _oracle_os
import sys as _oracle_sys

if not __debug__ or (not _oracle_sys.flags.ignore_environment and _oracle_os.environ.get("PYTHONOPTIMIZE")):
    raise SystemExit("c-kit-capacity: optimized Python is refused")


def _oracle_require(condition, message=None):
    """Keep verdict checks and lazy AssertionError diagnostics under optimization."""
    if not condition:
        if message is None:
            raise AssertionError("oracle check failed")
        raise AssertionError(message())

import re
import sys
import tempfile
from pathlib import Path

MAX_DROP_PERCENT = 3
LIVE = re.compile(rb"^malloc\([0-9]+\) failed at [0-9]+ live=([0-9]+)$", re.M)
ALLOC = re.compile(rb"malloc\(([0-9]+)\) failed at ([0-9]+) live=([0-9]+)\nkept=([0-9]+) sum=([0-9]+)\n")
BASELINE = re.compile(r"^baseline_live_bytes=([1-9][0-9]*)$", re.M)
WORKLOAD = re.compile(r"^workload=(\S+)$", re.M)
ALLOC_BLOCKS = 100000


def alloc_trace(last):
    """c/tests/kit/alloc.c's sequence with every malloc succeeding, one row
    per allocation index up to `last`: (index, size, live and kept before it,
    and their checksum), the figures a refusal at that index would show."""
    rng = 12345

    def draw():
        nonlocal rng
        rng = (rng * 1103515245 + 12345) & 0xffffffff
        return rng >> 8
    sizes = {}
    live = checksum = 0
    for i in range(last + 1):
        size = 1 + draw() % 4096
        if draw() % 100 == 0:
            size = 1 + draw() % (1 << 20)
        yield i, size, live, len(sizes), checksum & 0xffffffffffffffff
        sizes[i] = size
        live += size
        checksum += (i & 0xff) * size
        if draw() % 3 == 0:
            j = draw() % (i + 1)
            if j in sizes:
                gone = sizes.pop(j)
                live -= gone
                checksum -= (j & 0xff) * gone


def alloc_replay(index):
    """(refused size, live bytes, kept blocks, checksum) for a refusal at `index`."""
    for _, size, live, kept, checksum in alloc_trace(index):
        pass
    return size, live, kept, checksum


def verify_alloc(output):
    found = ALLOC.match(output)
    if not found:
        fail("alloc output does not start with its refusal and kept/sum lines")
    size, index, live, kept, checksum = (int(v) for v in found.groups())
    if not index < ALLOC_BLOCKS:
        fail(f"refusal index {index} outside the workload")
    expected = alloc_replay(index)
    if (size, live, kept, checksum) != expected:
        fail(f"alloc refused at {index} shows size/live/kept/sum {(size, live, kept, checksum)}, "
             f"the deterministic workload gives {expected}")


WORKLOADS = {"alloc": verify_alloc}


def fail(message):
    raise SystemExit(f"c-kit capacity: {message}")


def baseline(path):
    found = BASELINE.findall(Path(path).read_text())
    if len(found) != 1:
        fail(f"{path} needs exactly one baseline_live_bytes=N line")
    return int(found[0])


def measured(output):
    found = LIVE.findall(output)
    if len(found) != 1:
        fail("output lacks exactly one 'malloc(N) failed at I live=L' line")
    return int(found[0])


def judge(base, live):
    """Accept unless live is more than MAX_DROP_PERCENT below base."""
    return live * 100 >= base * (100 - MAX_DROP_PERCENT)


def workload(path):
    found = WORKLOAD.findall(Path(path).read_text())
    if len(found) != 1 or found[0] not in WORKLOADS:
        fail(f"{path} needs exactly one workload=NAME line naming one of {sorted(WORKLOADS)}")
    return WORKLOADS[found[0]]


def check(baseline_path, output_path, measured_path):
    verify = workload(baseline_path)
    base = baseline(baseline_path)
    output = Path(output_path).read_bytes()
    verify(output)
    live = measured(output)
    drop = (base - live) * 100 / base
    Path(measured_path).write_text(f"live_bytes={live}\nbaseline_live_bytes={base}\ndrop_percent={drop:.2f}\n")
    if not judge(base, live):
        fail(f"live heap at refusal {live} is {drop:.2f}% below the anchored baseline {base} "
             f"(limit {MAX_DROP_PERCENT}%); explain the drop and replace the baseline in a reviewed change")
    print(f"C KIT CAPACITY OK live={live} baseline={base} drop={drop:.2f}%")


def self_test():
    # The pinned C6 output and the C7 measurement, both reproduced by replay.
    _oracle_require(alloc_replay(21433) == (1034066, 119216169, 16097, 14614522202), lambda: "C6 pin replay")
    _oracle_require(alloc_replay(21270) == (769094, 118144166, 15973, 14532838866), lambda: "C7 replay")
    tail = b"40MiB: refused\nrealloc huge: refused, original intact\n"

    def out(index):
        size, live, kept, checksum = alloc_replay(index)
        return b"malloc(%d) failed at %d live=%d\nkept=%d sum=%d\n" % (size, index, live, kept, checksum) + tail
    # Capacity: the refusal index whose replayed live heap sits at each
    # threshold, found by search so each output is also correct.
    lives = {}
    for index, _, live, _, _ in alloc_trace(21600):
        if index >= 20000:
            lives.setdefault(live, index)
    c6 = 119216169

    def nearest(target, above):
        pick = [v for v in lives if (v >= target if above else v < target)]
        return lives[min(pick) if above else max(pick)]
    cases = [("C6 pin", 21433, True), ("C7 measurement", 21270, True),
             ("lowest within 3%", nearest(-(-c6 * 97 // 100), True), True),
             ("highest past 3%", nearest(-(-c6 * 97 // 100), False), False),
             ("well past 3%", 20000, False)]
    base_text = f"# reason\nworkload=alloc\nbaseline_live_bytes={c6}\n"
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d / "base").write_text(base_text)
        for label, index, accept in cases:
            (d / "out").write_bytes(out(index))
            try:
                check(d / "base", d / "out", d / "measured")
                got = True
            except SystemExit:
                got = False
            _oracle_require(got == accept, lambda: label)
            _oracle_require(f"live_bytes={alloc_replay(index)[1]}\n" in (d / "measured").read_text(), lambda: label)
        good = out(21270)
        refusals = [("no live line", b"kept=1 sum=1\n", base_text),
                    ("two live lines", good + good, base_text),
                    ("no baseline", good, "workload=alloc\n"),
                    ("two baselines", good, base_text + "baseline_live_bytes=1\n"),
                    ("zero baseline", good, "workload=alloc\nbaseline_live_bytes=0\n"),
                    ("no workload", good, f"baseline_live_bytes={c6}\n"),
                    ("unknown workload", good, base_text.replace("alloc", "other")),
                    # Correctness (Codex REJECT finding 7).
                    ("sum zero", good.replace(b"sum=14532838866", b"sum=0"), base_text),
                    ("kept zero", good.replace(b"kept=15973", b"kept=0"), base_text),
                    ("kept and sum zero", good.replace(b"kept=15973 sum=14532838866", b"kept=0 sum=0"), base_text),
                    ("interior corruption", good.replace(b"sum=14532838866", b"sum=14532838867"), base_text),
                    ("size mismatch", good.replace(b"malloc(769094)", b"malloc(769095)"), base_text),
                    ("live mismatch", good.replace(b"live=118144166", b"live=118144167"), base_text),
                    ("index mismatch", good.replace(b"failed at 21270", b"failed at 21271"), base_text),
                    ("index past workload", good.replace(b"failed at 21270", b"failed at 100000"), base_text)]
        for label, output, base in refusals:
            (d / "out").write_bytes(output)
            (d / "base").write_text(base)
            try:
                check(d / "base", d / "out", d / "measured")
            except SystemExit:
                continue
            raise AssertionError(label)
    print(f"C KIT CAPACITY SELF-TEST OK controls={len(cases) + len(refusals)}")


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        self_test()
    elif len(sys.argv) == 5 and sys.argv[1] == "check":
        check(*sys.argv[2:])
    else:
        fail("usage: c-kit-capacity.py check BASELINE OUTPUT MEASURED | --self-test")
