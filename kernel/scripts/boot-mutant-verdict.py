#!/usr/bin/env python3
"""Judge one `make mutants` boot: the mutant must be rejected by the suite check its cfg disables.

The old target counted any boot that did not end in status 3 + ABSD BOOT OK as a kill, so a crash, a hang or an
unrelated failure passed. Each mutant now needs its pinned rejection: QEMU status, exact serial lines that must
appear, and lines that must not. Pins come from the observation run at 8e3e1d69 on a test host (steward outbox
20261121T0001; evidence archived-runs/diag-231-20261116/mutant-kill/boot-observe/):

  no_rights_check  (src/handle.rs:167, Handle::require skips rights)   init: FAILED at readonly outcome
  free_any_owner   (src/memory.rs:630, frame free skips the owner)     FRAME OWNER CHECK FAILED, before the suite
  ignore_writable  (src/arch/x86_64/user_memory.rs:22, writable bit)   init: FAILED at hello-a outcome

Verdicts: KILLED (pinned rejection), SURVIVED (status 3 + ABSD BOOT OK), WRONG (rejected another way: other
status, another failing init check, a kernel panic/fault), INVALID (no evidence: empty log, INIT PROFILE
REFUSED, or the 124 of a timeout/hang).

Usage: boot-mutant-verdict.py MUTANT QEMU_STATUS SERIAL_LOG   (exit 0 only for KILLED)
"""
from pathlib import Path
import re
import sys

PINS = {
    "absd_mutant_no_rights_check": {
        "status": 7,
        "require": ["init: FAILED at readonly outcome", "USER PROCESS SUITE FAILED"],
        "forbid": [],
    },
    "absd_mutant_free_any_owner": {
        "status": 7,
        "require": ["FRAME OWNER CHECK FAILED"],
        "forbid": ["FRAME OWNER CHECK OK"],
    },
    "absd_mutant_ignore_writable": {
        "status": 7,
        "require": ["init: FAILED at hello-a outcome", "USER PROCESS SUITE FAILED"],
        "forbid": [],
    },
}
CRASH = re.compile(r"ABSD PANIC|KERNEL FAULT|double fault|triple fault", re.I)


def judge(mutant, status, text):
    pin = PINS[mutant]
    # Match historical receipts and the current suite diagnostic for the
    # same exact failed step.
    lines = [line.removesuffix(" generation=none phase=suite")
             if line.startswith("init: FAILED at ") else line
             for line in text.splitlines()]
    if not text.strip():
        return "INVALID", "empty serial log"
    if any("INIT PROFILE REFUSED" in line for line in lines):
        return "INVALID", "INIT PROFILE REFUSED: the suite never ran (vacuous)"
    if status == 3 and "ABSD BOOT OK" in lines:
        return "SURVIVED", "status 3 and ABSD BOOT OK: the mutant escaped the boot oracle"
    if status == 124:
        return "INVALID", "QEMU timed out (status 124): a hang is not the pinned rejection"
    if status != pin["status"]:
        return "WRONG", f"QEMU status {status}, pinned {pin['status']}"
    crash = next((line for line in lines if CRASH.search(line)), None)
    if crash:
        return "WRONG", f"kernel crash outside the pinned check: {crash[:120]}"
    pinned_inits = {line for line in pin["require"] if line.startswith("init: FAILED at ")}
    other = next((line for line in lines if line.startswith("init: FAILED at ") and line not in pinned_inits), None)
    if other:
        return "WRONG", f"another suite check failed: {other}"
    missing = [line for line in pin["require"] if line not in lines]
    if missing:
        return "WRONG", f"pinned line(s) missing: {missing}"
    present = [line for line in pin["forbid"] if line in lines]
    if present:
        return "WRONG", f"forbidden line(s) present: {present}"
    return "KILLED", f"status {status}; {'; '.join(pin['require'])}"


def main(argv):
    if len(argv) != 3 or argv[0] not in PINS:
        raise SystemExit(__doc__)
    try:
        status = int(argv[1])
    except ValueError:
        raise SystemExit(f"QEMU status must be an integer, got {argv[1]!r}")
    path = Path(argv[2])
    text = path.read_text(errors="replace") if path.is_file() else ""
    verdict, detail = judge(argv[0], status, text)
    print(f"mutants: {argv[0]} {verdict}: {detail}")
    return 0 if verdict == "KILLED" else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
