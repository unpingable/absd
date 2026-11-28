#!/usr/bin/env python3
"""Verdict over one x86 portability serial log (scripts/portability-x86-test.sh).

Every required marker exactly once as a whole line, and no kernel panic. The two
#231 markers are here so the native crash-record checks (option-B records, the
role-24 INHERIT launcher, the both-bits refusal) and the wait_outcome_pc
invariants fail the deck cell when they do not print.
"""

import sys

REQUIRED = (
    'PORTABLE MEMORY VALIDATION OK',
    'PORTABLE HANDLE ISOLATION RIGHTS TRANSITIONS OK',
    'PORTABLE FAULT ISOLATION OK',
    'PORTABLE FP SIMD PREEMPTION OK',
    'PORTABLE CAPACITY REUSE 200 REAPS OK',
    'PORTABLE MACHINE AUTHORITY REFUSAL OK',
    'PORTABLE SEMANTICS OK',
    'PORTABLE B3 FAULT RECLAMATION FP HEALTH OK',
    'PORTABLE FAULT PC OK',
    'PORTABLE CRASH RECORD OK',
)


def problems(text):
    lines = text.splitlines()
    found = [f'{marker}: count {lines.count(marker)}, want 1'
             for marker in REQUIRED if lines.count(marker) != 1]
    if 'ABSD PANIC' in text:
        found.append('ABSD PANIC in serial log')
    return found


def main():
    if len(sys.argv) != 2:
        raise SystemExit('usage: portability-markers.py SERIAL_LOG')
    with open(sys.argv[1], errors='replace') as serial:
        found = problems(serial.read())
    for problem in found:
        print('PORTABILITY MARKER FAIL ' + problem, file=sys.stderr)
    raise SystemExit(1 if found else 0)


if __name__ == '__main__':
    main()
