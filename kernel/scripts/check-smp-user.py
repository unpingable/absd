#!/usr/bin/env python3
"""Exact fresh-boot cooperative fixture oracle, including lifecycle tokens."""

import os as _oracle_os
import sys as _oracle_sys

if not __debug__ or (
    not _oracle_sys.flags.ignore_environment and _oracle_os.environ.get("PYTHONOPTIMIZE")
):
    raise SystemExit("optimized Python refused")


def _require(condition, message):
    """Keep verdict predicates active and preserve negative-control exceptions."""
    if not condition:
        raise AssertionError(message)

import re
import sys
from pathlib import Path

def check(path, preemptive=False, modern=False):
    _require((not modern or preemptive), ('scripts/check-smp-user.py: not modern or preemptive'))
    lines = Path(path).read_text().splitlines()
    _require((lines.count('ABSD BOOT OK') == 1), ("scripts/check-smp-user.py: lines.count('ABSD BOOT OK') == 1"))
    _require((lines.count('SMP USER COOPERATIVE STRUCTURAL OK') == 1), ("scripts/check-smp-user.py: lines.count('SMP USER COOPERATIVE STRUCTURAL OK') == 1"))
    # #231: every sentinel register of a fault on the BSP and on the AP.
    _require((lines.count('SMP USER CRASH RECORD OK roles=6 cpus=2') == 1), ("scripts/check-smp-user.py: lines.count('SMP USER CRASH RECORD OK roles=6 cpus=2') == 1"))
    _require((not any(re.search(r'PANIC|KERNEL FAULT|FAILED', line) for line in lines)), ("scripts/check-smp-user.py: not any((re.search('PANIC|KERNEL FAULT|FAILED', line) for line in lines))"))
    cases = [int(m[1]) for line in lines if (m := re.fullmatch(r'SMP USER CASE id=(\d+) cpu=0', line))]
    _require((cases == list(range(1, 26 if modern else 22 if preemptive else 18))), (cases))
    overlaps = [re.fullmatch(r'SMP USER OVERLAP cpu=([01]) peer_changes=(\d+)', line)
                for line in lines if line.startswith('SMP USER OVERLAP ')]
    _require((len(overlaps) == 2 and all(overlaps)), ('scripts/check-smp-user.py: len(overlaps) == 2 and all(overlaps)'))
    _require((sorted(int(m[1]) for m in overlaps) == [0, 1]), ('scripts/check-smp-user.py: sorted((int(m[1]) for m in overlaps)) == [0, 1]'))
    _require((all(int(m[2]) >= 128 for m in overlaps)), ('scripts/check-smp-user.py: all((int(m[2]) >= 128 for m in overlaps))'))
    histories = {}
    sequence = 0
    for line in lines:
        m = re.fullmatch(r'SMP USER (TRAP|REQUEST|OBSERVE|DEPART|ACK) seq=(\d+) cpu=([01]) slot=(\d+) pid=(\d+) epoch=(\d+)', line)
        if m:
            label, seq, cpu, slot, pid, epoch = m.groups()
            _require((int(seq) == sequence + 1), ('scripts/check-smp-user.py: int(seq) == sequence + 1'))
            sequence = int(seq)
            if label != 'TRAP':
                histories.setdefault((cpu, slot, pid, epoch), []).append(label)
        m = re.fullmatch(r'SMP USER RECLAIM cpu=([01]) slot=(\d+) pid=(\d+) epoch=(\d+)', line)
        if m:
            histories.setdefault(m.groups(), []).append('RECLAIM')
    _require((len(histories) == (152 if modern else 136 if preemptive else 8)), ('scripts/check-smp-user.py: len(histories) == (152 if modern else 136 if preemptive else 8)'))
    _require((sum(key[0] == '0' for key in histories) == 1), ("scripts/check-smp-user.py: sum((key[0] == '0' for key in histories)) == 1"))
    _require((all(history == ['REQUEST', 'OBSERVE', 'DEPART', 'ACK', 'RECLAIM']
               for history in histories.values())), (histories))
    paths = {}
    for line in lines:
        m = re.fullmatch(r'SMP USER STOP PATH cpu=([01]) pid=(\d+) epoch=(\d+) path=(ring3-ipi|bounded-continuation|departure-guard|timer-stop)', line)
        if m:
            cpu, pid, epoch, path = m.groups()
            key = (cpu, pid, epoch)
            _require((key not in paths), ('scripts/check-smp-user.py: key not in paths'))
            paths[key] = path
    _require((set(paths) == {(cpu, pid, epoch) for cpu, slot, pid, epoch in histories}), ('scripts/check-smp-user.py: set(paths) == {(cpu, pid, epoch) for cpu, slot, pid, epoch in histories}'))
    if not preemptive:
        _require((sum(cpu == '1' and path == 'ring3-ipi' for (cpu, pid, epoch), path in paths.items()) == 1), ("scripts/check-smp-user.py: sum((cpu == '1' and path == 'ring3-ipi' for (cpu, pid, epoch), path in paths.items())) == 1"))
    else:
        _require((sum(cpu == '1' and path in ('ring3-ipi', 'timer-stop', 'departure-guard') for (cpu, pid, epoch), path in paths.items()) == (145 if modern else 129)), ("scripts/check-smp-user.py: sum((cpu == '1' and path in ('ring3-ipi', 'timer-stop', 'departure-guard') for (cpu, pid, epoch), path in paths.items())) == (145 if modern else 129)"))
    _require((sum(cpu == '1' and path == 'bounded-continuation' for (cpu, pid, epoch), path in paths.items()) == 6), ("scripts/check-smp-user.py: sum((cpu == '1' and path == 'bounded-continuation' for (cpu, pid, epoch), path in paths.items())) == 6"))
    summaries = [line for line in lines if line.startswith('SMP USER SUMMARY ')]
    _require((len(summaries) == 1), ('scripts/check-smp-user.py: len(summaries) == 1'))
    values = dict((key, int(value)) for key, value in re.findall(r'(\w+)=(\d+)', summaries[0]))
    _require((values['cases'] == (25 if modern else 21 if preemptive else 17) and values['stops0'] == 1 and values['stops1'] == (151 if modern else 135 if preemptive else 7)), ("scripts/check-smp-user.py: values['cases'] == (25 if modern else 21 if preemptive else 17) and values['stops0'] == 1 and (values['stops1'] == (151 if modern else 135 if preemptive else 7))"))
    _require((values['calls0'] > 6000 and values['calls1'] > 6000), ("scripts/check-smp-user.py: values['calls0'] > 6000 and values['calls1'] > 6000"))
    _require((values['contention1'] > 0 and values['idle1'] > 0), ("scripts/check-smp-user.py: values['contention1'] > 0 and values['idle1'] > 0"))
    if preemptive:
        proofs = [re.fullmatch(r'SMP TIMER PROOF cpu=1 tasks=2 registers=2 user-irqs=(\d+) switches=(\d+) voluntary-traps=0', line)
                  for line in lines if line.startswith('SMP TIMER PROOF ')]
        _require((len(proofs) == 1 and proofs[0] and all(int(x) >= 3 for x in proofs[0].groups())), ('scripts/check-smp-user.py: len(proofs) == 1 and proofs[0] and all((int(x) >= 3 for x in proofs[0].groups()))'))
        _require((sum(line.startswith('SMP TIMER START cpu=1 ') for line in lines) == 1), ("scripts/check-smp-user.py: sum((line.startswith('SMP TIMER START cpu=1 ') for line in lines)) == 1"))
        _require((sum(line.startswith('SMP TIMER SUMMARY cpu=1 ') for line in lines) == 1), ("scripts/check-smp-user.py: sum((line.startswith('SMP TIMER SUMMARY cpu=1 ') for line in lines)) == 1"))
        pairs = [re.fullmatch(r'SMP TIMER PAIR from=(\d+) to=(\d+) source-loop=1', line)
                 for line in lines if line.startswith('SMP TIMER PAIR ')]
        _require((len(pairs) >= 3 and all(pairs)), ('scripts/check-smp-user.py: len(pairs) >= 3 and all(pairs)'))
        identities = {int(x) for pair in pairs for x in pair.groups()}
        _require((len(identities) == 2), ('scripts/check-smp-user.py: len(identities) == 2'))
        _require((all(pair[1] != pair[2] for pair in pairs)), ('scripts/check-smp-user.py: all((pair[1] != pair[2] for pair in pairs))'))
        _require((len({pair.groups() for pair in pairs}) == 2), ('scripts/check-smp-user.py: len({pair.groups() for pair in pairs}) == 2'))
        _require((lines.count('SMP FAIRNESS tasks=8 cpu0=4 cpu1=4 progress=8 completed=8') == 1), ("scripts/check-smp-user.py: lines.count('SMP FAIRNESS tasks=8 cpu0=4 cpu1=4 progress=8 completed=8') == 1"))
        _require((lines.count('SMP TIMER TERMINAL faults=16 exits=16 bsp-continued=16') == 1), ("scripts/check-smp-user.py: lines.count('SMP TIMER TERMINAL faults=16 exits=16 bsp-continued=16') == 1"))
    print('SMP user exact oracle OK', values)

if __name__ == '__main__':
    check(sys.argv[1], '--preemptive' in sys.argv[2:], '--modern' in sys.argv[2:])
