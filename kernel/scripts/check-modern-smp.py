#!/usr/bin/env python3
"""Check chronological queue transfer and userspace placement evidence."""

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


def fields(line):
    return {name: int(value) for name, value in re.findall(r'([\w-]+)=(\d+)', line)}


def check(path, report=True):
    lines = Path(path).read_text().splitlines()
    _require((lines.count('SMP QUEUE PROOF transfers=112 steals=16 before=80 remote=80 returned=32') == 1), ("scripts/check-modern-smp.py: lines.count('SMP QUEUE PROOF transfers=112 steals=16 before=80 remote=80 returned=32') == 1"))
    _require((lines.count('SMP QUEUE QUIESCENT registered=0 queued=0 running=0') == 1), ("scripts/check-modern-smp.py: lines.count('SMP QUEUE QUIESCENT registered=0 queued=0 running=0') == 1"))
    _require((lines.count('ABSD BOOT OK') == 1), ("scripts/check-modern-smp.py: lines.count('ABSD BOOT OK') == 1"))
    _require((not any(re.search(r'PANIC|KERNEL FAULT|FAILED', line) for line in lines)), ("scripts/check-modern-smp.py: not any((re.search('PANIC|KERNEL FAULT|FAILED', line) for line in lines))"))

    # The fixture emits one closed identity for every migrated process. Track
    # placement and epoch in line order; a later destination witness must be
    # justified by the immediately preceding transfer for that identity.
    tasks = {}
    transfers = []
    cancels = []
    deferred = []
    pending_defer = {}
    for line in lines:
        if line.startswith('SMP QUEUE USER '):
            f = fields(line)
            identity = (f['pid'], f['generation'])
            _require((f['pid'] > 0 and f['generation'] > 0), ("scripts/check-modern-smp.py: f['pid'] > 0 and f['generation'] > 0"))
            _require((f['cpl'] == 3 and f['cpu'] in (0, 1) and f['stage'] in (0, 1, 2)), ("scripts/check-modern-smp.py: f['cpl'] == 3 and f['cpu'] in (0, 1) and (f['stage'] in (0, 1, 2))"))
            _require((f['epoch'] > 0), ("scripts/check-modern-smp.py: f['epoch'] > 0"))
            task = tasks.setdefault(identity, {
                'pid': f['pid'], 'generation': f['generation'], 'witnesses': [],
                'transfers': [], 'cpu': None, 'last_epoch': 0, 'pending': None,
            })
            witnesses = task['witnesses']
            if not witnesses:
                _require((f['stage'] == 0 and f['cpu'] == 0), ("scripts/check-modern-smp.py: f['stage'] == 0 and f['cpu'] == 0"))
                _require((task['pending'] is None), ("scripts/check-modern-smp.py: task['pending'] is None"))
                task['cpu'] = f['cpu']
            else:
                previous = witnesses[-1]
                _require((f['stage'] == previous['stage'] + 1), ("scripts/check-modern-smp.py: f['stage'] == previous['stage'] + 1"))
                _require((f['epoch'] > previous['epoch']), ("scripts/check-modern-smp.py: f['epoch'] > previous['epoch']"))
                pending = task['pending']
                _require((pending is not None), ('user placement changed without transfer'))
                _require((f['cpu'] == pending['to']), ("scripts/check-modern-smp.py: f['cpu'] == pending['to']"))
                _require((f['epoch'] > pending['epoch']), ('destination witness predates transfer claim'))
                task['pending'] = None
                task['cpu'] = f['cpu']
            witnesses.append(f)
            task['last_epoch'] = f['epoch']
        elif line.startswith('SMP QUEUE TRANSFER '):
            f = fields(line)
            _require((f['n'] == len(transfers) + 1), ('transfer sequence gap or reorder'))
            _require((f['saved'] == f['departed'] == 1), ("scripts/check-modern-smp.py: f['saved'] == f['departed'] == 1"))
            _require((f['from'] in (0, 1) and f['to'] in (0, 1) and f['to'] != f['from']), ("scripts/check-modern-smp.py: f['from'] in (0, 1) and f['to'] in (0, 1) and (f['to'] != f['from'])"))
            _require((f['epoch'] > 0 and f['steal'] in (0, 1)), ("scripts/check-modern-smp.py: f['epoch'] > 0 and f['steal'] in (0, 1)"))
            identity = (f['pid'], f['generation'])
            _require((identity in tasks), ('transfer before first userspace witness'))
            task = tasks[identity]
            _require((task['pending'] is None), ('second transfer before destination witness'))
            _require((task['cpu'] == f['from']), ('transfer source differs from current placement'))
            _require((f['epoch'] >= task['last_epoch']), ('transfer predates last userspace witness'))
            _require((len(task['witnesses']) in (1, 2)), ('transfer after final userspace witness'))
            request = pending_defer.pop(f['pid'], None)
            if request is not None:
                _require((request['epoch'] == f['epoch']), ('transfer bypassed another pending epoch'))
                _require((request['to'] == f['to']), ('transfer destination differs from deferred request'))
            task['pending'] = f
            task['transfers'].append(f)
            transfers.append(f)
        elif line.startswith('SMP QUEUE CANCEL PROOF '):
            continue
        elif line.startswith('SMP QUEUE CANCEL '):
            f = fields(line)
            _require((f['pid'] > 0 and f['epoch'] > 0 and f['departed'] == 1), ("scripts/check-modern-smp.py: f['pid'] > 0 and f['epoch'] > 0 and (f['departed'] == 1)"))
            _require((f['stop'] in (0, 1)), ("scripts/check-modern-smp.py: f['stop'] in (0, 1)"))
            _require((any(task['pid'] == f['pid'] for task in tasks.values())), ('cancel for unknown task'))
            request = pending_defer.pop(f['pid'], None)
            _require((request is not None and request['epoch'] == f['epoch']), ('cancel lacks matching defer'))
            cancels.append(f)
        elif line.startswith('SMP QUEUE DEFER '):
            f = fields(line)
            _require((f['pid'] > 0 and f['epoch'] > 0 and f['to'] in (0, 1)), ("scripts/check-modern-smp.py: f['pid'] > 0 and f['epoch'] > 0 and (f['to'] in (0, 1))"))
            task = next((task for task in tasks.values() if task['pid'] == f['pid']), None)
            _require((task is not None), ('defer for unknown task'))
            _require((f['epoch'] >= task['last_epoch'] and f['to'] != task['cpu']), ("scripts/check-modern-smp.py: f['epoch'] >= task['last_epoch'] and f['to'] != task['cpu']"))
            _require((f['pid'] not in pending_defer), ('duplicate pending defer'))
            pending_defer[f['pid']] = f
            deferred.append(f)

    # Every PID and registration generation is unique, and each history is a
    # complete stage sequence. The protocol emits 32 return migrations and 48
    # one-way migrations; of the latter, 16 are idle steals.
    identities = set(tasks)
    _require((len(identities) == 80), ('scripts/check-modern-smp.py: len(identities) == 80'))
    _require((len({pid for pid, _ in identities}) == 80), ('scripts/check-modern-smp.py: len({pid for pid, _ in identities}) == 80'))
    _require((len({generation for _, generation in identities}) == 80), ('scripts/check-modern-smp.py: len({generation for _, generation in identities}) == 80'))
    two_transfer = [t for t in tasks.values() if [w['stage'] for w in t['witnesses']] == [0, 1, 2]]
    one_transfer = [t for t in tasks.values() if [w['stage'] for w in t['witnesses']] == [0, 1]]
    _require((len(two_transfer) == 32 and len(one_transfer) == 48), ('scripts/check-modern-smp.py: len(two_transfer) == 32 and len(one_transfer) == 48'))
    _require((all(len(t['transfers']) == 2 and t['pending'] is None for t in two_transfer)), ("scripts/check-modern-smp.py: all((len(t['transfers']) == 2 and t['pending'] is None for t in two_transfer))"))
    _require((all(len(t['transfers']) == 1 and t['pending'] is None for t in one_transfer)), ("scripts/check-modern-smp.py: all((len(t['transfers']) == 1 and t['pending'] is None for t in one_transfer))"))
    _require((all(t['cpu'] == t['witnesses'][-1]['cpu'] for t in tasks.values())), ("scripts/check-modern-smp.py: all((t['cpu'] == t['witnesses'][-1]['cpu'] for t in tasks.values()))"))
    _require((all(t['witnesses'][-1]['epoch'] > t['transfers'][-1]['epoch'] for t in tasks.values())), ("scripts/check-modern-smp.py: all((t['witnesses'][-1]['epoch'] > t['transfers'][-1]['epoch'] for t in tasks.values()))"))
    _require((len(transfers) == 112 and sum(f['steal'] for f in transfers) == 16), ("scripts/check-modern-smp.py: len(transfers) == 112 and sum((f['steal'] for f in transfers)) == 16"))
    _require((sum(f['stop'] == 0 for f in cancels) == 32), ("scripts/check-modern-smp.py: sum((f['stop'] == 0 for f in cancels)) == 32"))
    _require((sum(f['stop'] == 1 for f in cancels) == 16), ("scripts/check-modern-smp.py: sum((f['stop'] == 1 for f in cancels)) == 16"))
    _require((len(cancels) == 48), ('scripts/check-modern-smp.py: len(cancels) == 48'))
    _require((len(deferred) == 80 and not pending_defer), ('scripts/check-modern-smp.py: len(deferred) == 80 and (not pending_defer)'))
    cancel_proofs = [line for line in lines if line.startswith('SMP QUEUE CANCEL PROOF ')]
    _require((len(cancel_proofs) == 1), ('scripts/check-modern-smp.py: len(cancel_proofs) == 1'))
    proof = fields(cancel_proofs[0])
    _require((proof['blocks'] == 32 and proof['stops'] == 16 and proof['deferred'] == len(deferred)), ("scripts/check-modern-smp.py: proof['blocks'] == 32 and proof['stops'] == 16 and (proof['deferred'] == len(deferred))"))
    if report:
        print('Modern SMP chronological oracle OK tasks=80 two_transfer=32 one_transfer=48 '
              'transfers=112 steals=16 cancellations=48 deferred=' + str(proof['deferred']))
    return tasks, transfers, cancels


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('usage: check-modern-smp.py SERIAL_LOG')
    check(sys.argv[1])
