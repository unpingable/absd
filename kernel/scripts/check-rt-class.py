#!/usr/bin/env python3
"""Replay bounded-class evidence and enforce the deterministic case obligations."""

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

WAITING, RUNNABLE, RUNNING, BLOCKED, EXHAUSTED = range(5)
NONE = (1 << 64) - 1


def check(path, report=True, structural_only=False):
    lines = Path(path).read_text().splitlines()
    _require(('RT CLASS CASES OK' in lines), ("scripts/check-rt-class.py: 'RT CLASS CASES OK' in lines"))
    _require(('RTC status=0 frames=0 processes=0 cells=0 pipes=0' in lines), ("scripts/check-rt-class.py: 'RTC status=0 frames=0 processes=0 cells=0 pipes=0' in lines"))
    _require(('RTC WORKLOAD OK' in lines and 'ABSD BOOT OK' in lines), ("scripts/check-rt-class.py: 'RTC WORKLOAD OK' in lines and 'ABSD BOOT OK' in lines"))
    _require((not any(re.search(r'PANIC|KERNEL FAULT|FAILED', s) for s in lines)), ("scripts/check-rt-class.py: not any((re.search('PANIC|KERNEL FAULT|FAILED', s) for s in lines))"))
    owner, cases = {}, {}
    case = None
    for line in lines:
        if line.startswith('RT CASE '):
            case = int(line.split('=')[1])
            _require((case not in cases), ('scripts/check-rt-class.py: case not in cases'))
            cases[case] = dict(events=[], pids=[], idle=[], faults=[])
        elif line.startswith('SPAWN OK ') and line.endswith('program=rt-probe'):
            owner[int(re.search(r'pid=(\d+)', line)[1])] = case
        elif line.startswith('USER FAULT '):
            pid = int(re.search(r'pid=(\d+)', line)[1])
            _require((owner[pid] == 12 and 'vector=6 ' in line), ("scripts/check-rt-class.py: owner[pid] == 12 and 'vector=6 ' in line"))
            cases[12]['faults'].append(pid)
    _require((set(cases) == set(range(1, 13))), ('scripts/check-rt-class.py: set(cases) == set(range(1, 13))'))
    active, history = {}, {}
    previous_tick = 0
    for line in lines:
        if not line.startswith(('RT CONFIG ', 'RT STATE ', 'RT CHARGE ', 'RT PERIOD ',
                                'RT RELEASE ', 'RT DISPATCH ', 'RT SELECT ', 'RT EXHAUST ',
                                'RT REMOVE ', 'RT IDLE ')):
            continue
        kind = line.split()[1]
        f = {k: int(v) for k, v in re.findall(r'(\w+)=(\d+)', line)}
        tick = f.get('tick', f.get('actual'))
        if tick is not None:
            _require((tick >= previous_tick), ('scripts/check-rt-class.py: tick >= previous_tick'))
            previous_tick = tick
        if kind == 'IDLE':
            _require((all(r['state'] not in (RUNNABLE, RUNNING) for r in active.values())), ("scripts/check-rt-class.py: all((r['state'] not in (RUNNABLE, RUNNING) for r in active.values()))"))
            # No normal hog in case 7; assign idle observations by its active RT task.
            for r in active.values():
                cases[r['case']]['idle'].append(f['tick'])
            continue
        pid = f['pid']
        c = cases[owner[pid]]
        c['events'].append((kind, f, line))
        if kind == 'CONFIG':
            _require((pid not in active and pid not in history), ('scripts/check-rt-class.py: pid not in active and pid not in history'))
            _require((f['state'] in (WAITING, BLOCKED) and f['priority'] in (1, 2)), ("scripts/check-rt-class.py: f['state'] in (WAITING, BLOCKED) and f['priority'] in (1, 2)"))
            _require((0 < f['budget'] < f['period']), ("scripts/check-rt-class.py: 0 < f['budget'] < f['period']"))
            r = dict(f, case=owner[pid], seq=0, consumed=0, state=f['state'],
                     release=f['first'], missed=0, firsts={}, periods=[], charges=[],
                     selects=[], states=[], exhausts=[], release_pending=None)
            active[pid] = history[pid] = r
            c['pids'].append(pid)
            continue
        _require((pid in active), (f'event for removed task: {line}'))
        r = active[pid]
        if kind == 'CHARGE':
            _require((r['state'] == RUNNING and f['seq'] == r['seq']), ("scripts/check-rt-class.py: r['state'] == RUNNING and f['seq'] == r['seq']"))
            _require((f['consumed'] == r['consumed'] + 1 <= r['budget']), ("scripts/check-rt-class.py: f['consumed'] == r['consumed'] + 1 <= r['budget']"))
            _require((f['remaining'] == r['budget'] - f['consumed']), ("scripts/check-rt-class.py: f['remaining'] == r['budget'] - f['consumed']"))
            r['consumed'] = f['consumed']
            r['charges'].append(f)
        elif kind == 'EXHAUST':
            _require((r['state'] == RUNNING and r['consumed'] == r['budget']), ("scripts/check-rt-class.py: r['state'] == RUNNING and r['consumed'] == r['budget']"))
            _require((r['charges'][-1]['tick'] == f['tick']), ("scripts/check-rt-class.py: r['charges'][-1]['tick'] == f['tick']"))
            r['exhausts'].append(f)
        elif kind == 'PERIOD':
            _require((f['seq'] == r['seq'] and f['state'] == r['state']), ("scripts/check-rt-class.py: f['seq'] == r['seq'] and f['state'] == r['state']"))
            _require((f['consumed'] == r['consumed'] <= f['budget'] == r['budget']), ("scripts/check-rt-class.py: f['consumed'] == r['consumed'] <= f['budget'] == r['budget']"))
            _require((f['release'] == r['release']), ("scripts/check-rt-class.py: f['release'] == r['release']"))
            _require((f['dispatch'] == r['firsts'].get(r['seq'], NONE)), ("scripts/check-rt-class.py: f['dispatch'] == r['firsts'].get(r['seq'], NONE)"))
            r['periods'].append(f)
        elif kind == 'RELEASE':
            # One phase transition and one fresh budget, irrespective of blocked time.
            _require((f['seq'] == r['seq'] + f['skipped'] + 1), ("scripts/check-rt-class.py: f['seq'] == r['seq'] + f['skipped'] + 1"))
            _require((f['requested'] == r['first'] + (f['seq'] - 1) * r['period']), ("scripts/check-rt-class.py: f['requested'] == r['first'] + (f['seq'] - 1) * r['period']"))
            _require((f['actual'] >= f['requested'] and f['late'] == f['actual'] - f['requested']), ("scripts/check-rt-class.py: f['actual'] >= f['requested'] and f['late'] == f['actual'] - f['requested']"))
            unfinished = int(r['seq'] > 0 and r['state'] != WAITING)
            _require((f['missed'] == f['skipped'] + unfinished), ("scripts/check-rt-class.py: f['missed'] == f['skipped'] + unfinished"))
            _require((f['total_missed'] == r['missed'] + f['missed']), ("scripts/check-rt-class.py: f['total_missed'] == r['missed'] + f['missed']"))
            r.update(seq=f['seq'], release=f['requested'], missed=f['total_missed'], consumed=0)
            r['release_pending'] = f
        elif kind == 'DISPATCH':
            _require((r['state'] == RUNNABLE and r['seq'] == f['seq']), ("scripts/check-rt-class.py: r['state'] == RUNNABLE and r['seq'] == f['seq']"))
            _require((r['seq'] not in r['firsts']), ("scripts/check-rt-class.py: r['seq'] not in r['firsts']"))
            _require((f['requested'] == r['release']), ("scripts/check-rt-class.py: f['requested'] == r['release']"))
            _require((f['latency'] == f['actual'] - f['requested'] >= 0), ("scripts/check-rt-class.py: f['latency'] == f['actual'] - f['requested'] >= 0"))
            r['firsts'][r['seq']] = f['actual']
        elif kind == 'SELECT':
            _require((r['state'] == RUNNABLE and r['consumed'] < r['budget']), ("scripts/check-rt-class.py: r['state'] == RUNNABLE and r['consumed'] < r['budget']"))
            _require((f['priority'] == r['priority'] and f['remaining'] == r['budget'] - r['consumed']), ("scripts/check-rt-class.py: f['priority'] == r['priority'] and f['remaining'] == r['budget'] - r['consumed']"))
            ready = {p: q for p, q in active.items() if q['state'] == RUNNABLE}
            highest = max(q['priority'] for q in ready.values())
            _require((r['priority'] == highest), ("scripts/check-rt-class.py: r['priority'] == highest"))
            peers = [p for p, q in ready.items() if q['priority'] == highest]
            if len(peers) == 2 and f['from'] in peers:
                _require((pid != f['from']), ('equal-priority runnable peer was bypassed'))
            _require((not any(q['state'] == RUNNING for q in active.values())), ("scripts/check-rt-class.py: not any((q['state'] == RUNNING for q in active.values()))"))
            r['selects'].append(f)
        elif kind == 'STATE':
            reason = re.search(r'event=(\w+)', line)[1]
            _require((f['from'] == r['state'] and f['seq'] == r['seq']), ("scripts/check-rt-class.py: f['from'] == r['state'] and f['seq'] == r['seq']"))
            _require((f['consumed'] == r['consumed'] and f['remaining'] == r['budget'] - r['consumed']), ("scripts/check-rt-class.py: f['consumed'] == r['consumed'] and f['remaining'] == r['budget'] - r['consumed']"))
            old = r['state']
            if reason == 'release':
                _require((r['release_pending'] is not None), ("scripts/check-rt-class.py: r['release_pending'] is not None"))
                expected = BLOCKED if old == BLOCKED else RUNNABLE
                r['release_pending'] = None
            elif reason == 'dispatch':
                _require((old == RUNNABLE and r['consumed'] < r['budget']), ("scripts/check-rt-class.py: old == RUNNABLE and r['consumed'] < r['budget']"))
                _require((bool(r['selects']) and r['selects'][-1]['tick'] == f['tick']), ("scripts/check-rt-class.py: r['selects'] and r['selects'][-1]['tick'] == f['tick']"))
                expected = RUNNING
            elif reason == 'preempt':
                _require((old == RUNNING and r['consumed'] < r['budget']), ("scripts/check-rt-class.py: old == RUNNING and r['consumed'] < r['budget']"))
                expected = RUNNABLE
            elif reason == 'exhaust':
                _require((old == RUNNING and r['consumed'] == r['budget']), ("scripts/check-rt-class.py: old == RUNNING and r['consumed'] == r['budget']"))
                _require((bool(r['exhausts']) and r['exhausts'][-1]['tick'] == f['tick']), ("scripts/check-rt-class.py: r['exhausts'] and r['exhausts'][-1]['tick'] == f['tick']"))
                expected = EXHAUSTED
            elif reason == 'block':
                _require((old == RUNNING and 0 < r['consumed'] < r['budget']), ("scripts/check-rt-class.py: old == RUNNING and 0 < r['consumed'] < r['budget']"))
                expected = BLOCKED
            elif reason == 'complete':
                _require((old == RUNNING), ('scripts/check-rt-class.py: old == RUNNING'))
                expected = WAITING
            elif reason == 'wake':
                _require((old == BLOCKED), ('scripts/check-rt-class.py: old == BLOCKED'))  # These real fixtures wake only existing blockers.
                expected = RUNNABLE
            else:
                raise AssertionError(line)
            _require((f['to'] == expected), ("scripts/check-rt-class.py: f['to'] == expected"))
            r['state'] = expected
            r['states'].append((reason, f))
        elif kind == 'REMOVE':
            _require((r['release_pending'] is None), ("scripts/check-rt-class.py: r['release_pending'] is None"))
            del active[pid]
    _require((not active), ('scripts/check-rt-class.py: not active'))
    _require((len(cases[12]['faults']) == 1), ("scripts/check-rt-class.py: len(cases[12]['faults']) == 1"))
    for number, c in cases.items():
        expected = 2 if number in (9, 10) else 1
        _require((len(c['pids']) == expected), ("scripts/check-rt-class.py: len(c['pids']) == expected"))
        tasks = [history[p] for p in c['pids']]
        if number != 12:
            _require((all(len(r['periods']) >= 8 for r in tasks)), ("scripts/check-rt-class.py: all((len(r['periods']) >= 8 for r in tasks))"))
            _require((all(len(r['firsts']) >= 9 for r in tasks)), ("scripts/check-rt-class.py: all((len(r['firsts']) >= 9 for r in tasks))"))
        if structural_only:
            # Preserve case identity, task cardinality, phase coverage and the
            # two priority/peer-selection controls. The strict mode below
            # continues to enforce the fixture's timing and workload claims.
            if number == 9:
                _require((all(r['priority'] == 1 for r in tasks)), ("scripts/check-rt-class.py: all((r['priority'] == 1 for r in tasks))"))
                _require((any(s['from'] == c['pids'][1] for s in tasks[0]['selects'])), ("scripts/check-rt-class.py: any((s['from'] == c['pids'][1] for s in tasks[0]['selects']))"))
                _require((any(s['from'] == c['pids'][0] for s in tasks[1]['selects'])), ("scripts/check-rt-class.py: any((s['from'] == c['pids'][0] for s in tasks[1]['selects']))"))
            if number == 10:
                low, high = tasks
                _require(((low['priority'], high['priority']) == (1, 2)), ("scripts/check-rt-class.py: (low['priority'], high['priority']) == (1, 2)"))
                _require((any(s['from'] == low['pid'] for s in high['selects'])), ("scripts/check-rt-class.py: any((s['from'] == low['pid'] for s in high['selects']))"))
                _require((any(s['from'] == high['pid'] for s in low['selects'])), ("scripts/check-rt-class.py: any((s['from'] == high['pid'] for s in low['selects']))"))
            if number in (3, 4, 5, 6):
                for r in tasks:
                    blocks = [f for reason, f in r['states'] if reason == 'block']
                    wakes = [f for reason, f in r['states'] if reason == 'wake']
                    _require((wakes and len(wakes) <= len(blocks) <= len(wakes) + 1), ('scripts/check-rt-class.py: wakes and len(wakes) <= len(blocks) <= len(wakes) + 1'))
            if report:
                periods = sum(len(r['periods']) for r in tasks)
                dispatches = sum(len(r['firsts']) for r in tasks)
                print(f'case={number} tasks={len(tasks)} periods={periods} '
                      f'dispatches={dispatches} structural=ok')
            continue
        if number not in (7, 12):
            _require((all(p['normal'] >= 8 for r in tasks for p in r['periods'])), ("scripts/check-rt-class.py: all((p['normal'] >= 8 for r in tasks for p in r['periods']))"))
        if number in (1, 7):
            _require((all(0 < p['consumed'] < p['budget'] for p in tasks[0]['periods'])), ("scripts/check-rt-class.py: all((0 < p['consumed'] < p['budget'] for p in tasks[0]['periods']))"))
            _require((not tasks[0]['exhausts'] and tasks[0]['missed'] == 0), ("scripts/check-rt-class.py: not tasks[0]['exhausts'] and tasks[0]['missed'] == 0"))
        if number == 2:
            r = tasks[0]
            _require((all(p['consumed'] == 5 for p in r['periods'])), ("scripts/check-rt-class.py: all((p['consumed'] == 5 for p in r['periods']))"))
            _require((len(r['exhausts']) == len(r['firsts'])), ("scripts/check-rt-class.py: len(r['exhausts']) == len(r['firsts'])"))
        if number in (3, 4, 5, 6):
            r = tasks[0]
            blocks = [f for reason, f in r['states'] if reason == 'block']
            wakes = [f for reason, f in r['states'] if reason == 'wake']
            _require((wakes and len(wakes) <= len(blocks) <= len(wakes) + 1), ('scripts/check-rt-class.py: wakes and len(wakes) <= len(blocks) <= len(wakes) + 1'))
            for block, wake in zip(blocks, wakes):
                next_selection = next(s for s in r['selects'] if s['tick'] >= wake['tick'])
                _require((next_selection['tick'] == wake['tick']), ("scripts/check-rt-class.py: next_selection['tick'] == wake['tick']"))
                _require((not any(block['tick'] < t['tick'] <= wake['tick'] for t in r['charges'])), ("scripts/check-rt-class.py: not any((block['tick'] < t['tick'] <= wake['tick'] for t in r['charges']))"))
                if number == 3:
                    _require((wake['seq'] == block['seq'] and wake['consumed'] == block['consumed']), ("scripts/check-rt-class.py: wake['seq'] == block['seq'] and wake['consumed'] == block['consumed']"))
                    _require((wake['remaining'] == block['remaining']), ("scripts/check-rt-class.py: wake['remaining'] == block['remaining']"))
                    _require((r['exhausts'][0]['tick'] - wake['tick'] == wake['remaining']), ("scripts/check-rt-class.py: r['exhausts'][0]['tick'] - wake['tick'] == wake['remaining']"))
                else:
                    _require((wake['seq'] > block['seq'] and wake['consumed'] == 0), ("scripts/check-rt-class.py: wake['seq'] > block['seq'] and wake['consumed'] == 0"))
                    _require((wake['remaining'] == r['budget']), ("scripts/check-rt-class.py: wake['remaining'] == r['budget']"))
            if number == 5:
                _require((r['missed'] == 1), ("scripts/check-rt-class.py: r['missed'] == 1"))
            if number == 6:
                _require((r['missed'] == 3), ("scripts/check-rt-class.py: r['missed'] == 3"))
        if number == 7:
            _require((len(c['idle']) >= 10), ("scripts/check-rt-class.py: len(c['idle']) >= 10"))
            _require((all(p['normal'] == 0 for p in tasks[0]['periods'])), ("scripts/check-rt-class.py: all((p['normal'] == 0 for p in tasks[0]['periods']))"))
        if number == 8:
            r = tasks[0]
            ex = r['exhausts'][0]['tick']
            ordered = [(kind, f) for kind, f, _ in c['events'] if f.get('tick', f.get('actual')) == ex]
            names = [kind for kind, _ in ordered]
            _require((names.index('EXHAUST') < names.index('RELEASE')), ("scripts/check-rt-class.py: names.index('EXHAUST') < names.index('RELEASE')"))
            _require((r['periods'][0]['consumed'] == 5), ("scripts/check-rt-class.py: r['periods'][0]['consumed'] == 5"))
            _require((r['firsts'][1] + 5 == ex == r['first'] + r['period']), ("scripts/check-rt-class.py: r['firsts'][1] + 5 == ex == r['first'] + r['period']"))
        if number == 9:
            _require((all(r['priority'] == 1 and len(r['exhausts']) >= 10 for r in tasks)), ("scripts/check-rt-class.py: all((r['priority'] == 1 and len(r['exhausts']) >= 10 for r in tasks))"))
            _require((all(p['consumed'] == 5 for r in tasks for p in r['periods'])), ("scripts/check-rt-class.py: all((p['consumed'] == 5 for r in tasks for p in r['periods']))"))
            # Replay checked round-robin at every selection where both were runnable.
            _require((any(s['from'] == c['pids'][1] for s in tasks[0]['selects'])), ("scripts/check-rt-class.py: any((s['from'] == c['pids'][1] for s in tasks[0]['selects']))"))
            _require((any(s['from'] == c['pids'][0] for s in tasks[1]['selects'])), ("scripts/check-rt-class.py: any((s['from'] == c['pids'][0] for s in tasks[1]['selects']))"))
        if number == 10:
            low, high = tasks
            _require(((low['priority'], high['priority']) == (1, 2)), ("scripts/check-rt-class.py: (low['priority'], high['priority']) == (1, 2)"))
            _require((len(low['exhausts']) >= 8 and len(high['exhausts']) >= 8), ("scripts/check-rt-class.py: len(low['exhausts']) >= 8 and len(high['exhausts']) >= 8"))
            _require((any(s['from'] == low['pid'] for s in high['selects'])), ("scripts/check-rt-class.py: any((s['from'] == low['pid'] for s in high['selects']))"))
            _require((any(s['from'] == high['pid'] for s in low['selects'])), ("scripts/check-rt-class.py: any((s['from'] == high['pid'] for s in low['selects']))"))
        if number == 11:
            r = tasks[0]
            wake = next(f for reason, f in r['states'] if reason == 'wake')
            _require((wake['tick'] == r['first'] + r['period'] and wake['consumed'] == 0), ("scripts/check-rt-class.py: wake['tick'] == r['first'] + r['period'] and wake['consumed'] == 0"))
            same = [(kind, f) for kind, f, _ in c['events'] if f.get('tick', f.get('actual')) == wake['tick']]
            _require((next(i for i, (kind, _) in enumerate(same) if kind == 'RELEASE') < next(
                i for i, (kind, f) in enumerate(same) if kind == 'STATE' and f['from'] == BLOCKED and f['to'] == RUNNABLE)), ("scripts/check-rt-class.py: next((i for i, (kind, _) in enumerate(same) if kind == 'RELEASE')) < next((i for i, (kind, f) in enumerate(same) if kind == 'STATE' and f['from'] == BLOCKED and (f['to'] == RUNNABLE)))"))
        latencies = [tick - (r['first'] + (seq - 1) * r['period'])
                     for r in tasks for seq, tick in r['firsts'].items()]
        maximum = max(latencies)
        # Bound deliberately accounts for blocking and equal/higher-priority contention.
        bound = 15 if number == 8 else 9 if number in (3, 4, 5, 6, 9, 10) else 1
        _require((maximum <= bound), ((number, maximum, bound)))
        if report:
            periods = sum(len(r['periods']) for r in tasks)
            misses = sum(r['missed'] for r in tasks)
            print(f'case={number} tasks={len(tasks)} periods={periods} max_latency_ticks={maximum} '
                  f'bound_ticks={bound} misses={misses} exhaustions={sum(len(r["exhausts"]) for r in tasks)}')
    if structural_only and report:
        task_count = sum(len(c['pids']) for c in cases.values())
        print(f'RT CLASS STRUCTURAL OK cases={len(cases)} tasks={task_count}')
    return cases, history


if __name__ == '__main__':
    args = sys.argv[1:]
    structural_only = '--structural-only' in args
    args = [arg for arg in args if arg != '--structural-only']
    if len(args) != 1:
        raise SystemExit('usage: check-rt-class.py [--structural-only] SERIAL_LOG')
    check(args[0], structural_only=structural_only)
