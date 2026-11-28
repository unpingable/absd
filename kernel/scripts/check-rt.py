#!/usr/bin/env python3
"""Validate scheduler evidence, not just successful boot text."""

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


def check(path, normal_pid=2):
    lines = Path(path).read_text().splitlines()
    _require(('RT WORKLOAD OK' in lines and 'ABSD BOOT OK' in lines), ("scripts/check-rt.py: 'RT WORKLOAD OK' in lines and 'ABSD BOOT OK' in lines"))
    _require((not any(re.search(r'PANIC|KERNEL FAULT|USER FAULT|FAILED', s) for s in lines)), ("scripts/check-rt.py: not any((re.search('PANIC|KERNEL FAULT|USER FAULT|FAILED', s) for s in lines))"))
    configs = {int(re.search(r'pid=(\d+)', s)[1]): int(re.search(r'mode=(\d+)', s)[1])
               for s in lines if s.startswith('RT CONFIG ')}
    scenarios = {1: [], 2: []} if configs else {}
    mode = None
    for line in lines:
        if line.startswith('RT SCENARIO '):
            mode = int(line.split('=')[1])
            if not configs:
                _require((mode not in scenarios), ('scripts/check-rt.py: mode not in scenarios'))
                scenarios[mode] = []
        elif line.startswith(('RT RELEASE ', 'RT DISPATCH ', 'RT PERIOD ', 'RT EXHAUST ')):
            _require((mode is not None), ('scripts/check-rt.py: mode is not None'))
            fields = dict((k, int(v)) for k, v in re.findall(r'(\w+)=(\d+)', line))
            owner = configs[fields["pid"]] if configs else mode
            scenarios[owner].append((line.split()[1], fields))
    _require((set(scenarios) == {1, 2}), ('scripts/check-rt.py: set(scenarios) == {1, 2}'))
    for mode, events in scenarios.items():
        releases = [f for kind, f in events if kind == 'RELEASE']
        dispatches = [f for kind, f in events if kind == 'DISPATCH']
        periods = [f for kind, f in events if kind == 'PERIOD']
        exhausts = [f for kind, f in events if kind == 'EXHAUST']
        _require((len(periods) >= 12), ('scripts/check-rt.py: len(periods) >= 12'))
        _require((len(releases) == len(dispatches)), ('scripts/check-rt.py: len(releases) == len(dispatches)'))
        _require((len({f['pid'] for _, f in events}) == 1), ("scripts/check-rt.py: len({f['pid'] for _, f in events}) == 1"))
        _require((all(f.get('skipped', f['missed']) == 0 and 0 <= f['actual'] - f['requested'] <= 1 for f in releases)), ("scripts/check-rt.py: all((f.get('skipped', f['missed']) == 0 and 0 <= f['actual'] - f['requested'] <= 1 for f in releases))"))
        _require((all(b['requested'] - a['requested'] == 20 for a, b in zip(releases, releases[1:]))), ("scripts/check-rt.py: all((b['requested'] - a['requested'] == 20 for a, b in zip(releases, releases[1:])))"))
        for index, (release, dispatch) in enumerate(zip(releases, dispatches), 1):
            _require((dispatch['seq'] == index), ("scripts/check-rt.py: dispatch['seq'] == index"))
            _require((dispatch['requested'] == release['requested']), ("scripts/check-rt.py: dispatch['requested'] == release['requested']"))
            _require((dispatch['latency'] == dispatch['actual'] - dispatch['requested'] <= 1), ("scripts/check-rt.py: dispatch['latency'] == dispatch['actual'] - dispatch['requested'] <= 1"))
            # The named ordinary hog proves displacement at selection.
            _require((dispatch['from'] == normal_pid), ("scripts/check-rt.py: dispatch['from'] == normal_pid"))
        for index, period in enumerate(periods, 1):
            _require((period['seq'] == index), ("scripts/check-rt.py: period['seq'] == index"))
            _require((period['release'] == releases[index - 1]['requested']), ("scripts/check-rt.py: period['release'] == releases[index - 1]['requested']"))
            _require((period['dispatch'] == dispatches[index - 1]['actual']), ("scripts/check-rt.py: period['dispatch'] == dispatches[index - 1]['actual']"))
            _require((period['budget'] == 5 and period['normal'] >= 14), ("scripts/check-rt.py: period['budget'] == 5 and period['normal'] >= 14"))
            _require(((1 <= period['consumed'] <= 4) if mode == 1 else period['consumed'] == 5), ("scripts/check-rt.py: 1 <= period['consumed'] <= 4 if mode == 1 else period['consumed'] == 5"))
            if mode == 2:
                _require((exhausts[index - 1]['tick'] == period['dispatch'] + 5), ("scripts/check-rt.py: exhausts[index - 1]['tick'] == period['dispatch'] + 5"))
        _require((len(exhausts) == (0 if mode == 1 else len(dispatches))), ('scripts/check-rt.py: len(exhausts) == (0 if mode == 1 else len(dispatches))'))
        print(f"mode={mode} periods={len(periods)} dispatches={len(dispatches)} "
              f"max_latency_ticks={max(f['latency'] for f in dispatches)} "
              f"exhaustions={len(exhausts)} min_normal_ticks={min(f['normal'] for f in periods)}")


if __name__ == '__main__':
    check(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 2)
