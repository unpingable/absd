#!/usr/bin/env python3
"""Additional closed observer oracle; base workload oracle remains required."""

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

import json
import re
import sys
from pathlib import Path

OPS = 'other getpid write read yield exit wait spawn map unmap objects-handles cell info timer fault stop device'.split()
REGIONS = 'bsp-probe ap-id-probe lock-id-probe queue-audit select publish claim depart transfer steal remote-wake reschedule-ipi idle-enter idle-exit empty-select steal-attempt'.split()


def fields(line):
    values = re.findall(r'([a-z-]+)=([^ ]+)', line)
    _require((len({k for k, _ in values}) == len(values)), ('duplicate field'))
    return dict(values)


def check(lines, cpus):
    configs = [fields(x) for x in lines if x.startswith('SMP COMMON CONFIG ')]
    phases = [int(x['phase']) for x in configs]
    app = any(x.startswith('SMP APP SCALE START ') for x in lines)
    required = [1] if app else [1, 2, 3]
    _require((phases == required), ('observer phases missing/duplicated'))
    boot = [i for i,x in enumerate(lines) if x == 'ABSD BOOT OK']
    _require((len(boot) == 1), ('scripts/check-smp-common.py: len(boot) == 1'))
    all_common = [i for i,x in enumerate(lines) if x.startswith('SMP COMMON ')]
    _require((len(all_common) == len(configs) + len(phases)*cpus*(len(REGIONS)+len(OPS))), ('scripts/check-smp-common.py: len(all_common) == len(configs) + len(phases) * cpus * (len(REGIONS) + len(OPS))'))
    for phase in required:
        start = [i for i,x in enumerate(lines) if x.startswith('SMP APP SCALE START ')] if app else [i for i,x in enumerate(lines) if x.startswith(f'SMP SCALE START phase={phase} ')]
        done = [i for i,x in enumerate(lines) if x.startswith('SMP APP SCALE DONE ')] if app else [i for i,x in enumerate(lines) if x.startswith(f'SMP SCALE DONE phase={phase} ')]
        config = [i for i,x in enumerate(lines) if x.startswith(f'SMP COMMON CONFIG phase={phase} ')]
        rows = [i for i,x in enumerate(lines) if x.startswith(('SMP COMMON REGION ', 'SMP COMMON LOCK ')) and int(fields(x)['phase']) == phase]
        old = [i for i,x in enumerate(lines) if x.startswith(f'SMP SCALE LOCK phase={phase} ')]
        _require((len(start) == len(done) == len(config) == 1 and rows and old), ('scripts/check-smp-common.py: len(start) == len(done) == len(config) == 1 and rows and old'))
        _require((start[0] < config[0] < min(rows) <= max(rows) < min(old) < boot[0]), ('scripts/check-smp-common.py: start[0] < config[0] < min(rows) <= max(rows) < min(old) < boot[0]'))
        if app: _require((done[0] < config[0]), ('scripts/check-smp-common.py: done[0] < config[0]'))
        else: _require((max(old) < done[0] < boot[0]), ('scripts/check-smp-common.py: max(old) < done[0] < boot[0]'))
        _require((rows == list(range(config[0]+1,config[0]+1+cpus*(len(REGIONS)+len(OPS))))), ('scripts/check-smp-common.py: rows == list(range(config[0] + 1, config[0] + 1 + cpus * (len(REGIONS) + len(OPS))))'))

    for x in configs:
        _require((set(x) == {'phase', 'cpus', 'coverage'}), ("scripts/check-smp-common.py: set(x) == {'phase', 'cpus', 'coverage'}"))
        _require((int(x['cpus']) == cpus), ("scripts/check-smp-common.py: int(x['cpus']) == cpus"))
        _require((x['coverage'] == ('serial-epoch' if cpus == 1 else 'completed-held') + ';probes-disjoint;scheduler-inclusive'), ("scripts/check-smp-common.py: x['coverage'] == ('serial-epoch' if cpus == 1 else 'completed-held') + ';probes-disjoint;scheduler-inclusive'"))
    region_rows = [fields(x) for x in lines if x.startswith('SMP COMMON REGION ')]
    lock_rows = [fields(x) for x in lines if x.startswith('SMP COMMON LOCK ')]
    _require((len(region_rows) == len(phases) * cpus * len(REGIONS)), ('scripts/check-smp-common.py: len(region_rows) == len(phases) * cpus * len(REGIONS)'))
    _require((len(lock_rows) == len(phases) * cpus * len(OPS)), ('scripts/check-smp-common.py: len(lock_rows) == len(phases) * cpus * len(OPS)'))
    summary = []
    for phase in phases:
        for cpu in range(cpus):
            rs = [x for x in region_rows if int(x['phase']) == phase and int(x['cpu']) == cpu]
            ls = [x for x in lock_rows if int(x['phase']) == phase and int(x['cpu']) == cpu]
            _require((sorted(x['region'] for x in rs) == sorted(REGIONS)), ("scripts/check-smp-common.py: sorted((x['region'] for x in rs)) == sorted(REGIONS)"))
            _require((sorted(x['op'] for x in ls) == sorted(OPS)), ("scripts/check-smp-common.py: sorted((x['op'] for x in ls)) == sorted(OPS)"))
            for x in rs:
                _require((set(x) == {'phase', 'cpu', 'calls', 'tsc', 'max', 'region'}), ("scripts/check-smp-common.py: set(x) == {'phase', 'cpu', 'calls', 'tsc', 'max', 'region'}"))
                vals = [int(x[k]) for k in ['calls', 'tsc', 'max']]
                _require((all(v >= 0 for v in vals)), ('scripts/check-smp-common.py: all((v >= 0 for v in vals))'))
                _require((vals[2] <= vals[1]), ('scripts/check-smp-common.py: vals[2] <= vals[1]'))
                if x['region'] in REGIONS[:8]: _require(((vals[0] == 0) == (vals[1] == vals[2] == 0)), ('scripts/check-smp-common.py: (vals[0] == 0) == (vals[1] == vals[2] == 0)'))
                else: _require((vals[1] == vals[2] == 0), ('scripts/check-smp-common.py: vals[1] == vals[2] == 0'))
            for x in ls:
                _require((set(x) == {'phase', 'cpu', 'spans', 'contended', 'wait-tsc', 'hold-tsc', 'wait-max', 'hold-max', 'op'}), ("scripts/check-smp-common.py: set(x) == {'phase', 'cpu', 'spans', 'contended', 'wait-tsc', 'hold-tsc', 'wait-max', 'hold-max', 'op'}"))
                _require((all(int(x[k]) >= 0 for k in x if k != 'op')), ("scripts/check-smp-common.py: all((int(x[k]) >= 0 for k in x if k != 'op'))"))
                _require((int(x['contended']) <= int(x['spans'])), ("scripts/check-smp-common.py: int(x['contended']) <= int(x['spans'])"))
                for k in ['wait', 'hold']:
                    _require((int(x[k + '-max']) <= int(x[k + '-tsc'])), ("scripts/check-smp-common.py: int(x[k + '-max']) <= int(x[k + '-tsc'])"))
            existing = [fields(x) for x in lines if x.startswith('SMP SCALE LOCK ') and ' path=total' in x]
            total = [x for x in existing if int(x['phase']) == phase and int(x['cpu']) == cpu]
            _require((len(total) == 1), ('scripts/check-smp-common.py: len(total) == 1'))
            for k in ['spans', 'contended', 'wait-tsc', 'hold-tsc']:
                _require((sum(int(x[k]) for x in ls) == int(total[0][k])), (f'common lock {k} mismatch'))
            for k in ['wait-max', 'hold-max']:
                _require((max(int(x[k]) for x in ls) == int(total[0][k])), ('scripts/check-smp-common.py: max((int(x[k]) for x in ls)) == int(total[0][k])'))
            for kind in ['transfer', 'steal']:
                _require((int(next(x['calls'] for x in rs if x['region'] == kind)) == 0), ('fixed workload moved'))
            probes = sum(int(x['tsc']) for x in rs if x['region'] in REGIONS[:3])
            if cpus > 1:
                _require((probes <= int(total[0]['hold-tsc'])), ("scripts/check-smp-common.py: probes <= int(total[0]['hold-tsc'])"))
                for kind in ['bsp-probe', 'lock-id-probe'] + (['ap-id-probe'] if cpu else []):
                    _require((int(next(x['calls'] for x in rs if x['region'] == kind)) > 0), ("scripts/check-smp-common.py: int(next((x['calls'] for x in rs if x['region'] == kind))) > 0"))
                _require((int(total[0]['spans']) > 0), ("scripts/check-smp-common.py: int(total[0]['spans']) > 0"))
            else:
                _require((int(next(x['calls'] for x in rs if x['region'] == 'bsp-probe')) > 0), ("scripts/check-smp-common.py: int(next((x['calls'] for x in rs if x['region'] == 'bsp-probe'))) > 0"))
            if phase == 2 and cpus > 1:
                workers = len([i for i in range(6) if i % cpus == cpu])
                _require((int(next(x['spans'] for x in ls if x['op'] == 'getpid')) == workers * 10000), ("scripts/check-smp-common.py: int(next((x['spans'] for x in ls if x['op'] == 'getpid'))) == workers * 10000"))
            summary.append({'phase': phase, 'cpu': cpu, 'probe_tsc': probes, 'regions': rs, 'locks': ls})
    return summary


def main():
    lines = Path(sys.argv[1]).read_text().splitlines()
    cpus = int(sys.argv[2])
    _require((cpus in (1, 2, 4, 6)), ('scripts/check-smp-common.py: cpus in (1, 2, 4, 6)'))
    result = check(lines, cpus)
    candidates = []
    region_i = next(i for i, x in enumerate(lines) if x.startswith('SMP COMMON REGION '))
    lock_i = next(i for i, x in enumerate(lines) if x.startswith('SMP COMMON LOCK '))
    changed = lines.copy(); changed.pop(region_i); candidates.append(changed)
    changed = lines.copy(); changed.insert(region_i, lines[region_i]); candidates.append(changed)
    changed = lines.copy(); changed[lock_i] = re.sub(r' spans=(\d+)', lambda m: ' spans=' + str(int(m[1]) + 1), changed[lock_i]); candidates.append(changed)
    changed = lines.copy(); changed[region_i] = re.sub(r' tsc=(\d+)', ' tsc=0', changed[region_i]); candidates.append(changed)
    changed = [x for x in lines if not x.startswith('SMP COMMON ')]; candidates.append(changed)
    changed = lines.copy(); value=changed.pop(region_i); changed.insert(0,value); candidates.append(changed)
    changed = lines.copy(); value=changed.pop(region_i); changed.append(value); candidates.append(changed)
    if any(x.startswith('SMP SCALE START phase=2 ') for x in lines):
        changed = [x for x in lines if not (x.startswith('SMP COMMON ') and int(fields(x)['phase']) != 1)]; candidates.append(changed)
    event_i = next(i for i,x in enumerate(lines) if x.startswith('SMP COMMON REGION ') and ' region=transfer' in x)
    changed = lines.copy(); changed[event_i] = changed[event_i].replace(' calls=0 ', ' calls=1 '); candidates.append(changed)
    for changed in candidates:
        try:
            check(changed, cpus)
        except (AssertionError, ValueError, KeyError, StopIteration):
            continue
        raise AssertionError('observer substitution accepted')
    print(json.dumps({'cpus': cpus, 'rows': result, 'receipt_controls': len(candidates)}, indent=2))


if __name__ == '__main__':
    main()
