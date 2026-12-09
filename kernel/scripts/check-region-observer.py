#!/usr/bin/env python3
"""Read bounded lab observer JSON records from raw COM1, not clipped klog copies.

This validates per-incarnation observations; workload outputs, producer/source
bindings, raw VM status and hardware/census acceptance remain separate inputs.
"""
import argparse
import json
from pathlib import Path
import re

PREFIX = b'REGIONS OBSERVER '
U64 = (1 << 64) - 1
OWNER_MAX = (1 << 28) - 1
FRAMES_MAX = (64 << 30) // 4096
HEAP_START = 0x8000000000 + 0x10000000
HEAP_END = 0x8000000000 + (1 << 30)
IMAGE_PROGRAM = 0xFFFFFFFF
STATE = {'event', 'user', 'tables', 'stack', 'present', 'total', 'used', 'held'}
COMMON = {'v', 'type', 'boot', 'pid', 'inc'}
FIELDS = {
    'claim': {'parent', 'program', 'heap_start', 'heap_end', 'directories'},
    'begin': {'parent', 'program', 'events', 'checkpoints', 'published', 'stack_used'},
    'peak': {'name', 'value'} | STATE,
    'coverage': {'name', 'value', 'checkpoint', 'allocator_event', 'heap_pages', 'leaves', 'tables', 'user_pages', 'low', 'high'},
    'final': STATE | {'closed'},
    'end': {'records', 'digest'},
}
ORDER = [('claim', None), ('begin', None)] + [('peak', n) for n in
         ['user', 'tables', 'stack', 'total', 'held']] + [('coverage', n) for n in
         ['heap', 'leaves', 'last']] + [('final', None), ('end', None)]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def uint(value, maximum=U64):
    require(type(value) is int and 0 <= value <= maximum, 'invalid bounded unsigned integer')
    return value


def pairs(values):
    result = {}
    for key, value in values:
        require(key not in result, 'duplicate JSON key')
        result[key] = value
    return result


def nonfinite(value):
    raise ValueError(f'nonfinite JSON number: {value}')


def shape(row, boot):
    require(type(row) is dict, 'record is not a JSON object')
    require(row.get('type') != 'refused', 'observer explicitly refused measurement')
    kind = row.get('type')
    require(type(kind) is str and kind in FIELDS and set(row) == COMMON | FIELDS[kind], 'unknown/missing record fields or type')
    require(uint(row['v']) == 1 and row['boot'] == boot, 'version or boot mismatch')
    require(uint(row['pid'], OWNER_MAX) != 0 and uint(row['inc']) != 0, 'invalid incarnation identity')
    for key, value in row.items():
        if key in {'v', 'type', 'boot', 'pid', 'inc'}:
            continue
        if key in {'present', 'published', 'closed'}:
            require(type(value) is bool, 'invalid boolean')
        elif key == 'name':
            require(type(value) is str, 'invalid witness name')
        elif key == 'digest':
            require(type(value) is str and re.fullmatch('[0-9a-f]{8}', value), 'invalid digest')
        elif key == 'stack_used':
            require(value is None or type(value) is int and 0 <= value <= 32768, 'invalid stack canary measurement')
        else:
            uint(value)
    if kind in {'claim', 'begin'}:
        uint(row['parent'], OWNER_MAX)
        uint(row['program'], IMAGE_PROGRAM)


def owned(row):
    return row['user'] + row['tables'] + row['stack']


def state(row):
    for key in ['user', 'tables', 'stack', 'total', 'used', 'held']:
        uint(row[key], FRAMES_MAX)
    require(owned(row) <= FRAMES_MAX, 'ownership sum exceeds physical bound')
    if row['present']:
        require(row['total'] > 0 and row['used'] == owned(row) and row['used'] <= row['total']
                and row['held'] == row['total'] - row['used'], 'reservation conservation failed')
    else:
        require(row['total'] == row['used'] == row['held'] == 0, 'absent reservation has backing fields')


def coverage(row):
    require(row['leaves'] <= 512 and row['user_pages'] <= row['leaves'] * 512
            and row['heap_pages'] <= row['user_pages'], 'impossible coverage counts')
    if row['tables'] == 0:
        require(row['leaves'] == row['user_pages'] == row['heap_pages'] == 0, 'mapping without a hierarchy')
    else:
        require(row['tables'] == row['leaves'] + 3, 'ordinary hierarchy upper-level count mismatch')
    if row['heap_pages'] == 0:
        require(row['low'] == row['high'] == 0, 'empty heap has a virtual span')
    else:
        require(HEAP_START <= row['low'] < row['high'] <= HEAP_END
                and row['low'] % 4096 == row['high'] % 4096 == 0
                and row['heap_pages'] <= (row['high'] - row['low']) // 4096, 'invalid heap witness bounds')


def validate(rows):
    claim, begin, final = rows[0], rows[1], rows[10]
    peaks = {row['name']: row for row in rows[2:7]}
    covered = {row['name']: row for row in rows[7:10]}
    require((claim['heap_start'], claim['heap_end'], claim['directories']) ==
            (HEAP_START, HEAP_END, 1), 'not the ordinary x86 layout')
    require(begin['program'] == claim['program'], 'program changed within an incarnation')
    require(begin['events'] > 0 and begin['checkpoints'] > 0, 'missing terminal event/checkpoint')
    require(final['event'] == begin['events'] and final['closed'], 'not a closed final state')
    state(final)
    require(owned(final) == 0 and not final['present'], 'terminal ownership/backing is nonzero')
    require(peaks['stack']['value'] in {0, 8}, 'not the ordinary kernel stack allocation')
    require((peaks['stack']['value'] == 0) == (begin['stack_used'] is None), 'missing/unsupported stack-use observation')
    require(not begin['published'] or peaks['stack']['value'] == 8, 'published without kernel stack backing')
    events = {}

    def merge(event, values):
        old = events.setdefault(event, {})
        for key, value in values.items():
            require(key not in old or old[key] == value, 'conflicting witnesses for one allocator event')
            old[key] = value

    for name, row in peaks.items():
        state(row)
        metric = owned(row) if name == 'total' else row[name]
        require(row['value'] == metric and row['event'] < begin['events']
                and (row['value'] == 0 or row['event'] > 0), 'peak differs from its witness')
    for row in list(peaks.values()) + [final]:
        require(all(row[k] <= peaks[k]['value'] for k in ['user', 'tables', 'stack'])
                and owned(row) <= peaks['total']['value'] and row['held'] <= peaks['held']['value'], 'witness exceeds reported maxima')
        merge(row['event'], {k: row[k] for k in STATE if k != 'event'})
    checkpoints = {}
    for name, row in covered.items():
        coverage(row)
        require(0 < row['checkpoint'] <= begin['checkpoints'] and row['allocator_event'] < begin['events'], 'invalid checkpoint sequence')
        require(row['user_pages'] <= peaks['user']['value'] and row['tables'] <= peaks['tables']['value']
                and row['heap_pages'] <= covered['heap']['value'] and row['leaves'] <= covered['leaves']['value'], 'coverage exceeds maxima')
        expected = row['heap_pages'] if name == 'heap' else row['leaves'] if name == 'leaves' else 0
        require(row['value'] == expected, 'coverage peak differs from its witness')
        values = {k: row[k] for k in FIELDS['coverage'] - {'name', 'value'}}
        old = checkpoints.setdefault(row['checkpoint'], values)
        require(old == values, 'conflicting coherent witnesses for one checkpoint')
        merge(row['allocator_event'], dict(user=row['user_pages'], tables=row['tables']))
    last = covered['last']
    require(last['checkpoint'] == begin['checkpoints'] and last['allocator_event'] + 1 == begin['events'], 'terminal checkpoint does not precede close')
    require(all(last[k] == 0 for k in ['heap_pages', 'leaves', 'tables', 'user_pages', 'low', 'high']), 'terminal hierarchy is not empty')
    return dict(identity={k: claim[k] for k in ['boot', 'pid', 'inc', 'parent', 'program']},
                metadata=begin, peaks=peaks, coverage=covered, final=final)


def read(data, expected_boot):
    require(type(expected_boot) is str and re.fullmatch('[0-9a-f]{32}', expected_boot), 'invalid expected boot identity')
    groups = {}
    for raw in data.splitlines(keepends=True):
        loss = re.search(rb'serial transmit loss bytes=(\d+)', raw)
        require(loss is None or int(loss[1]) == 0, 'explicit serial loss evidence')
        if not raw.startswith(b'REGIONS OBSERVER'):
            continue
        require(raw.startswith(PREFIX) and raw.endswith(b'\n') and not raw.endswith(b'\r\n')
                and len(raw) <= 512, 'truncated or oversized observer line')
        try:
            row = json.loads(raw[len(PREFIX):-1].decode('ascii'), object_pairs_hook=pairs, parse_constant=nonfinite)
        except (UnicodeError, json.JSONDecodeError) as error:
            raise ValueError('malformed observer JSON') from error
        shape(row, expected_boot)
        key = row['pid'], row['inc']
        group = groups.setdefault(key, dict(rows=[], digest=0x811C9DC5))
        index = len(group['rows'])
        require(index < len(ORDER) and (row['type'], row.get('name')) == ORDER[index], 'duplicate, missing or reordered observer record')
        group['rows'].append(row)
        if 1 <= index <= 10:
            for byte in raw:
                group['digest'] = ((group['digest'] ^ byte) * 0x01000193) & 0xFFFFFFFF
        if row['type'] == 'end':
            require(row['records'] == 10 and row['digest'] == f'{group["digest"]:08x}', 'summary digest/count mismatch')
    require(groups, 'no observer records')
    result = {}
    for key, group in groups.items():
        require(len(group['rows']) == len(ORDER), 'unclosed observer incarnation')
        result[key] = validate(group['rows'])
    return result


def validate_subject(summary, minimum_heap_pages, minimum_leaves, *, require_published=True,
                     require_unreserved=True, simultaneous=False):
    uint(minimum_heap_pages, (HEAP_END - HEAP_START) // 4096)
    uint(minimum_leaves, 512)
    require(summary['identity']['program'] == IMAGE_PROGRAM, 'not an ordinary filesystem child')
    require(not require_published or summary['metadata']['published'], 'child was not published')
    if require_unreserved:
        require(all(not row['present'] for row in summary['peaks'].values()), 'reserved backing substituted for ordinary unreserved child')
    require(summary['coverage']['heap']['value'] >= minimum_heap_pages
            and summary['coverage']['leaves']['value'] >= minimum_leaves, 'required observed coverage not reached')
    if simultaneous:
        require(any(row['heap_pages'] >= minimum_heap_pages and row['leaves'] >= minimum_leaves
                    for row in summary['coverage'].values()), 'no shared coherent checkpoint meets both thresholds')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('serial', type=Path)
    parser.add_argument('--boot', required=True)
    parser.add_argument('--pid', type=int, required=True)
    parser.add_argument('--inc', type=int, required=True)
    parser.add_argument('--minimum-heap-pages', type=int, required=True)
    parser.add_argument('--minimum-leaves', type=int, required=True)
    parser.add_argument('--simultaneous', action='store_true')
    args = parser.parse_args()
    try:
        summaries = read(args.serial.read_bytes(), args.boot)
        require((args.pid, args.inc) in summaries, 'expected incarnation is absent')
        summary = summaries[args.pid, args.inc]
        validate_subject(summary, args.minimum_heap_pages, args.minimum_leaves, simultaneous=args.simultaneous)
    except ValueError as error:
        parser.exit(1, f'region observer: {error}\n')
    print(json.dumps(dict(scope='validated instrumentation only; functional/source/hardware acceptance is separate',
                          summary=summary), sort_keys=True))


if __name__ == '__main__':
    main()
