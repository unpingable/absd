"""Narrow reader for src/bin/sysinfo.rs's existing labeled text.

Unknown extra lines are presentation additions, not a schema change. A complete
reply still needs every source used by the matrices. The sole admitted capacity
refusal is the net-fsd fixture's missing Diagnostics READ grant, status 1.
"""
import re

CAPACITY_REFUSED = 'limits: unknown (kernel capacity query refused: -1)'
PATTERNS = {
 'release': r'release: (?P<id>[a-z0-9.-]+) \(kernel_abi (?P<kernel_abi>[0-9]+), fsd_protocol (?P<fsd_protocol>[0-9]+), fs_format (?P<fs_format>[0-9]+), app_abi (?P<app_abi>[0-9]+)\)',
 'boot': r'boot: (?P<id>[0-9a-f]{32}), up (?P<days>[0-9]+) days (?P<hours>[01][0-9]|2[0-3]):(?P<minutes>[0-5][0-9]):(?P<seconds>[0-5][0-9]) \((?P<ticks>[0-9]+) ticks\)',
 'memory': r'memory: (?P<free_kib>[0-9]+) KiB free, (?P<allocated_kib>[0-9]+) KiB allocated \((?P<free_frames>[0-9]+) \+ (?P<allocated_frames>[0-9]+) frames of 4096 bytes(?:, allocation limit (?P<allocation_limit>[0-9]+))?\)',
 'kernel': r'kernel: (?P<process_slots>[0-9]+) process slots, (?P<handles>[0-9]+) handles, (?P<pipes>[0-9]+) pipes, (?P<cells>[0-9]+) cells',
 'limits': r'limits: (?P<processes>[0-9]+) processes, (?P<handles_per_process>[0-9]+) handles/process, (?P<spawn_transfers>[0-9]+) spawn transfers, (?P<pipes>[0-9]+) pipes, (?P<cells>[0-9]+) cells',
 'filesystem': r'filesystem: absd:(?P<id>[0-9a-f]{16}), (?P<total_kib>[0-9]+) KiB, (?P<used_kib>[0-9]+) KiB used \((?P<percent>[0-9]|[1-9][0-9]|100)%\), (?P<free_kib>[0-9]+) KiB free, commit (?P<commit>[0-9]+)',
}
PATTERNS = {label: re.compile(pattern) for label, pattern in PATTERNS.items()}


def _line(label, text):
    if not isinstance(text, str):
        return None
    if re.search(r'\b(?:unknown|refused)\b', text):
        return None
    match = PATTERNS[label].fullmatch(text)
    if match is None:
        return None
    try:
        fields = {name: value if name == 'id' or value is None else int(value)
                  for name, value in match.groupdict().items()}
    except ValueError:
        return None
    fields['line'] = text
    return fields


def memory(line):
    return _line('memory', line)


def kernel(line):
    return _line('kernel', line)


def mask_handles(line, replacement=''):
    """Existing census comparison with just the handle count masked."""
    match = PATTERNS['kernel'].fullmatch(line) if isinstance(line, str) else None
    if match is None:
        return line
    return line[:match.start('handles')] + replacement + line[match.end('handles') + len(' handles'):]


def read(rc, out, err, *, file_server=True):
    if err or not isinstance(out, bytes) or not out.endswith(b'\n'):
        return None
    try:
        lines = out.decode('utf-8').split('\n')[:-1]
    except UnicodeDecodeError:
        return None
    known = {}
    labels = set()
    for line in lines:
        label, separator, _value = line.partition(':')
        if separator:
            if label in labels:
                return None
            labels.add(label)
        if label not in PATTERNS:
            continue
        known[label] = line
    if set(known) != set(PATTERNS):
        return None
    denied = known['limits'] == CAPACITY_REFUSED
    # All current matrix callers boot net-fsd without Diagnostics READ. The
    # text cannot establish a future caller's grant; a changed boot contract
    # must revisit this shared status-1 admission.
    if rc != (1 if denied or not file_server else 0):
        return None
    result = {}
    for label, line in known.items():
        if label == 'limits' and denied:
            result[label] = {'line': line, 'refused': -1}
        elif not file_server and (label, line) in (
                ('release', 'release: no file server serves this process'),
                ('filesystem', 'filesystem: no file server channel')):
            result[label] = {'line': line, 'unavailable': True}
        else:
            result[label] = _line(label, line)
            if result[label] is None:
                return None
    if not file_server and not all(result[label].get('unavailable') for label in ('release', 'filesystem')):
        return None
    return result


def measured_lines(rc, out, err):
    result = read(rc, out, err)
    return (result['memory']['line'], result['kernel']['line']) if result else None
