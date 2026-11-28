"""One named-field SERVED CAPACITY reader for contain and agent-exec.

Whole displayed lines only; malformed/new unresolved records never fall back
onto an older sample. Unknown fields are retained as text. In particular,
fs_settlement is an observation, with no value treated as effect settlement.
"""
import re

PREFIX = 'SERVED CAPACITY'
REQUIRED = ('accepted_reclaimed', 'slots', 'pool', 'net_sockets', 'net_closing',
            'processes', 'handles', 'pipes', 'cells', 'frames', 'heap_pages_peak')
OPTIONAL = ('heap_free_pages',)


def parse(line, *, require_link=False):
    if not isinstance(line, str) or '\n' in line or '\r' in line.rstrip('\r'):
        raise ValueError('not one SERVED capacity line')
    words = line.removesuffix('\r').split(' ')
    if words[:2] != ['SERVED', 'CAPACITY']:
        raise ValueError('wrong SERVED capacity prefix')
    fields = {}
    for word in words[2:]:
        key, sep, value = word.partition('=')
        if not sep or not re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*', key) or not value or '=' in value or re.search(r'\s', value):
            raise ValueError('malformed SERVED capacity field')
        if key in fields:
            raise ValueError('duplicate SERVED capacity field: ' + key)
        fields[key] = value
    if not re.fullmatch(r'[0-9a-f]{32}', fields.get('boot', '')):
        raise ValueError('invalid SERVED capacity boot')
    for key in REQUIRED + OPTIONAL:
        if key not in fields:
            if key in REQUIRED:
                raise ValueError('missing SERVED capacity field: ' + key)
            fields[key] = None
        elif not re.fullmatch(r'[0-9]+', fields[key]):
            raise ValueError('invalid SERVED capacity counter: ' + key)
        else:
            fields[key] = int(fields[key])
    link = fields.get('link')
    if link is not None and link not in ('up', 'down', 'unknown'):
        raise ValueError('invalid SERVED capacity link')
    if require_link and link is None:
        raise ValueError('missing SERVED capacity link')
    fields['link'] = link
    return fields


def records(text, *, require_link=False):
    # A record after the last newline is still being written. It is unavailable (None), never parsed: a cut
    # inside a number would read as a smaller value. Steward decision 20261121T0450 (guest-wait-lines).
    rows = []
    lines = text.split('\n')
    for index, line in enumerate(lines):
        if not re.match(r'^SERVED CAPACITY(?:\s|$)', line):
            continue
        if index == len(lines) - 1:
            rows.append(None)
            continue
        try:
            rows.append(parse(line, require_link=require_link))
        except ValueError:
            rows.append(None)
    return rows


def latest(text, *, require_link=False):
    rows = records(text, require_link=require_link)
    return rows[-1] if rows else None


def count(text):
    return sum(row is not None for row in records(text))
