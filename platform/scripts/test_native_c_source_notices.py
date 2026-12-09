#!/usr/bin/env python3
"""Every credit and origin line of a shipped Picolibc input survives in SOURCE-NOTICES.txt (#121).

Usage: python3 -I scripts/test_native_c_source_notices.py PICOLIBC_TARBALL PACKET [NOTICES]
Reads each shipped input from the pinned tarball, quotes its leading comments
as the packet records them, and requires every line there that names who did
the work or where the code came from (scripts/picolibc_notice_rules.py:
ATTRIBUTION, ORIGIN) to be a line of that file's notice in NOTICES (default:
the tracked provenance/linked-notices/native-c-197/picolibc/SOURCE-NOTICES.txt),
with shared texts expanded. It also requires each file's copyright lines.
"""
import hashlib
import json
import re
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import picolibc_notice_rules as rules  # noqa: E402

PIN = '64e8c412e1c40fa6eb1a72d2b5cdbcbfe6ceca4cbea454edbad54557ffc747fa'
COPYRIGHT = re.compile(r'copyright|\(c\)|©', re.I)


def notices(text):
    """{path: set of notice lines}, shared texts expanded."""
    shared, current = {}, None
    for block in re.split(r'^(?=== TEXT \d+$)', text, flags=re.M)[1:]:
        head, _, body = block.partition('\n')
        shared[head.split()[-1]] = body.rstrip('\n').split('\n')
    out, files, lines = {}, [], []
    body = text.split('REUSE-IgnoreStart', 1)[1].split('\n== TEXT ', 1)[0]

    def close():
        expanded = []
        for line in lines:
            m = re.fullmatch(r'\[followed by TEXT (\d+)\]', line)
            expanded += shared[m.group(1)] if m else [line]
        for path in files:
            out[path] = set(expanded)
    for line in body.split('\n'):
        if line.startswith('-- FILE '):
            if lines or current == 'notice':
                close()
                files, lines = [], []
            files.append(line.split()[2])
            current = 'files'
        elif files:
            lines.append(line)
            current = 'notice'
    if files:
        close()
    return out


def compare(name, data, source_header, carried):
    """(missing, credits): each credit or copyright line of the file's quoted
    leading comments that its carried notice lines lack, and the credit count."""
    missing, credits = [], 0
    for line in rules.quote(data, source_header):
        if rules.credit_line(line) or COPYRIGHT.search(line):
            credits += rules.credit_line(line)
            if line not in carried:
                missing.append(f'{name}: {line.strip()}')
    return missing, credits


def main():
    tarball, packet = Path(sys.argv[1]), Path(sys.argv[2])
    path = Path(sys.argv[3]) if len(sys.argv) > 3 else ROOT / 'provenance/linked-notices/native-c-197/picolibc/SOURCE-NOTICES.txt'
    assert hashlib.sha256(tarball.read_bytes()).hexdigest() == PIN
    carried = notices(path.read_text())
    inputs = {x['path']: x for x in json.loads((packet / 'source-inputs.json').read_text())}
    assert len(carried) == 1312 and set(carried) <= set(inputs), len(carried)
    missing, credits = [], 0
    with tarfile.open(tarball) as archive:
        for name, x in sorted(inputs.items()):
            if name not in carried or not x['source_header']:
                continue
            data = archive.extractfile(f'picolibc-1.8.12/{name}').read()
            assert hashlib.sha256(data).hexdigest() == x['sha256'], name
            lost, count = compare(name, data, x['source_header'], carried[name])
            missing += lost
            credits += count
    for line in missing:
        print('MISSING', line)
    print(f'NATIVE C SOURCE NOTICES {"REFUSED" if missing else "OK"} files={len(carried)} credit_lines={credits} missing={len(missing)}')
    return 1 if missing else 0


if __name__ == '__main__':
    sys.exit(main())
