#!/usr/bin/env python3
"""The Picolibc label texts the native C share and host SDK carry are the reviewed ones (#121).

Every == LABEL section of provenance/linked-notices/native-c-197/picolibc/LABELS.txt
hashes to its row of provenance/picolibc-labels-sdk-native.tsv, every shipped
label has a row, and the owner's 2026-11-12 text conditions hold verbatim.
"""
import csv
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TABLE = ROOT / 'provenance/picolibc-labels-sdk-native.tsv'
LABELS = ROOT / 'provenance/linked-notices/native-c-197/picolibc/LABELS.txt'


def sections(text):
    out, label, body = {}, None, []
    for line in text.split('\n'):
        if line.startswith('== LABEL '):
            label, body = line[len('== LABEL '):], []
        elif label is not None and line == '':
            out[label], label = '\n'.join(body) + '\n', None
        elif label is not None:
            body.append(line)
    return out


def main():
    rows = {r['LABEL']: r for r in csv.DictReader(
        (l for l in TABLE.read_text().splitlines() if not l.startswith('#')), delimiter='\t')}
    carried = sections(LABELS.read_text())
    assert carried, 'no label sections'
    for label, text in carried.items():
        row = rows.get(label)
        assert row, f'{label}: shipped label without a decision row'
        assert row['STATUS'] != 'not-shipped', f'{label}: recorded not-shipped but carried'
        assert hashlib.sha256(text.encode()).hexdigest() == row['QUOTED_SHA256'], f'{label}: text differs from the reviewed bytes'
    for label, row in rows.items():
        if row['STATUS'] != 'not-shipped':
            assert label in carried, f'{label}: decided for these archives but its text is not carried'
    assert 'Other-20' not in carried and rows['Other-20']['STATUS'] == 'not-shipped'
    # Owner conditions, 2026-11-12: the exact words, not a template.
    assert 'notice unmodified, this list of conditions' in carried['BSD2-11']
    assert '(the\n Software"), to deal' in carried['Other-14'], 'Other-14 malformed opening quote not verbatim'
    assert 'in this position and unchanged.' in carried['BSD3-34']
    assert "NO EXPRESS OR IMPLIED LICENSES TO ANY PARTY'S PATENT RIGHTS ARE\n GRANTED BY THIS LICENSE." in carried['BSD3-9']
    assert rows['BSD3-9']['SPDX'] == 'BSD-3-Clause-Clear' and rows['BSD3-9']['STATUS'] == 'accepted-2026-11-12'
    for label in ('Other-2',):
        assert rows[label]['SPDX'] not in ('CC0-1.0', '0BSD')
    # SOURCE-NOTICES.txt: every shared-text reference resolves, every shared text is used.
    import re
    sources = (ROOT / 'provenance/linked-notices/native-c-197/picolibc/SOURCE-NOTICES.txt').read_text()
    used = set(re.findall(r'^\[followed by TEXT (\d+)\]$', sources, re.M))
    quoted = set(re.findall(r'^== TEXT (\d+)$', sources, re.M))
    assert used and used == quoted, (sorted(used ^ quoted))
    print(f'NATIVE C LABELS OK labels={len(carried)} rows={len(rows)} shared_texts={len(quoted)}')


if __name__ == '__main__':
    main()
