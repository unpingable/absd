#!/usr/bin/env python3
"""Write the Picolibc 1.8.12 notices for the native C share (#121).

Usage: python3 -I scripts/native-c-picolibc-notices.py WORKTREE PACKET PICOLIBC_TARBALL [--sources]
Labels: each COPYING.picolibc label text (packet texts/*.dep5, byte for byte)
met by an input of a shipped member or header. --sources also writes
SOURCE-NOTICES.txt: each shipped input's own leading notice, verbatim,
re-verified against the pinned tarball. The rand48 family (owner 2026-11-12)
is excluded: its ten objects are not shipped.
"""
import os as _oracle_os
import sys as _oracle_sys

if not __debug__ or (not _oracle_sys.flags.ignore_environment and _oracle_os.environ.get("PYTHONOPTIMIZE")):
    raise SystemExit("native-c-picolibc-notices: optimized Python is refused")
import collections, hashlib, json, re, sys, tarfile
from pathlib import Path
root, packet, tarball = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
sources_too = '--sources' in sys.argv
PIN = '64e8c412e1c40fa6eb1a72d2b5cdbcbfe6ceca4cbea454edbad54557ffc747fa'
if hashlib.sha256(tarball.read_bytes()).hexdigest() != PIN:
    raise SystemExit('native-c-picolibc-notices: Picolibc tarball sha256 is not the pinned value')
DROPPED = {f'libc.a:libc_stdlib_{n}.c.o' for n in
           ('drand48', 'erand48', 'jrand48', 'lcong48', 'lrand48', 'mrand48', 'nrand48', 'seed48', 'srand48', 'rand48')}
inputs = json.loads((packet / 'source-inputs.json').read_text())
# Only inputs every use of which is a dropped object leave (picolibc.h.in, the
# generated picolibc.h's template, has no object and stays).
shipped = [x for x in inputs if x['installed_headers'] or not x['objects'] or set(x['objects']) - DROPPED]
excluded = sorted(x['path'] for x in inputs if x not in shipped)
labels = sorted({x['label'] for x in shipped})
meta = {l['label']: l for l in json.loads((packet / 'labels.json').read_text())}
out = root / 'provenance/linked-notices/native-c-197/picolibc'
texts = {label: (packet / 'texts' / f'{label}.dep5').read_bytes() for label in labels}
index = ['Picolibc 1.8.12 licence labels met by the ABSD native C share (#121)', '',
         f'Each == LABEL section below is the label\'s licence paragraph from COPYING.picolibc in the',
         f'pinned picolibc-1.8.12.tar.xz (sha256 {PIN}), byte for byte except trailing blank lines, as retained by the',
         '#121 licence-intake packet (native-dev-workflow-20261102/licence-intake/texts).',
         f'{len(shipped)} upstream inputs of the shipped libc.a members and installed headers meet these',
         f'{len(labels)} labels. Excluded with the rand48 family (owner 2026-11-12, not shipped): {", ".join(excluded)}.',
         '', 'label\tinputs\tmembers\tinstalled headers\ttext sha256']
for label in labels:
    xs = [x for x in shipped if x['label'] == label]
    members = {o for x in xs for o in x['objects']} - DROPPED
    heads = {h for x in xs for h in x['installed_headers']}
    digest = hashlib.sha256(texts[label]).hexdigest()
    index.append(f'{label}\t{len(xs)}\t{len(members)}\t{len(heads)}\t{digest}')
index += ['', 'The upstream licence texts below are quoted, not this file\'s own licence statements.',
          'REUSE-IgnoreStart']
for label in labels:
    index += ['', f'== LABEL {label}', texts[label].decode('utf-8').rstrip('\n')]
index += ['', 'REUSE-IgnoreEnd']
# With --sources, every shipped input is re-verified against the pinned tarball before anything is written.
verified = {}
if sources_too:
    with tarfile.open(tarball) as archive:
        by_path = {m.name.split('/', 1)[1]: m for m in archive if m.isfile()}
        for x in shipped:
            data = archive.extractfile(by_path[x['path']]).read()
            if hashlib.sha256(data).hexdigest() != x['sha256']:
                raise SystemExit(f"native-c-picolibc-notices: {x['path']} differs from its recorded sha256")
            verified[x['path']] = data
print('labels', len(labels), 'shipped inputs', len(shipped), 'excluded', excluded)
sys.path.insert(0, str(Path(__file__).resolve().parent))
import picolibc_notice_rules as rules  # noqa: E402  what of each leading comment is kept


# A licence body (a notice's lines from its first grant or disclaimer line to
# its end) that several notices carry byte for byte is quoted once.
GRANT = re.compile(r'^\W*(Redistribution|Permission|THIS SOFTWARE|This software is provided|Licensed under|'
                   r'Developed at|Use, modification|Copying and distribution|Freely redistributable)', re.I)


def split_body(notice):
    lines = notice.split('\n')
    at = next((i for i, line in enumerate(lines) if GRANT.match(line)), None)
    return (lines, None) if at is None else (lines[:at], '\n'.join(lines[at:]))


if sources_too:
    omitted = 0
    if True:  # inputs read and verified once, above, before any write
        groups = collections.defaultdict(list)
        for x in shipped:
            data = verified[x['path']]
            notice = ''
            if x['source_header']:
                # The packet joins the file's leading comment blocks with their
                # indentation stripped; quote the file's own lines instead and
                # keep the blocks scripts/picolibc_notice_rules.py keeps.
                quoted = rules.quote(data, x['source_header'])
                kept = rules.trimmed(quoted)
                omitted += len(quoted) - len(kept)
                notice = '\n'.join(kept)
            x = dict(x, notice=notice)
            groups[x['notice']].append(x)
    text = ['Picolibc 1.8.12: the leading notice of every upstream input of the shipped libc.a',
            'members and installed headers of the ABSD native C share (#121).',
            f'Generated from the pinned tarball (sha256 {PIN}) and the #121 licence-intake',
            'packet source-inputs.json; each notice is the file\'s leading comment blocks that',
            'carry copyright or licence words, a credit or an origin statement, quoted verbatim',
            '(blocks the file separates by code are joined; other documentation comments are omitted), from the files',
            'listed above it (sha256 of each file given). A licence text several notices carry',
            'byte for byte is quoted once at the end as == TEXT n; a notice ending',
            '"[followed by TEXT n]" is its own lines followed by that text\'s lines, exactly.',
            'Files with no leading notice are listed with',
            'the copyright COPYING.picolibc attributes to them. The upstream notices below are',
            'quoted, not this file\'s own licence statements.',
            'REUSE-IgnoreStart', '']
    uses = collections.Counter(split_body(h)[1] for h in groups if h)
    shared = {b: n for n, b in enumerate(sorted(b for b, k in uses.items() if b and k > 1), 1)}
    for header, xs in sorted(groups.items(), key=lambda kv: sorted(x['path'] for x in kv[1])[0]):
        for x in sorted(xs, key=lambda x: x['path']):
            text.append(f'-- FILE {x["path"]} sha256 {x["sha256"]} label {x["label"]}'
                        + ('' if header else f' (no leading notice; COPYING.picolibc: Copyright {x["copyright_fallback"]})'))
        if header:
            head, body = split_body(header)
            text.extend(head + [f'[followed by TEXT {shared[body]}]'] if body in shared else [header])
        text.append('')
    for body, n in sorted(shared.items(), key=lambda kv: kv[1]):
        text += [f'== TEXT {n}', body, '']
    text += ['REUSE-IgnoreEnd', '']
    source_notices = '\n'.join(text).encode('utf-8')
    print('notice groups', len(groups), 'shared texts', len(shared), 'documentation lines omitted', omitted,
          'bytes', len(source_notices))
labels_txt = ('\n'.join(index) + '\n').encode('utf-8')
# Everything is computed, checked and encoded; only now is anything written.
out.mkdir(parents=True, exist_ok=True)
(out / 'LABELS.txt').write_bytes(labels_txt)
if sources_too:
    (out / 'SOURCE-NOTICES.txt').write_bytes(source_notices)
