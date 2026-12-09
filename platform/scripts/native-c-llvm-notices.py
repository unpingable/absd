#!/usr/bin/env python3
"""Write the LLVMSupport third-party notices for the #197 native C tools.

Usage: python3 -I scripts/native-c-llvm-notices.py WORKTREE LLVM_TARBALL MAPS_DIR
Reads the pinned llvm-project 18.1.8 tarball (sha256 checked against cxx/PIN)
and the relink link maps; writes verbatim copies and a generated NOTICES.txt
under provenance/linked-notices/native-c-197/llvm-support/.
"""
import os as _oracle_os
import sys as _oracle_sys

if not __debug__ or (not _oracle_sys.flags.ignore_environment and _oracle_os.environ.get("PYTHONOPTIMIZE")):
    raise SystemExit("native-c-llvm-notices: optimized Python is refused")
import hashlib, re, sys, tarfile
from pathlib import Path

root, tarball, maps = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
pin = [l.split('\t') for l in (root / 'cxx/PIN').read_text().splitlines() if l and not l.startswith('#')][0]
digest = hashlib.sha256(tarball.read_bytes()).hexdigest()
if digest != pin[4]:
    raise SystemExit(f'native-c-llvm-notices: tarball sha256 {digest} is not the cxx/PIN value {pin[4]}')
PFX = 'llvm-project-18.1.8.src/'
WANT = {
    # path: (line ranges, terms, component)
    'llvm/lib/Support/regcomp.c': ((1, 36), 'Spencer-94 AND BSD-3-Clause', 'Henry Spencer regex'),
    'llvm/lib/Support/regerror.c': ((1, 36), 'Spencer-94 AND BSD-3-Clause', 'Henry Spencer regex'),
    'llvm/lib/Support/regexec.c': ((1, 36), 'Spencer-94 AND BSD-3-Clause', 'Henry Spencer regex'),
    'llvm/lib/Support/regfree.c': ((1, 36), 'Spencer-94 AND BSD-3-Clause', 'Henry Spencer regex'),
    'llvm/lib/Support/regengine.inc': ((1, 36), 'Spencer-94 AND BSD-3-Clause', 'Henry Spencer regex'),
    'llvm/lib/Support/regex2.h': ((1, 36), 'Spencer-94 AND BSD-3-Clause', 'Henry Spencer regex'),
    'llvm/lib/Support/regex_impl.h': ((1, 36), 'Spencer-94 AND BSD-3-Clause', 'Henry Spencer regex'),
    'llvm/lib/Support/regutils.h': ((1, 36), 'Spencer-94 AND BSD-3-Clause', 'Henry Spencer regex'),
    'llvm/lib/Support/regstrlcpy.c': ((1, 17), 'ISC', 'OpenBSD strlcpy'),
    'llvm/lib/Support/xxhash.cpp': ((1, 33), 'BSD-2-Clause', 'xxHash'),
    'llvm/include/llvm/Support/xxhash.h': ((1, 33), 'BSD-2-Clause', 'xxHash'),
    'llvm/lib/Support/ConvertUTF.cpp': ((8, 44), 'LicenseRef-Unicode-DFS-2015-bundled', 'Unicode ConvertUTF'),
    'llvm/include/llvm/Support/ConvertUTF.h': ((8, 44), 'LicenseRef-Unicode-DFS-2015-bundled', 'Unicode ConvertUTF'),
    'llvm/lib/Support/UnicodeNameToCodepointGenerated.cpp': ((16, 63), 'Unicode-DFS-2016', 'Unicode character name data'),
    'llvm/lib/Support/MD5.cpp': ((1, 38), 'LicenseRef-llvm-MD5-Solar-Designer', 'MD5 (Solar Designer)'),
    'llvm/include/llvm/Support/MD5.h': ((1, 26), 'LicenseRef-llvm-MD5-Solar-Designer', 'MD5 (Solar Designer)'),
    'llvm/lib/Support/SHA1.cpp': ((8, 15), 'Apache-2.0 WITH LLVM-exception', 'SHA-1 (public-domain origin)'),
    'llvm/lib/Support/SHA256.cpp': ((8, 19), 'Apache-2.0 WITH LLVM-exception', 'SHA-256 (public-domain origin)'),
    'llvm/lib/Support/UnicodeCaseFold.cpp': ((1, 12), 'Apache-2.0 WITH LLVM-exception', 'Unicode case folding data'),
    'llvm/lib/TargetParser/CSKYTargetParser.cpp': ((1, 9), 'Apache-2.0 WITH LLVM-exception', 'legacy NCSA header'),
}
COPIES = {'llvm/lib/Support/BLAKE3/LICENSE': 'LICENSE-BLAKE3'}
WHOLE = 'llvm/lib/Support/COPYRIGHT.regex'  # quoted whole in NOTICES.txt
OBJECTS = {  # archive member -> the source WANT/COPIES cover
    'regcomp.c.o': 'llvm/lib/Support/regcomp.c', 'regerror.c.o': 'llvm/lib/Support/regerror.c',
    'regexec.c.o': 'llvm/lib/Support/regexec.c', 'regfree.c.o': 'llvm/lib/Support/regfree.c',
    'regstrlcpy.c.o': 'llvm/lib/Support/regstrlcpy.c', 'xxhash.cpp.o': 'llvm/lib/Support/xxhash.cpp',
    'blake3.c.o': 'llvm/lib/Support/BLAKE3/blake3.c', 'blake3_dispatch.c.o': 'llvm/lib/Support/BLAKE3/blake3_dispatch.c',
    'blake3_portable.c.o': 'llvm/lib/Support/BLAKE3/blake3_portable.c',
    'ConvertUTF.cpp.o': 'llvm/lib/Support/ConvertUTF.cpp', 'MD5.cpp.o': 'llvm/lib/Support/MD5.cpp',
    'SHA1.cpp.o': 'llvm/lib/Support/SHA1.cpp', 'SHA256.cpp.o': 'llvm/lib/Support/SHA256.cpp',
    'UnicodeNameToCodepointGenerated.cpp.o': 'llvm/lib/Support/UnicodeNameToCodepointGenerated.cpp',
    'UnicodeCaseFold.cpp.o': 'llvm/lib/Support/UnicodeCaseFold.cpp',
}
TERMS = {'llvm/lib/Support/BLAKE3/blake3.c': 'CC0-1.0 OR Apache-2.0 (Apache-2.0 taken)',
         'llvm/lib/Support/BLAKE3/blake3_dispatch.c': 'CC0-1.0 OR Apache-2.0 (Apache-2.0 taken)',
         'llvm/lib/Support/BLAKE3/blake3_portable.c': 'CC0-1.0 OR Apache-2.0 (Apache-2.0 taken)'}
data = {}
with tarfile.open(tarball) as archive:
    for name in list(WANT) + list(COPIES) + [p for p in TERMS] + [WHOLE]:
        data[name] = archive.extractfile(PFX + name).read()
out = root / 'provenance/linked-notices/native-c-197/llvm-support'
# Which tool links which covered member, from the maps (input-section lines).
linked = {}
for tool in ('cc1-fe-o0', 'llc', 'lld'):
    text = (maps / f'{tool}.map').read_text(errors='replace')
    for member in re.findall(r'lib/lib(?:LLVMSupport|LLVMTargetParser)\.a\(([^)]+)\):', text):
        if member in OBJECTS or member == 'CSKYTargetParser.cpp.o':
            linked.setdefault(member, set()).add(tool)
missing = sorted(set(OBJECTS) - set(linked))
if missing:
    raise SystemExit(f'native-c-llvm-notices: link maps do not show these objects: {missing}')
OBJECTS['CSKYTargetParser.cpp.o'] = 'llvm/lib/TargetParser/CSKYTargetParser.cpp'
lines = [
    'Third-party notices in LLVM 18.1.8 code linked into the ABSD native C tools',
    '/share/absd-clang/bin/cc1-fe-o0, llc and lld (#197 composition).',
    '',
    f'Generated from llvm-project-18.1.8.src.tar.xz (sha256 {digest}, cxx/PIN)',
    'and the relink link maps relink/bin/{cc1-fe-o0,llc,lld}.map of the materials whose',
    'BUILT-FROM is pinned by scripts/native_c.py. Every notice below is copied verbatim',
    'from the named lines of the named upstream file. The LLVM project\'s own terms',
    '(Apache-2.0 WITH LLVM-exception, with the legacy University of Illinois/NCSA text)',
    'are notices/llvm/LICENSE.TXT; libc++ and libc++abi are notices/libcxx and',
    'notices/libcxxabi. The upstream notices below are quoted, not this file\'s own',
    'licence statements.',
    'REUSE-IgnoreStart',
    '',
    '== CREDITS',
    'This software includes regular-expression code written by Henry Spencer',
    '(Copyright 1992, 1993, 1994 Henry Spencer) and derived from software',
    'contributed to Berkeley by Henry Spencer. It is an altered version: OpenBSD',
    'libc/regex as adapted by the LLVM project (llvm/lib/Support/reg*). The full',
    'Henry Spencer and University of California notice (llvm/lib/Support/COPYRIGHT.regex)',
    'is quoted whole below.',
    'This software includes xxHash, Copyright (C) 2012-2021 Yann Collet.',
    'This software includes BLAKE3 (llvm/lib/Support/BLAKE3).',
    'This software includes code from Unicode, Inc. (ConvertUTF and Unicode',
    'character name data); see the Unicode notices below.',
    '',
    '== BLAKE3 LICENCE ELECTION',
    'BLAKE3 is offered under CC0-1.0 or, alternatively, Apache-2.0',
    '(llvm/lib/Support/BLAKE3/LICENSE lines 1-2). ABSD takes Apache-2.0, the first of',
    'the two in the licence policy\'s preference order (provenance/config.toml',
    '[policy] prefer). Its full text is LICENSE-BLAKE3 beside this file.',
    '',
    '== LINKED OBJECTS (from the link maps)',
    'archive(member)\tupstream source\ttools\tterms',
]
for member in sorted(linked, key=str.lower):
    src = OBJECTS[member]
    archive = 'libLLVMTargetParser.a' if 'TargetParser' in src else 'libLLVMSupport.a'
    terms = TERMS.get(src) or WANT[src][1]
    lines.append(f'{archive}({member})\t{src}\t{",".join(sorted(linked[member]))}\t{terms}')
lines += ['', 'Headers compiled into those objects whose notices are also given below:',
          'llvm/include/llvm/Support/{xxhash.h,ConvertUTF.h,MD5.h}; regex2.h, regex_impl.h,',
          'regutils.h and regengine.inc in llvm/lib/Support.']
lines += ['', f'== NOTICE {WHOLE} whole file (sha256 {hashlib.sha256(data[WHOLE]).hexdigest()}): Henry Spencer regex']
lines += data[WHOLE].decode('utf-8').rstrip('\n').split('\n')
for src, ((a, b), terms, component) in WANT.items():
    body = data[src].decode('utf-8').split('\n')[a - 1:b]
    lines += ['', f'== NOTICE {src} lines {a}-{b} (sha256 {hashlib.sha256(data[src]).hexdigest()}): {component}']
    lines += body
lines += ['', 'REUSE-IgnoreEnd', '']
notices = '\n'.join(lines).encode('utf-8')
# Everything is computed, checked and encoded; only now is anything written.
out.mkdir(parents=True, exist_ok=True)
for src, dst in COPIES.items():
    (out / dst).write_bytes(data[src])
(out / 'NOTICES.txt').write_bytes(notices)
for f in sorted(out.iterdir()):
    print(hashlib.sha256(f.read_bytes()).hexdigest(), f.relative_to(root))
