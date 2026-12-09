# Native C licence texts, read by their words (#121)

Record for the owner's 2026-11-12 directions 5 and 6. Sources: the pinned
picolibc-1.8.12.tar.xz (sha256 64e8c412...7fa, `c/picolibc/PIN`) and
llvm-project-18.1.8.src.tar.xz (sha256 0b58557a...2f2a, `cxx/PIN`); SPDX
License List 3.26.0 (`spdx/license-list-data` tag v3.26.0, `text/*.txt`, and
`spdx/license-list-XML` v3.26.0 for templates). Words were compared after
dropping comment leaders and whitespace. The LLVM sources compared are also
byte-identical to the retained build tree the tools were compiled from.

## Deprecated BSD-2-Clause-FreeBSD tags in Picolibc

SPDX deprecates `BSD-2-Clause-FreeBSD`; the gate's SPDX library reads it as
`BSD-2-Clause-Views`, whose text (sha256 cf2d8e08...) adds the sentence "The
views and conclusions contained in the software and documentation are those
of the authors and should not be interpreted as representing official
policies, either expressed or implied, of the copyright holders or
contributors." Every shipped Picolibc input was searched for an SPDX tag
other than BSD-2-Clause, BSD-3-Clause and Apache-2.0; three carry this one.
None contains the views sentence ("views and conclusions": 0 matches in each
file). Each has exactly the two BSD-2-Clause conditions (source retains the
notice, conditions and disclaimer; binary reproduces them in the
documentation) and the standard disclaimer, so each is read as
**BSD-2-Clause** (`[[licence_policy.tag_reading]]` in `provenance/config.toml`):

| File (label) | Tag line | Copyright | Words | Read as |
|---|---|---|---|---|
| `libc/include/machine/fenv-softfloat.h` (BSD2-1) | 2 | 2004-2011 David Schultz | conditions 1-2, disclaimer naming "the author and contributors" | BSD-2-Clause |
| `libc/include/sys/_timeval.h` (BSD2-1) | 2 | 2002 Mike Barcroft | conditions 1-2, disclaimer naming "the author and contributors" | BSD-2-Clause |
| `libc/include/sys/tree.h` (BSD2-4) | 6 | 2002 Niels Provos | conditions 1-2, disclaimer naming "the author" | BSD-2-Clause |

The other non-standard tag found is `BSD-3-Clause-Clear` in the five BSD3-9
files (`sys/mman.h`, `sys/statvfs.h`, `stdlib/at-quick-exit.c`,
`cxa-at-quick-exit.c`, `quick-exit.c`): that identifier matches its text,
including "NO EXPRESS OR IMPLIED LICENSES TO ANY PARTY'S PATENT RIGHTS ARE
GRANTED BY THIS LICENSE.", and is accepted by the owner (2026-11-12) with
that caveat.

## LLVMSupport texts against the SPDX forms (owner rulings 2026-12-03)

Owner decisions of 2026-12-03 (#121; lane record OWNER-DECISIONS-20261203.md),
each the owner's engineering and compliance reading, not a legal opinion:

- **Spencer-94 AND BSD-3-Clause**: accepted, retaining the required notices
  (NOTICES.txt, verbatim) and the documentation credit
  (docs/RELEASE-ACKNOWLEDGEMENTS.md).
- **Unicode ConvertUTF**: the bundled terms are accepted, but the text is not
  identified as `Unicode-DFS-2015`: SPDX's matching template for that
  identifier marks only the title omittable, and the bundled text also lacks
  the definitions paragraph, the "NOTICE TO USER" paragraph and the "COPYRIGHT
  AND PERMISSION NOTICE" heading. It is recorded as
  `LicenseRef-Unicode-DFS-2015-bundled`, which means exactly the text of
  ConvertUTF.cpp lines 8-44 as carried in NOTICES.txt.
- **MD5 (Solar Designer)**: `LicenseRef-llvm-MD5-Solar-Designer` accepted; the
  notices preserve the public-domain statement and the fallback
  redistribution grant verbatim.

The comparisons the rulings rest on:

**Spencer-94.** `llvm/lib/Support/COPYRIGHT.regex` (sha256 0424e57d...)
lines 3-22 are word-for-word the SPDX `Spencer-94` text (sha256 7fc18e76...):
no difference. The file adds an OpenBSD RCS line (`$OpenBSD: COPYRIGHT,v 1.3
2003/06/02 ...`) and, after a separator, the University of California 1994
BSD-3-Clause notice. The linked regex sources (`regcomp.c`, `regerror.c`,
`regexec.c`, `regfree.c`, and headers `regex2.h`, `regex_impl.h`,
`regutils.h`, `regengine.inc`, lines 1-36 each) carry the Henry Spencer and
University of California copyright with BSD-3-Clause terms, not the Spencer
text. Hence `Spencer-94 AND BSD-3-Clause`.

**Unicode-DFS-2015.** `llvm/lib/Support/ConvertUTF.cpp` lines 8-44 (and the
same words in `llvm/include/llvm/Support/ConvertUTF.h` lines 8-44) are
word-for-word the "COPYRIGHT AND PERMISSION NOTICE" part of the SPDX
`Unicode-DFS-2015` text (sha256 89e104c6...), from "Copyright (c) 1991-2015
Unicode, Inc." to the end. Missing from the bundled text: the agreement title,
the paragraph defining Unicode Data Files and Software, and the "NOTICE TO
USER" acceptance paragraph. The SPDX template marks only the title as
omittable (`titleText`); the other two paragraphs are not optional, so the
bundled text is not a complete Unicode-DFS-2015 match. Its terms (conditions
a-c and the advertising restriction) are the same words.

**MD5 (Solar Designer).** No SPDX identifier is recorded for it; it is not
mapped to MIT or any other licence. The shipped source carries the
public-domain dedication and its fallback redistribution grant:

    llvm/lib/Support/MD5.cpp:13  This software was written by Alexander Peslyak in 2001.  No copyright is
    llvm/lib/Support/MD5.cpp:14  claimed, and the software is hereby placed in the public domain.
    llvm/lib/Support/MD5.cpp:15  In case this attempt to disclaim copyright and place the software in the
    llvm/lib/Support/MD5.cpp:16  public domain is deemed null and void, then the software is
    llvm/lib/Support/MD5.cpp:17  Copyright (c) 2001 Alexander Peslyak and it is hereby released to the
    llvm/lib/Support/MD5.cpp:18  general public under the following terms:
    llvm/lib/Support/MD5.cpp:20  Redistribution and use in source and binary forms, with or without
    llvm/lib/Support/MD5.cpp:21  modification, are permitted.
    llvm/lib/Support/MD5.cpp:23  There's ABSOLUTELY NO WARRANTY, express or implied.

`MD5.cpp` sha256 44256f3d...; `llvm/include/llvm/Support/MD5.h` (sha256
b2d8b5ec...) carries the same grant at lines 13-23. MD5.cpp.o is linked into
cc1-fe-o0, llc and lld.
