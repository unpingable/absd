#!/usr/bin/env python3
"""In-repo control for the Picolibc source-notice check (#121, W3 review (3)).

Runs the parser and comparison of scripts/test_native_c_source_notices.py and
the rules of scripts/picolibc_notice_rules.py on a synthetic notice file and
synthetic sources, with literal expected results: a retained attribution line,
an omitted attribution line, and a shared-text reference (kept and lost). No
pinned tarball or licence packet; those remain the release-preparation check.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import picolibc_notice_rules as rules  # noqa: E402
import test_native_c_source_notices as check  # noqa: E402

RETAINED = b'''/*
 * Copyright (c) 1994 Example Corp.
 * Written by Jane Example for Example Corp.
 * $FreeBSD: src/lib/libc/frob.c,v 1.1 1994/01/01 $
 */
/*
FUNCTION
<<frob>>---frobnicate
*/
int frob(void) { return 0; }
'''
OMITTED = b'''/*
 * Copyright (c) 1994 Example Corp.
 */
/*
 * Conversion to float by Ian Example, Example Support.
 */
float frobf(void) { return 0; }
'''
SHARED = b'''/*
 * Copyright (c) 1991 Example University.
 * Ported by the Example Group from 4.4BSD.
 * Redistribution permitted.
 */
int frobl(void) { return 0; }
'''

NOTICES = '''Synthetic control; quotes no upstream file.
REUSE-IgnoreStart

-- FILE a.c sha256 0 label X
/*
 * Copyright (c) 1994 Example Corp.
 * Written by Jane Example for Example Corp.
 * $FreeBSD: src/lib/libc/frob.c,v 1.1 1994/01/01 $
 */

-- FILE b.c sha256 0 label X
/*
 * Copyright (c) 1994 Example Corp.
 */

-- FILE c.c sha256 0 label X
/*
 * Copyright (c) 1991 Example University.
[followed by TEXT 1]

-- FILE d.c sha256 0 label X
/*
 * Copyright (c) 1991 Example University.
[followed by TEXT 2]

== TEXT 1
 * Ported by the Example Group from 4.4BSD.
 * Redistribution permitted.
 */

== TEXT 2
 * Redistribution permitted.
 */

REUSE-IgnoreEnd
'''


def header(data, lines):
    """The packet's leading-comment text: the file's first LINES lines."""
    return '\n'.join(data.decode().split('\n')[:lines])


def main():
    carried = check.notices(NOTICES)
    assert sorted(carried) == ['a.c', 'b.c', 'c.c', 'd.c'], sorted(carried)
    assert carried['c.c'] == {'/*', ' * Copyright (c) 1991 Example University.',
                              ' * Ported by the Example Group from 4.4BSD.',
                              ' * Redistribution permitted.', ' */', ''}, carried['c.c']
    assert ' * Ported by the Example Group from 4.4BSD.' not in carried['d.c'], carried['d.c']
    print('PARSER: four notices, shared TEXT 1 expanded into c.c, TEXT 2 into d.c')

    # Rules: credit, origin and RCS id; the generator's trim drops the
    # documentation block and keeps the notice block.
    assert rules.credit_line(' * Written by Jane Example for Example Corp.')
    assert rules.credit_line(' * Conversion to float by Ian Example, Example Support.')
    assert rules.credit_line(' * Ported by the Example Group from 4.4BSD.')
    assert not rules.credit_line(' * $FreeBSD: src/lib/libc/frob.c,v 1.1 1994/01/01 $')
    assert not rules.credit_line(' * Redistribution permitted.')
    quoted = rules.quote(RETAINED, header(RETAINED, 9))
    assert rules.trimmed(quoted) == RETAINED.decode().split('\n')[:5], rules.trimmed(quoted)
    assert rules.trimmed(rules.quote(OMITTED, header(OMITTED, 6))) == OMITTED.decode().split('\n')[:6]
    print('RULES: credit/origin lines literal; documentation block omitted by trim')

    cases = [
        ('a.c', RETAINED, 9, [], 1),
        ('b.c', OMITTED, 6, ['b.c: * Conversion to float by Ian Example, Example Support.'], 1),
        ('c.c', SHARED, 5, [], 1),
        ('d.c', SHARED, 5, ['d.c: * Ported by the Example Group from 4.4BSD.'], 1),
    ]
    for name, data, lines, missing, credits in cases:
        got = check.compare(name, data, header(data, lines), carried[name])
        assert got == (missing, credits), (name, got)
    print('COMPARE: retained attribution kept; omitted attribution MISSING; '
          'shared-text reference kept; shared text lacking the credit MISSING')
    print('NATIVE C SOURCE NOTICES CONTROL OK cases=4')


if __name__ == '__main__':
    main()
