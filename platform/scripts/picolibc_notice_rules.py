"""What of a Picolibc input's leading comments its carried notice keeps (#121).

Shared by scripts/native-c-picolibc-notices.py, which writes
SOURCE-NOTICES.txt, and scripts/test_native_c_source_notices.py, which checks
it against the pinned sources. A comment block is kept when any line of it
carries copyright or licence words, credits a named person or organisation,
or states where the code came from; other blocks (FUNCTION/SYNOPSIS
documentation, inline comments, bare RCS/SCCS ids) are omitted: no licence
asks for them.
"""
import re

NOTICE_WORDS = re.compile(r'copyright|\(c\)|©|licen[cs]|permission|permitted|redistribut|warrant|public domain|'
                          r'author|written by|developed|rights|contributed|SPDX|disclaim|as is', re.I)

# Credits (steward decision 2026-11-12, after TRIM-VERIFY.md): change notes
# naming who did the work, an e-mail address, a name with a date.
ATTRIBUTION = re.compile(
    r'\b(?:Conver(?:sion|ted)|Modifi(?:ed|cation)|[Aa]dapted|Added|Written|Contributed|Ported|Rearranged)\b'
    r'[^\n]*\b(?:by|from|of)\b'                                  # "Conversion to float by", "Modification from s_exp10.c"
    r'|\bModified \(m\)'                                         # "Modified (m) 2017 Thomas Wolff"
    r'|\b(?:Added|Written|Contributed|Ported) by\b'
    r'|\badapted\b[^\n]*\bby\b'
    r'|[\w.+-]+@[\w-]+(?:\.[\w-]+)+'                             # an e-mail address
    r'|\b[A-Z][a-z]+ [A-Z][a-z]+, \d{1,2}-[A-Z][a-z]{2}-\d{2}\b'  # "Andy Wilson, 2-Oct-89"
    r'|\b[A-Z][a-z]+ \d{1,2}[a-z]{3}\d{2}\b')                    # "Pesch 15apr92"

# Origin statements: where the code was taken or adapted from. A bare RCS id
# ("$FreeBSD: ... $", "$NetBSD: ... $") is not one.
ORIGIN = re.compile(r'\boriginally\b|\bFrom: |(?<!\$)\bFreeBSD: |\bstart with\b|\bfor Newlib\b|'
                    r'\bcreated by adapting\b|\bconverted to be\b|\bAdapted for\b', re.I)


def credit_line(line):
    return bool(ATTRIBUTION.search(line) or ORIGIN.search(line))


def notice_blocks(lines):
    """Comment blocks of a quoted notice, as lists of its lines."""
    blocks, current = [], []
    for line in lines:
        text = line.strip()
        if current and (text.startswith('/*') or text.startswith('//')) and (
                current[-1].strip().endswith('*/') or (current[-1].strip().startswith('//') and not text.startswith('//'))):
            blocks.append(current)
            current = []
        current.append(line)
    return blocks + ([current] if current else [])


def quote(data, source_header):
    """The file's own lines for the packet's leading-comment text: each packet
    line, in order, matched to the next file line containing it after
    stripping; a whole line is copied with its bytes, a comment sharing its
    line with code as the comment alone."""
    lines = data.decode('utf-8').split('\n')
    at, quoted = 0, []
    for want in source_header.split('\n'):
        while at < len(lines) and want.strip() not in lines[at]:
            at += 1
        if at >= len(lines):
            raise ValueError(want)
        quoted.append(lines[at] if lines[at].strip() == want.strip() else want.strip())
        at += 1
    return quoted


def trimmed(quoted):
    """The kept blocks' lines, in order."""
    return [line for block in notice_blocks(quoted)
            if NOTICE_WORDS.search('\n'.join(block)) or any(credit_line(l) for l in block) for line in block]
