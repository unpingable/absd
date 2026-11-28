"""Rejoin file-server records that init's console arbiter split for display.

Kernel user/src/console_lines.rs (e8adedc, docs/superpowers/specs/
2026-11-06-console-worker-lines-design.md) forwards logger and file-server
output to the serial console as whole lines with two documented exceptions:

- before an atomic init or worker frame (`EXTERNAL OUTPUT ...`), at EOF, on a
  read error and before local presentation, a pending fragment is closed with
  `` [console partial]`` and a newline;
- at 224 rendered bytes a fragment is closed with
  `` [console limit; continued]`` and a newline.

The rest of that source line is the next line the same producer forwards.
Per-producer byte order is kept, but stream identity is not shown, so frames,
kernel writes and other producers' lines and fragments can sit between the
pieces. Init's 256-byte pipe reads make the cut point depend on the bytes
before the record, so a given boot can split the same record every time.

The arbiter is presentation, not a readiness channel. A host instrument that
reads a record from it rejoins a record only when exactly one choice of the
lines after the fragment completes a line that fully matches that record's
grammar. Otherwise the
fragment stays as it is: a caller sees the record as unavailable, never as
an older complete line.
"""
import re
import fsd_capacity

PARTIAL = " [console partial]"
CONTINUED = " [console limit; continued]"
MARKERS = (PARTIAL, CONTINUED)
# Lines searched after a fragment for its continuation, and the most
# fragments one record may have been cut into before its final piece.
WINDOW = 400
MAX_PIECES = 3

# Complete grammars of the file server's console records (ssh/src/fsd_server.rs).
GRAMMARS = {
    "LOGD COLLECTED": re.compile(r"LOGD COLLECTED boot=[0-9a-f]{32} written=\d+ flushed=\d+"),
    "FSD CAPACITY": fsd_capacity.complete_for_join,
    "FSD FAILED": re.compile(r"FSD FAILED boot identity: -?[0-9]+"),
    "FSD READY": re.compile(
        r"FSD READY channels=\d+ slots=\d+ fs_seq=\d+ formatted=(?:true|false) fs_objects=\d+"),
    "FSD RECOVERY": re.compile(r"FSD RECOVERY seq=\d+ streak=\d+ previous=\w+"),
    "FSD FINALIZED": re.compile(r"FSD FINALIZED boot=[0-9a-f]{32}"),
}


def fragment(line):
    """The displayed bytes of a closed fragment, or None for a whole line."""
    line = line.rstrip("\r")
    for marker in MARKERS:
        if line.endswith(marker):
            return line[:-len(marker)]
    return None


def _starts(head, prefix):
    # A cut can fall inside the record's name itself.
    return head.startswith(prefix) or (head != "" and prefix.startswith(head))


def _joins(lines, start, head, prefix, grammar, taken, pieces):
    """Every way the lines after a fragment complete `head` into the record."""
    found = []
    for j in range(start, min(len(lines), start + WINDOW)):
        if j in taken:
            continue
        line = lines[j]
        if line.startswith(prefix):
            # The producer's next record of this kind: the continuation, which
            # it forwarded first, cannot come after it.
            break
        rest = fragment(line)
        if rest is None:
            if prefix in ("FSD CAPACITY", "FSD FAILED") and not line.strip():
                # A blank presentation line cannot prove a fragment ended.
                continue
            if (grammar(head + line) if callable(grammar) else grammar.fullmatch(head + line)):
                found.append((head + line, [j]))
        elif pieces < MAX_PIECES:
            for text, used in _joins(lines, j + 1, head + rest, prefix, grammar, taken | {j}, pieces + 1):
                found.append((text, [j] + used))
        if len(found) > 1:
            break
    return found


def scan(text, prefixes=None):
    """Lines of `text` in order, with each split record named in `prefixes`
    (default: every record in GRAMMARS) rejoined in place of its first
    fragment and its continuation lines removed. A record fragment that
    cannot be rejoined is returned as `(None, line)`; every other line as
    `(line, line)`."""
    names = list(prefixes or GRAMMARS)
    lines = text.split("\n")
    # The text after the last newline is not a whole line yet (a log still
    # being written): never a candidate continuation.
    complete = lines[:-1]
    taken = set()
    out = []
    for i, line in enumerate(lines):
        if i in taken:
            continue
        head = fragment(line)
        kinds = [p for p in names if head is not None and _starts(head, p)]
        if not kinds:
            out.append((line, line))
            continue
        joins = [j for prefix in kinds
                 for j in _joins(complete, i + 1, head, prefix, GRAMMARS[prefix], taken, 1)]
        # Exactly one completion, or none: a cut inside a trailing number can
        # be completed by more than one later line (even an empty one), and
        # guessing would report a wrong value.
        if len(joins) == 1:
            taken.update(joins[0][1])
            out.append((joins[0][0], line))
        else:
            out.append((None, line))
    return out


def rejoin(text, prefixes=None):
    """`text` with split records rejoined; unjoinable fragments unchanged."""
    return "\n".join(line if line is not None else raw for line, raw in scan(text, prefixes))


def records(text, prefix):
    """Every `prefix` record in order, rejoined where it was split; None
    marks a fragment of one that cannot (yet) be rejoined."""
    if prefix not in GRAMMARS:
        return [line for line in text.splitlines() if line.startswith(prefix + " ")]
    found = []
    for line, raw in scan(text, [prefix]):
        if line is None:
            found.append(None)
        elif line.startswith(prefix + " "):
            found.append(line)
    return found
