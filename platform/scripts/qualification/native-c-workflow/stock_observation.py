"""Read a process bracket and the typed scratch listing in one SSH request."""
from itertools import groupby
import re

import evidence
from scratch_observation import find_arguments, regular_scratch_members


PS = "/bin/ps -A --json"


def command(workspace, after=False):
    if re.fullmatch(r"/home/operator/[a-z0-9-]+/program\.cc-[1-9][0-9]*", workspace) is None:
        raise ValueError("wrong compiler scratch path")
    find = " ".join(find_arguments(workspace))
    return " && ".join((find, PS) if after else (PS, find))


def read_bracket(workspace, data, shell, shell_incarnation, after=False):
    if not data.endswith(b"\n"):
        raise ValueError("incomplete process and scratch bracket")
    sections = [(prefix, b"".join(lines)) for prefix, lines in
                groupby(data.splitlines(keepends=True), key=lambda line: line[:1])]
    expected = [b"/", b"{"] if after else [b"{", b"/"]
    if [prefix for prefix, _ in sections] != expected:
        raise ValueError("unexpected process and scratch sections")
    process, scratch = (sections[1][1], sections[0][1]) if after else (sections[0][1], sections[1][1])
    members = sorted(regular_scratch_members(workspace, scratch))
    shells = [row for row in evidence.process_rows(process) if row["pid"] == shell]
    if len(shells) != 1 or shells[0].get("incarnation") != shell_incarnation:
        raise ValueError("primary shell incarnation changed")
    return dict(evidence.live_direct_child(process, shell), members=members,
                last_claim=evidence.last_claim(process))
