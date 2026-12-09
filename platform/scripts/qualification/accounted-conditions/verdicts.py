"""Pure verdicts for the accounted-default owner conditions 4 and 5
(owner GO 2026-11-29). No acquisition here: drive.py records the raw
bytes and calls these. Every function raises Refused (a FAIL: the product
did something the claim excludes) or Indeterminate (the observation cannot
decide: no credit, no defect), or returns a short detail string.

Inputs are the raw texts the stock route already exposes:
- `children`: the SSH SESSION CHILD rows sshd printed in the cell's window
  (ssh/src/absd.rs, the accounted form);
- `spawns`: the kernel's own `SPAWN OK pid= parent= program=` serial lines in
  the same window;
- `lines`: sshd's combined worker output (init's EXTERNAL OUTPUT), one row
  per entry;
- SERVED CAPACITY rows (scripts/served_capacity.py), which sshd prints once
  per new reclaim count when it is quiescent (no slot, no pending start, no
  ending, no closing socket, no pool session).
"""
import re

# The std message for -2015 (patches/rust-1.95.0-absd-std.patch).
AUTH_MESSAGE = b"this process has no spawn right: it was started without one (see process(7))"
AUTH_PREFIX = b"SPAWN-GUIDANCE kind=PermissionDenied message="
AUTH_CONTROL_STDERR = b"SPAWN-GUIDANCE unexpected child completion\n"
# The std message for -2016, as absd-sh frames a refused stage (sh/src/lib.rs).
LIMIT_MESSAGE = (b"this session is at its limit of 8 processes, counting its shell: "
                 b"wait for one to end (see process(7))")
LIMIT_STDERR = b"absd-sh: cat: cannot run: " + LIMIT_MESSAGE + b"\n"
# The other session ceilings' messages: a different ceiling is not this claim.
OTHER_CEILINGS = (b"at its limit of 8 file-server leases", b"at its limit of 24 pipes",
                  b"another program in this session is starting")
SESSION_PROCESS_LIMIT = 8
STATUS_REFUSED = 126

CHILD = re.compile(r"SSH SESSION CHILD pid=([1-9][0-9]*) spawn_right=(true|false) argv0=(\S+) "
                   r"fs_mode=accounted spares=\[\] spawn_source=(kernel|decided) control=(true|false)")
ANY_CHILD = re.compile(r"SSH SESSION CHILD ")
SPAWN = re.compile(r"SPAWN OK pid=([0-9]+) parent=([0-9]+) program=(\S+)")

# Settlement: exact counters, and the frames-only allowance of the existing
# census ruling (scripts/cports-matrix.py STEP_BOUND, cumulative per boot).
EXACT = ("slots", "pool", "net_sockets", "net_closing", "processes", "handles", "pipes", "cells")
FRAMES_STEP_BOUND = 5


class Refused(Exception):
    """FAIL: an observation the claim excludes."""


class Indeterminate(Exception):
    """No verdict: the observation is incomplete or raced."""


def require(ok, text):
    if not ok:
        raise Refused(text)


def children(text):
    """Every SSH SESSION CHILD row; a row that is not the accounted form is
    returned as None so a legacy or malformed row can never pass."""
    rows = []
    for line in text.splitlines():
        if ANY_CHILD.match(line):
            m = CHILD.fullmatch(line.rstrip("\r"))
            rows.append(None if m is None else dict(pid=int(m[1]), spawn_right=m[2] == "true", argv0=m[3],
                                                    source=m[4], control=m[5] == "true"))
    return rows


def spawns(serial):
    """Complete kernel spawn lines only (a torn last line is not read)."""
    serial = serial[:serial.rfind("\n") + 1]
    return [(int(p), int(q), prog) for p, q, prog in SPAWN.findall(serial)]


def started_by(born, parent):
    """The distinct children the kernel started for `parent`. A repeated
    record of one start is refused, never counted twice."""
    stage = [s for s in born if s[1] == parent]
    pids = [s[0] for s in stage]
    require(len(set(pids)) == len(pids), f"duplicated kernel start records for parent {parent}: {stage}")
    return stage


def one_child(rows, argv0, spawn_right):
    require(len(rows) == 1, f"want one session child, got {rows}")
    row = rows[0]
    require(row is not None, "session child row is not the accounted form")
    require(row["argv0"] == argv0 and row["spawn_right"] is spawn_right and row["source"] == "kernel",
            f"wrong session child {row}")
    return row


def missing_authority(rc, out, err, rows, born):
    """Cond 4, missing authority: the SFTP-slot program (no spawn right in
    the accounted default) asks std for one ordinary child and gets the
    PermissionDenied process(7) guidance; the kernel starts nothing for it."""
    if type(rc) is not int or rc == 255:
        raise Indeterminate(f"client transport rc={rc}")
    child = one_child(rows, "/bin/absd-sftp", False)
    require(not child["control"], "the SFTP slot holds a control channel")
    require(rc == 0 and err == b"", f"rc={rc} stderr={err[-200:]!r}")
    require(out == AUTH_PREFIX + AUTH_MESSAGE + b"\n", f"stdout={out[-300:]!r}")
    mine = [s for s in born if s[0] == child["pid"]]  # its own start, once (a repeat refuses)
    require(len(mine) == 1, f"the probe's own kernel start not seen exactly once: {born}")
    grand = started_by(born, child["pid"])
    require(not grand, f"the kernel started a child for a process without the right: {grand}")
    return f"pid={child['pid']}"


def authority_control(rc, out, err, rows, born):
    """Positive control for the same probe bytes: started by a direct exec,
    which holds the right in the accounted default, the same request starts
    /bin/echo. Shows the probe really asks and only the right differs."""
    if type(rc) is not int or rc == 255:
        raise Indeterminate(f"client transport rc={rc}")
    child = one_child(rows, "/bin/absd-sftp", True)
    require(rc == 2 and out == b"" and err == AUTH_CONTROL_STDERR, f"rc={rc} out={out!r} err={err!r}")
    grand = started_by(born, child["pid"])
    require(len(grand) == 1, f"want exactly one child of the probe, got {grand}")
    return f"pid={child['pid']} child={grand[0][0]}"


def pipeline(stages):
    require(type(stages) is int and 2 <= stages <= 16, "bad stage count")
    return " | ".join(["cat"] * stages)


def ceiling_control(rc, out, err, rows, born, payload, stages=SESSION_PROCESS_LIMIT - 1):
    """The shell plus `stages` cats is exactly the stated limit: it runs."""
    if type(rc) is not int or rc == 255:
        raise Indeterminate(f"client transport rc={rc}")
    shell = one_child(rows, "/bin/absd-sh", True)
    require((rc, out, err) == (0, payload, b""), f"rc={rc} out={out[-200:]!r} err={err[-300:]!r}")
    stage = started_by(born, shell["pid"])
    require(len(stage) == stages, f"want {stages} stages started by the shell, got {len(stage)}")
    return f"shell={shell['pid']} stages={len(stage)}"


def exhaustion(rc, out, err, rows, born, stages=SESSION_PROCESS_LIMIT):
    """Cond 4, resource exhaustion: one more stage than the ceiling allows is
    refused with the message naming the process ceiling, and the shell had
    started exactly the stages that fit (shell + 7 = 8)."""
    if type(rc) is not int or rc == 255:
        raise Indeterminate(f"client transport rc={rc}")
    shell = one_child(rows, "/bin/absd-sh", True)
    if any(text in err for text in OTHER_CEILINGS):
        raise Indeterminate(f"another ceiling was reached first: {err[-300:]!r}")
    require(rc == STATUS_REFUSED and out == b"" and err == LIMIT_STDERR, f"rc={rc} out={out!r} err={err[-400:]!r}")
    stage = started_by(born, shell["pid"])
    require(len(stage) == stages - 1, f"the refusal came after {len(stage)} started stages, not {stages - 1}")
    return f"shell={shell['pid']} started={len(stage)}"


def no_contradiction(lines):
    """FAIL, whatever the close evidence, when a request carries a row only a
    queued start can print together with any row only a promoted start can.

    From ssh/src/start_owner.rs: `Pending::cancel` prints `DEQUEUED id=N` and
    then `SETTLED id=N outcome=cancelled queued=true` only while the start is
    still in `waiting`; PROMOTED, PENDING, CANCEL, REFUSED, RETIRED and any
    other SETTLED come from the promoted job. So either queue-only row next to
    any job row of the same request contradicts itself. (CANCEL and
    `outcome=cancelled` without queued=true are the promoted start's own
    cancellation, which this cell does not credit; alone they stay
    INDETERMINATE in `queued_cancel`.)"""
    row = re.compile(r"SSH SESSION START (\w+) id=([1-9][0-9]*)(?: (.*))?")
    moves = {}
    for line in lines:
        if m := row.fullmatch(line):
            moves.setdefault(m[2], []).append(line)
    for request, seen in moves.items():
        queue_only = (f"SSH SESSION START DEQUEUED id={request}",
                      f"SSH SESSION START SETTLED id={request} outcome=cancelled queued=true")
        if any(r in queue_only for r in seen):
            job = [r for r in seen if r not in queue_only and not r.startswith("SSH SESSION START QUEUED ")]
            require(not job, f"request {request} both cancelled in the queue and moved: {seen}")


def queued_cancel(lines, command, action):
    """Cond 5, cancellation: the selected request was queued, its owned
    client transport was closed while it was still queued, and sshd
    dequeued it, settled it cancelled with queued=true and retired the
    pending start; nothing else happened on that connection. A port of the
    independently accepted R2 adjudicator (crow-accounted-queued-cancel-stock-02)
    from J1 tuples to the route's combined worker rows.

    `lines`: the cell window's rows (from the attempt's mark). `action`:
    fence (rows observed when the close was sent), close_ns, queue_seen_ns,
    client_exit_ns, client_rc. A promotion alone is Indeterminate; a promotion
    together with cancellation rows is a FAIL (contradictory trace)."""
    quoted = '"' + command.replace("\\", "\\\\").replace('"', '\\"') + '"'
    admitted = re.compile(r"sshd: conn ([1-9][0-9]*): exec " + re.escape(quoted) + r" admitted; starting")
    found = [(i, m) for i, row in enumerate(lines) if (m := admitted.fullmatch(row))]
    if len(found) != 1:
        raise Indeterminate(f"selected request admitted {len(found)} times")
    at, m = found[0]
    conn = int(m[1])
    fence = action["fence"]
    require(type(fence) is int and at < fence <= len(lines), "the close was not after the admission")
    queue = re.fullmatch(r"SSH SESSION START QUEUED id=([1-9][0-9]*) ahead=[1-9][0-9]*", lines[at - 1]) if at else None
    if queue is None:
        raise Indeterminate("the selected request was not queued (no QUEUED row just before its admission)")
    request = int(queue[1])
    prefix = f"sshd: conn {conn}: "
    activity = [row for row in lines if row.startswith(tuple(prefix + k for k in ("exec ", "shell ", "sftp subsystem ")))]
    require(activity == [lines[at]], f"other request activity on conn {conn}: {activity}")
    auth = sum(row == prefix + "authenticated class=Ordinary" for row in lines[:at])
    if auth != 1:
        raise Indeterminate(f"conn {conn} authentication rows before admission: {auth}")
    own = re.compile(r"SSH SESSION START (\w+) id=" + str(request) + r"(?: |$)")
    rows = [(i, row) for i, row in enumerate(lines) if own.match(row) and i != at - 1]
    dequeued = f"SSH SESSION START DEQUEUED id={request}"
    cancelled = f"SSH SESSION START SETTLED id={request} outcome=cancelled queued=true"
    cancel_rows = [(i, row) for i, row in rows if row in (dequeued, cancelled)]
    other = [row for _, row in rows if row not in (dequeued, cancelled)]
    if other:
        # Cancellation evidence together with a promotion or any other move of
        # the same request contradicts itself: FAIL. A promotion alone near the
        # close may have preceded it (the host reads rows late): INDETERMINATE.
        require(not cancel_rows, f"request {request} both cancelled and moved: {[r for _, r in rows]}")
        raise Indeterminate(f"request {request} was promoted around the close: {other}")
    require([row for _, row in rows] == [dequeued, cancelled], f"request {request} rows: {[r for _, r in rows]}")
    require(all(i >= fence for i, _ in rows), f"request {request} settled before the close (fence {fence})")
    settled_at = rows[-1][0]
    outcome = re.compile(re.escape(prefix) + r"pending start cancelled \(([^)]*)\): (.*)")
    retire = [(i, m) for i, row in enumerate(lines) if (m := outcome.fullmatch(row))]
    require(len(retire) == 1, f"want exactly one retirement outcome on conn {conn}, got {[m[0] for _, m in retire]}")
    i, m = retire[0]
    require(m[1] in ("channel closed by client", "connection end", "connection dropped") and m[2] == "Retired",
            f"wrong retirement outcome {m[0]}")
    require(i > settled_at, f"retirement (row {i}) does not follow the settlement (row {settled_at})")
    numeric = ("queue_seen_ns", "close_ns", "client_exit_ns")
    require(all(type(action.get(k)) is int and action[k] > 0 for k in numeric)
            and action["queue_seen_ns"] < action["close_ns"] < action["client_exit_ns"]
            and action.get("client_rc") in (-15, -9, 255), f"wrong close chronology or client status {action}")
    return f"request={request} conn={conn} settled_row={settled_at}"


def capacity(rows, after_reclaimed):
    """The first complete SERVED CAPACITY row whose reclaim count is above
    `after_reclaimed`, or None. Rows are scripts/served_capacity.py dicts
    (None for a row still being written)."""
    for row in rows:
        if row is not None and row["accepted_reclaimed"] > after_reclaimed:
            return row
    return None


def settled(before, after, boot_base):
    """Cond 5 settlement: the quiescent census after the cell equals the one
    before it on every exact counter, and the boot's frames moved no more
    than the existing frames-only allowance. Returns the frames delta."""
    require(before is not None and after is not None, "missing quiescent capacity row")
    require(before["boot"] == after["boot"] == boot_base["boot"], "capacity rows from different boots")
    require(after["accepted_reclaimed"] > before["accepted_reclaimed"], "not a fresh quiescent row")
    diff = {k: (before[k], after[k]) for k in EXACT if before[k] != after[k]}
    require(not diff, f"not settled: {diff}")
    grew = after["frames"] - boot_base["frames"]
    require(grew <= FRAMES_STEP_BOUND, f"frames {boot_base['frames']} -> {after['frames']} above the "
                                       f"{FRAMES_STEP_BOUND}-frame allowance")
    return grew
