"""Acquire the stock foreground cc witness before completing the R2 workflow.

A PASS credits exactly claim.CREDITED and nothing in claim.NOT_CREDITED:
the sentences in claim.py, which name only kernel-observed facts. The declared label is recorded
as a diagnostic and never read: it cannot say which executable or phase the bracketed child was.
"""
from itertools import count
import json
import re
import subprocess
import time

import claim
import evidence
import stock_observation

# Bounds catch a hang; they must not fail a slow but progressing run. Each is the worst
# duration observed for its class in the retained K6d/P5f runs (mode0 fresh-01 and reuse-02,
# mode1 batch-02/03/04), times the largest slowdown one uncontrolled change caused for that
# class (mode0 to mode1 on the same fixture), rounded up. test_timeout_headroom.py holds the
# table. Probes inside the interruption window are capped by its deadline whatever these say.
# Short exec and file probes: worst 4.175 s (mode1 same-execute) x 3.54 (its mode0 to mode1 ratio).
PROBE_TIMEOUT = 15
# One-unit foreground compiles: worst 103.8 s (mode1 restore-prior) x 2.26.
COMPILER_TIMEOUT = 240
# The 13-unit replacement build with the loaded unit: worst 1381.6 s (mode1 fresh-shell) x 2.26,
# the largest compile ratio (fresh-shell 611.9 s mode0 to 1381.6 s mode1).
REPLACEMENT_TIMEOUT = 3180
# The whole workflow, boot to closed reboot, for the packet's container route (ABSD_TIMEOUT):
# mode1 batch-04 took at most 5163 s (00:46Z to 02:11:03Z) x 2.26, rounded up to a quarter hour.
# The 7200 s used so far was 72 % used by batch-04 and would trip before any step bound.
WORKFLOW_WALL_TIMEOUT = 11700
# The driver's interruption window (window_seconds, 300 so far). The whole bracket must end
# inside it: mode1 batch-04's closing sample ended 201.464 s after compile_sent (mode0 reuse-02
# 115.5 s) x 2.26 = 455.3 s, rounded up to the second.
INTERRUPT_WINDOW_SECONDS = 456
REPLACEMENT_LABELS = frozenset(("calibrate-compile", "same-shell-build", "fresh-shell", "reboot-rebuild"))
PS = "/bin/ps -A --json"
TERMINAL_STATES = ("exited", "faulted", "zombie", "terminated")


class Inconclusive(RuntimeError):
    pass


class NotReady(RuntimeError):
    pass


class CommandTimeout(RuntimeError):
    pass


class WindowExhausted(ValueError):
    """The interruption window ran out before a witness: never a transport fault, never a pass."""


WITNESS_MISSING = "No bounded live prepublication witness"


READBACK_TIMEOUT = 120
SCRATCH_TIMEOUTS = {"scratch": 12, "scratch-member": 24, "compound-scratch-bracket": 24}


def command_timeout(label, compiler, *, guarded_scratch=False):
    if guarded_scratch:
        if compiler or label not in SCRATCH_TIMEOUTS:
            raise ValueError("wrong exact guarded interrupt probe")
        return SCRATCH_TIMEOUTS[label]
    if not compiler:
        return PROBE_TIMEOUT
    return REPLACEMENT_TIMEOUT if label in REPLACEMENT_LABELS else COMPILER_TIMEOUT


class RawEvidence:
    def __init__(self, directory, client, key, sftp):
        self.directory, self.client, self.key, self.sftp = directory, client, key, sftp
        self.sequence = 0

    def retain(self, name, raw):
        with (self.directory / name).open("xb") as stream:
            stream.write(raw)

    def command(self, label, command, *, compiler=False, deadline_ns=None, guarded_scratch=False):
        self.sequence += 1
        stem = f"{self.sequence:03d}-{label}"
        bound = command_timeout(label, compiler, guarded_scratch=guarded_scratch)
        begin = time.monotonic_ns()
        timeout, capped = bound, False
        if deadline_ns is not None:
            remaining = (deadline_ns - begin) / 1e9
            if remaining <= 0:
                raise WindowExhausted(f"{WITNESS_MISSING}: window ended before {label}")
            if remaining < bound:
                timeout, capped = remaining, True
        try:
            rc, out, err = evidence.ssh(self.client, self.key, command, timeout=timeout)
        except subprocess.TimeoutExpired as error:
            rc, out, err = None, error.stdout or b"", error.stderr or b""
        end = time.monotonic_ns()
        status = "timeout" if rc is None else "completed"
        self.retain(stem + ".stdout", out)
        self.retain(stem + ".stderr", err)
        event = dict(command=command, rc=rc, begin_ns=begin, end_ns=end,
                     status=status, timeout_seconds=timeout, deadline_capped=capped)
        self.retain(stem + ".json", (json.dumps(event)+"\n").encode())
        if rc is None and capped:
            # The window cut this probe short; the SSH transport was not given its own bound.
            raise WindowExhausted(f"{WITNESS_MISSING}: window ended during {label} after {timeout}s; "
                                  f"evidence={stem}.json")
        if rc is None:
            error = CommandTimeout(f"{label}: SSH command exceeded {timeout}s; evidence={stem}.json")
            error.label = label
            raise error
        return rc, out, err

    def readback(self, remote, label, *, deadline_ns=None):
        timeout, capped = READBACK_TIMEOUT, False
        if deadline_ns is not None:
            remaining = (deadline_ns - time.monotonic_ns()) / 1e9
            if remaining <= 0:
                raise WindowExhausted(f"{WITNESS_MISSING}: window ended before {label} readback")
            if remaining < timeout:
                timeout, capped = remaining, True
        try:
            return evidence.readback(self.client, self.key, self.sftp, remote, self.directory / label,
                                     self.directory, timeout=timeout)
        except subprocess.TimeoutExpired as error:
            if not capped:
                raise
            self.retain(label + ".stdout", error.stdout or b"")
            self.retain(label + ".stderr", error.stderr or b"")
            event = dict(remote=str(remote), rc=None, status="timeout", timeout_seconds=timeout,
                         deadline_capped=True)
            self.retain(label + ".json", (json.dumps(event)+"\n").encode())
            raise WindowExhausted(f"{WITNESS_MISSING}: window ended during {label} readback after "
                                  f"{timeout}s; evidence={label}.json") from error


def checked(raw, label, command, *, compiler=False):
    rc, out, err = raw.command(label, command, compiler=True) if compiler else raw.command(label, command)
    if rc != 0 or err:
        raise ValueError(f"Stock observer failed: {label}")
    return out


def shell_incarnation(rows, shell):
    found = [row for row in rows if row["pid"] == shell]
    if len(found) != 1 or not evidence.positive(found[0].get("incarnation")):
        raise ValueError("No unique positive primary shell incarnation")
    return found[0]["incarnation"]


def unsettled_children(rows, shell, incarnation):
    """Every process the primary shell still owns in a non-terminal state, in any image.

    Direct children count whatever their state, including starting and terminating;
    processes bound to the shell's root count too, so a reparented descendant cannot hide.
    """
    return [row for row in rows if row["pid"] != shell and row.get("state") not in TERMINAL_STATES and (
        row.get("ppid") == shell
        or (row.get("bound_root_pid") == shell and row.get("bound_root_incarnation") == incarnation))]


def interrupt_diagnostics(settled, after):
    """Record what the host saw around Ctrl-C. Diagnostics only: they never gate PASS or FAIL.

    Incarnation arithmetic races with concurrent claims and with faults, so it never binds the
    interrupted child or its state to the interrupt (claim.NOT_CREDITED). It reads only samples
    already taken and costs no guest time. Best-effort: any error here is recorded, never raised.
    settled_newer_rows copies each row's declared label as recorded text; incarnation_plus_one does
    not read it (one newer row at the closing maximum plus one, whatever it calls itself).
    """
    try:
        return _interrupt_diagnostics(settled, after)
    except Exception as error:  # noqa: BLE001 - a diagnostic must never decide the run
        return dict(diagnostic_error=f"{type(error).__name__}: {error}")


def _interrupt_diagnostics(settled, after):
    closing = after.get("last_claim")
    newer = None if closing is None else [
        dict(pid=row.get("pid"), declared_name=row.get("declared_name"), incarnation=row.get("incarnation"),
             state=row.get("state"))
        for row in settled if not evidence.positive(row.get("incarnation")) or row["incarnation"] > closing]
    return dict(closing_last_claim=closing, settled_newer_rows=newer,
                incarnation_plus_one=None if newer is None else (
                    len(newer) == 1 and newer[0]["incarnation"] == closing + 1),
                closing_members=after.get("members"))


def require_settled(rows, shell, incarnation, child, child_incarnation):
    same_shell(rows, shell, incarnation)
    if unsettled_children(rows, shell, incarnation) or any(
            row["pid"] == child and row.get("incarnation") == child_incarnation
            and row.get("state") not in TERMINAL_STATES for row in rows):
        raise ValueError("Compiler child did not settle")


def same_shell(rows, shell, incarnation):
    if shell_incarnation(rows, shell) != incarnation:
        raise ValueError("Primary shell incarnation changed")


def launch_spec(root, inputs, shell, nonce):
    if not re.fullmatch(r"/home/operator/[a-z0-9-]+", root):
        raise ValueError("Expected one fresh private operator workspace")
    if not evidence.positive(shell) or not re.fullmatch(r"[a-f0-9]{16}", nonce):
        raise ValueError("Malformed workflow identity")
    if not 2 <= len(inputs) <= 32 or len(set(inputs)) != len(inputs) or not all(
            re.fullmatch(r"[a-z][a-z0-9-]*\.c", name) for name in inputs):
        raise ValueError("Expected bounded distinct benign C source names")
    target = root + "/program"
    workspace = target + f".cc-{shell}"
    marker = f"ABSD_C_DONE_{nonce}"
    command = f"cc {' '.join(root + '/' + name for name in inputs)} -o {target} && echo {marker}"
    if len(command) > 1024:
        raise ValueError("Fixture command exceeds bounded PTY line")
    return target, workspace, marker.encode(), command.encode()


def check_completion(term, marker, prompt):
    term._read(0)
    observed = term.rest()
    if b"\r\n" + marker + b"\r\n" in b"\r\n" + observed:
        raise Inconclusive("Tagged successful compile completed before interrupt")
    if prompt in observed:
        raise ValueError("Prompt returned before interruption without tagged success")


def scratch_member_command(workspace, names):
    if (re.fullmatch(r"/home/operator/[a-z0-9-]+/program\.cc-[1-9][0-9]*", workspace) is None
            or not evidence.scratch_prepublication(("".join(name + "\n" for name in names)).encode())
            or not all(re.fullmatch(r"[0-9]+\.(?:bc|o)", name) for name in names)):
        raise ValueError("Wrong exact scratch member list")
    command = (f"test -d {workspace} && test ! -L {workspace} && cd {workspace} || exit 1; "
               "for member in " + " ".join(names)
               + '; do test -f "$member" && test ! -L "$member" || exit 1; done')
    if len(command) > 1024:
        raise ValueError("Scratch member command exceeds bounded line")
    return command


def observe(raw, shell, shell_id, workspace, *, deadline_ns=None, after=False):
    begin = time.monotonic_ns()
    rc, out, err = raw.command("compound-scratch-bracket", stock_observation.command(workspace, after=after),
                             deadline_ns=deadline_ns, guarded_scratch=True)
    if rc or err:
        raise NotReady("stock compound bracket unavailable")
    try:
        child = stock_observation.read_bracket(workspace, out, shell, shell_id, after=after)
    except ValueError as error:
        raise NotReady(str(error)) from error
    return dict(child, begin_ns=begin, end_ns=time.monotonic_ns(), scratch_prepublication=True, workspace=workspace)


def send_interrupt(term, backend, judge, marker, prompt, events):
    check_completion(term, marker, prompt)

    class RecordedTerminal:
        def type(self, data):
            if data != b"\x03":
                raise ValueError("Unexpected interrupt input")
            events.append(dict(kind="interrupt_sent", ns=time.monotonic_ns(), byte=3))
            term.type(data)

        def __getattr__(self, name):
            return getattr(term, name)

    backend.AbsdTarget.interrupt(backend.AbsdTarget, judge, RecordedTerminal(), "native C foreground Ctrl-C")
    events.append(dict(kind="interrupt_prompt", ns=time.monotonic_ns(), foreground_prompt=True))


def sample_bracket(raw, term, marker, prompt, target, shell, shell_id, workspace, rounds, deadline_ns):
    attempts = range(rounds) if deadline_ns is None else count()
    for index in attempts:
        check_completion(term, marker, prompt)
        if deadline_ns is not None and time.monotonic_ns() >= deadline_ns:
            break
        try:
            before = observe(raw, shell, shell_id, workspace, deadline_ns=deadline_ns)
            readback = (raw.readback(target, f"bracket-{index}-elf") if deadline_ns is None else
                        raw.readback(target, f"bracket-{index}-elf", deadline_ns=deadline_ns))
            after = observe(raw, shell, shell_id, workspace, deadline_ns=deadline_ns, after=True)
        except WindowExhausted:
            # Terminal for this bracket: the deadline cut the probe, so no later PTY evidence
            # (a prompt or a completion marker) may turn that into another disposition.
            raise
        except NotReady:
            if deadline_ns is not None:
                remaining = (deadline_ns - time.monotonic_ns()) / 1e9
                if remaining > 0:
                    time.sleep(min(1, remaining))
            continue
        check_completion(term, marker, prompt)
        if deadline_ns is not None and time.monotonic_ns() >= deadline_ns:
            break
        return before, readback, after
    check_completion(term, marker, prompt)
    raise ValueError(WITNESS_MISSING)


def acquire(raw, term, backend, judge, *, root, inputs, shell, nonce, prior, rounds=4, window_seconds=None):
    """Return only compile-through-settlement evidence. Retain raw input on failure."""
    target, workspace, marker, command = launch_spec(root, inputs, shell, nonce)
    prompt = backend.AbsdTarget.pty_prompt
    term._read(0)
    if not term.shown[:term.mark].endswith(prompt) or term.rest():
        raise ValueError("Expected already verified stock primary prompt")
    initial = evidence.process_rows(checked(raw, "ps-initial", PS))
    shell_id = shell_incarnation(initial, shell)
    if unsettled_children(initial, shell, shell_id):
        raise ValueError("Primary shell already owns a non-terminal child")
    checked(raw, "initial-scratch", f"test ! -e {workspace} && test ! -L {workspace}")
    if raw.readback(target, "initial-elf")["elf_sha256"] != prior:
        raise ValueError("Wrong initial published ELF")
    events = []
    try:
        # The window actually used, as received: the adjudicator binds this, not the source text.
        events.append(dict(kind="compile_sent", ns=time.monotonic_ns(), command=command.decode(),
                           window_seconds=window_seconds))
        term.type(command + b"\r")
        if not term.expect(command + b"\r\n\x1b[?2004l", timeout=10) or term.between:
            raise ValueError("Stock foreground command echo was not consumed")
        deadline = None if window_seconds is None else events[0]["ns"] + window_seconds * 10**9
        before, readback, after = sample_bracket(raw, term, marker, prompt, target, shell, shell_id,
                                                workspace, rounds, deadline)
        evidence.validate_bracket(before, readback, after, prior)
        events.extend((dict(before, kind="live_before_readback", ns=before["end_ns"]),
                       dict(readback, kind="old_readback", ns=readback["end_ns"]),
                       dict(after, kind="live_after_readback", ns=after["end_ns"])))
        send_interrupt(term, backend, judge, marker, prompt, events)
        settled = evidence.process_rows(checked(raw, "ps-settled", PS))
        require_settled(settled, shell, shell_id, after["child"], after["incarnation"])
        # No probe runs after settlement: the time left belongs to required work (Codex r5).
        diagnostics = interrupt_diagnostics(settled, after)
        events.append(dict(kind="settled", ns=time.monotonic_ns(), child_absent_or_terminal=True,
                           diagnostics=diagnostics))
        return events
    except Inconclusive:
        events.append(dict(kind="completed", ns=time.monotonic_ns(), rc=0))
        raise
    finally:
        raw.retain("compile.pty.bin", term.shown)
        raw.retain("acquisition.json", (json.dumps(events, indent=2)+"\n").encode())
