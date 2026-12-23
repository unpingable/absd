#!/usr/bin/env python3
"""absd-coord #156 N4 item 4 (N4-NOTE rows 5 and 7): sshd on the ABSD
engine (sshd-netstack.elf, `NativeStack`) against the reference sshd (smoltcp
`Stack`), on link-matrix.py's served boot: QEMU user networking with
`hostfwd` to port 22, the link moved over QMP (`set_link n0`), sshd's
`SSH NET` and `SERVED CAPACITY` lines, and the in-guest reboot. Cases are
phases on top of link-matrix.py (frozen by check-storage-fence-frozen.py,
so imported here, not edited); the historical label "default" means the explicit smoltcp control.

  compare   four boots, default/native/default/native, each on a fresh
            image: `sshtest zeros` downloads and `/bin/cat` echoes at three
            sizes, login latency, then a four-session load. Footprint: ELF
            size and loaded size (host-side), and from sshd's own quiescent
            SERVED CAPACITY lines the guest frames and sshd's mapped heap
            pages, at idle (first line after boot) and retained after the
            load (first line after it; pooled pages stay mapped until exit,
            docs/SSH-HEAP.md, so this bounds the load's pooled peak; it is
            not a sample taken during the load). Reported side by side and
            judged against THRESHOLDS, declared in this file before any run.
  flap      native: a 16 MB transfer and a long session cross five short
            flaps and one 20 s outage. N3/N2 contract for the engine's own
            TCP (serve::Service, what sshd uses): a link fault flushes ARP
            and the transmit queue and fences grants, never established
            connections, which recover by retransmission. So: the transfer
            arrives intact, the session survives, one SSH NET line per
            transition, a new login after, and the next quiescent capacity
            line shows the idle occupancy again (no residue) with link=up.
            Grants: this image holds none (no net-access.conf), so the
            grant fence is not observed here; it is the probe matrix's
            `flap` phase (native-netstack-tcp-matrix.py) and the host
            differentials.
  restart   native: sshd stopped and started mid-matrix by an orderly
            in-guest reboot over SSH (same QEMU, same disk: init has no
            per-service restart; the boot generation is sshd's restart),
            with a long session and a pre-auth connection held. The fresh
            engine must refuse both old connections (their next segment is
            answered with a reset: the client exits, the raw socket sees
            EOF or reset and no byte sent after the reboot; what generation
            1 sent it, banner and KEXINIT, is drained and recorded before
            the reboot), and the listener returns: SSH LISTENING, the
            engine line, the same host key LOADED, the same idle occupancy
            (slots, pool, sockets, closing, processes, handles, pipes,
            cells) as the first generation, and four concurrent sessions
            (the connection limit) admitted. Every case opens host
            connections one at a time, each after the previous one is
            authenticated: sshd's per-source pre-auth limit is 2
            (PREAUTH_PER_SOURCE) and QEMU user networking makes the whole
            harness one source (10.0.2.2). sshd takes no inbound stream
            grant (its listener is serve::Service::listen), so this case
            cannot reach 671aaa79's ReservationHandle; that fix is reached
            on the wire only by the probe matrix's `regrant` phase.

Modes:
  --self-test           host only: threshold verdict, slopes, capacity
                        parsing, ELF footprint, the measurement loop against
                        a local stand-in. No QEMU.
  --dry-run WORK        --self-test plus PLAN.json (thresholds, cases,
                        commands; footprint of --default-elf/--native-elf
                        when given). Runs on development-host.
  --case CASE --work WORK --native-elf ELF [--default-elf ELF]
      [link-matrix/ssh_absd target arguments: --kernel --shell --qemu]
                        the guest run (refused on development-host); writes
                        WORK/RESULT.json, prints the verdict line.
"""

import hashlib
import importlib.util
import itertools
import json
import os
import pathlib
import re
import shutil
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time

here = pathlib.Path(__file__).resolve().parent
ENGINE_LINE = "SSH NET ENGINE absd-netstack"
CASES = ("compare", "flap", "restart")
ZEROS_SIZES = (64 << 10, 1 << 20, 8 << 20)
ECHO_SIZES = (64 << 10, 256 << 10, 1 << 20)
ROUNDS = 3
LOGIN_ROUNDS = 10
BOOTS = ("default", "native", "default", "native")
LOAD_SESSIONS = 4          # sshd's connection limit (#234)
# sshd admits at most this many unauthenticated connections per source
# (ssh/src/admission.rs PREAUTH_PER_SOURCE, #234; no configuration knob,
# and the product default is not relaxed here). Under QEMU user networking
# every host connection comes from 10.0.2.2, so the whole harness is one
# source: a connection starts only once the previous one is authenticated
# (its SSH SESSION CHILD line) or has ended. The self-test holds the cases
# to this against a model of the rule.
PREAUTH_PER_SOURCE = 2
LOAD_ECHO, LOAD_ZEROS = 1 << 20, 8 << 20
MEASURE_CONNECTIONS = LOGIN_ROUNDS + ROUNDS * (len(ZEROS_SIZES) + len(ECHO_SIZES))
FLAPS, FLAP_SECONDS, OUTAGE_SECONDS, TRANSFER_BYTES = 5, 2, 20, 16_000_000

# Declared regression thresholds, native against default, fixed before any
# run (this file's commit is the declaration). ("higher", r, s): native must
# be >= default * r - s; ("lower", r, s): native must be <= default * r + s.
# Units: KiB/s, ms, bytes, pages (4 KiB), frames (4 KiB).
THRESHOLDS = {
    "download_kibps": ("higher", 0.80, 0),
    "echo_kibps": ("higher", 0.80, 0),
    "login_ms": ("lower", 1.25, 50),
    **{f"zeros_ms_{s}": ("lower", 1.25, 50) for s in ZEROS_SIZES},
    **{f"echo_ms_{s}": ("lower", 1.25, 50) for s in ECHO_SIZES},
    "elf_bytes": ("lower", 1.10, 0),
    "elf_load_bytes": ("lower", 1.10, 0),
    "idle_heap_pages": ("lower", 1.25, 8),
    "idle_frames": ("lower", 1.10, 64),
    "load_heap_pages": ("lower", 1.50, 16),
    "load_frames": ("lower", 1.25, 128),
}
# Run quality, also declared: the two boots of one engine must agree within
# this fraction on download rate and on login latency (plus 20 ms), else
# the comparison is INDETERMINATE (exit 2), never a pass or a fail: noise
# outranks every threshold breach. Correctness defects (an inexact
# transfer, a missing or wrong engine proof, a missing boot) are FAIL
# whatever the noise, since no rerun makes them right.
NOISE = 0.25

CAPACITY = re.compile(r"(?m)^SERVED CAPACITY boot=[0-9a-f]{32} accepted_reclaimed=(\d+) slots=(\d+) pool=(\d+) "
                      r"net_sockets=(\d+) net_closing=(\d+) processes=(\d+) handles=(\d+) pipes=(\d+) cells=(\d+) "
                      r"frames=(\d+) heap_pages_peak=(\d+) link=(up|down|unknown)(?: heap_free_pages=(\d+))?")
OCCUPANCY = ("slots", "pool", "net_sockets", "net_closing", "processes", "handles", "pipes", "cells")


def current_journal_ready(worker):
    ready = worker.rfind("LOGD READY")
    stopped = max(worker.rfind("LOGD TRANSIENT"), worker.rfind("logd: generation ended"))
    return ready >= 0 and ready > stopped


def capacity_lines(worker):
    out = []
    for m in CAPACITY.finditer(worker):
        g = m.groups()
        out.append(dict(accepted_reclaimed=int(g[0]), **{k: int(v) for k, v in zip(OCCUPANCY, g[1:9])},
                        frames=int(g[9]), heap_pages=int(g[10]), link=g[11],
                        heap_free_pages=None if g[12] is None else int(g[12])))
    return out


def elf_footprint(path):
    """File size, sum of PT_LOAD memsz and filesz, sha256 (ELF64 LE)."""
    data = pathlib.Path(path).read_bytes()
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise ValueError(f"{path}: not an ELF64 little-endian file")
    phoff, = struct.unpack_from("<Q", data, 0x20)
    phentsize, phnum = struct.unpack_from("<HH", data, 0x36)
    if phentsize < 56 or phoff > len(data) or phnum > (len(data) - phoff) // phentsize:
        raise ValueError(f"{path}: malformed ELF program-header table")
    memsz = filesz = 0
    for i in range(phnum):
        p_type, = struct.unpack_from("<I", data, phoff + i * phentsize)
        if p_type == 1:
            filesz += struct.unpack_from("<Q", data, phoff + i * phentsize + 0x20)[0]
            memsz += struct.unpack_from("<Q", data, phoff + i * phentsize + 0x28)[0]
    return {"elf_bytes": len(data), "elf_load_bytes": memsz, "elf_load_file_bytes": filesz,
            "sha256": hashlib.sha256(data).hexdigest()}


def slope_kibps(sizes, times_ms):
    """KiB/s from the smallest to the largest size's median time, so the
    login and exec cost common to both cancels. None when not increasing."""
    small, large = statistics.median(times_ms[sizes[0]]), statistics.median(times_ms[sizes[-1]])
    if large <= small:
        return None
    return (sizes[-1] - sizes[0]) / 1024 / ((large - small) / 1000)


# ---------------------------------------------------------------- measurement

def measure(run, sizes=ZEROS_SIZES, echo_sizes=ECHO_SIZES, rounds=ROUNDS, login_rounds=LOGIN_ROUNDS, *, observe=None):
    """One boot's timings. `run(command, stdin, timeout)` -> (rc, out, err).
    Every transfer must be byte-exact; a wrong byte is a failure, not a
    slow sample."""
    record = {"zeros_ms": {}, "echo_ms": {}, "login_ms": [], "exact": True, "errors": []}

    def timed(command, stdin, expect, timeout=300):
        start = time.monotonic()
        def report(outcome, received, elapsed):
            if observe is not None:
                observe({"command": command, "expected": len(expect), "received": received,
                         "elapsed_ms": elapsed, "outcome": outcome})

        try:
            rc, out, err = run(command, stdin, timeout)
        except subprocess.TimeoutExpired as error:
            report("timeout", len(error.output or b""), round((time.monotonic() - start) * 1000, 2))
            raise
        ms = round((time.monotonic() - start) * 1000, 2)
        exact = rc == 0 and out == expect
        report("exact" if exact else "failed", len(out), ms)
        if not exact:
            record["exact"] = False
            record["errors"].append(f"{command}: rc={rc} len={len(out)} {err[-200:]!r}")
        return ms

    for _ in range(login_rounds):
        record["login_ms"].append(timed("/bin/sshtest exit 0", b"", b""))
    for size in sizes:
        record["zeros_ms"][size] = [timed(f"/bin/sshtest zeros {size}", b"", b"\0" * size) for _ in range(rounds)]
    for size in echo_sizes:
        data = hashlib.shake_256(f"echo-{size}".encode()).digest(size)
        record["echo_ms"][size] = [timed("/bin/cat", data, data) for _ in range(rounds)]
    return record


def await_ssh_banner(port, alive, timeout=90):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not alive():
            raise RuntimeError("guest ended before its SSH banner")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
                sock.settimeout(2)
                banner = sock.recv(256)
            if banner.startswith(b"SSH-2.0-"):
                return banner
        except OSError:
            pass
        time.sleep(0.05)
    raise RuntimeError(f"SSH banner not ready within {timeout} s")


def banner_cases(module):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(2)
    attempts = []

    def peer():
        for _ in range(2):
            connection, _ = listener.accept()
            attempts.append(1)
            if len(attempts) == 2:
                connection.sendall(b"SSH-2.0-fixture\r\n")
            connection.close()

    thread = threading.Thread(target=peer, daemon=True)
    thread.start()
    try:
        banner = module["await_ssh_banner"](listener.getsockname()[1], lambda: True, timeout=2)
        require(banner == b"SSH-2.0-fixture\r\n", f"wrong readiness banner {banner!r}")
    finally:
        listener.close()
    thread.join(timeout=1)
    return len(attempts)


def await_authenticated(children, before, alive, what, timeout=120):
    """Return once `children()` (SSH SESSION CHILD lines so far) exceeds
    `before`, i.e. the connection just started is authenticated, or once it
    has ended (`alive()` false); raise RuntimeError after `timeout` s."""
    deadline = time.monotonic() + timeout
    while children() <= before and alive():
        if time.monotonic() > deadline:
            raise RuntimeError(f"{what}: not authenticated within {timeout} s")
        time.sleep(0.05)


def load(run, children):
    """LOAD_SESSIONS concurrent sessions: echoes and one download. They run
    concurrently but start one at a time: each waits for the previous one's
    session child (authenticated) or end, so at most one host connection is
    unauthenticated at once (PREAUTH_PER_SOURCE)."""
    results = [None] * LOAD_SESSIONS

    def one(i):
        if i == 0:
            results[i] = run(f"/bin/sshtest zeros {LOAD_ZEROS}", b"", 600)[:2] == (0, b"\0" * LOAD_ZEROS)
        else:
            data = hashlib.shake_256(f"load-{i}".encode()).digest(LOAD_ECHO)
            results[i] = run("/bin/cat", data, 600)[:2] == (0, data)
    threads = [threading.Thread(target=one, args=(i,)) for i in range(LOAD_SESSIONS)]
    start = time.monotonic()
    for i, t in enumerate(threads):
        before = children()
        t.start()
        await_authenticated(children, before, t.is_alive, f"load session {i}")
    for t in threads:
        t.join(900)
    return {"exact": all(results), "seconds": round(time.monotonic() - start, 3)}


def hold_then_open(start_held, open_preauth, children):
    """restart's held connections: an authenticated session (waited for by
    its own session child), then a raw pre-auth socket. Returns both."""
    before = children()
    held = start_held()
    await_authenticated(children, before, lambda: held.poll() is None, "held session")
    return held, open_preauth()


def drain_buffered(sock, settle_s=2.0):
    """restart, before the reboot: what the peer has sent on `sock` so far
    (generation 1's banner and KEXINIT). Reads non-blocking until it would
    block, for at least `settle_s` (the KEXINIT follows the banner as its
    own segment). Returns (bytes, eof)."""
    data, eof = b"", False
    deadline = time.monotonic() + settle_s
    sock.setblocking(False)
    try:
        while True:
            try:
                chunk = sock.recv(65536)
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    break
                time.sleep(0.02)
                continue
            if not chunk:
                eof = True
                break
            data += chunk
    finally:
        sock.setblocking(True)
    return data, eof


def stale_outcome(sock, timeout=90):
    """restart, after the reboot, on the drained pre-auth socket: any byte
    already waiting, or arriving after a client banner, was sent after the
    drain, i.e. after the reboot: ("data ...", bytes). Else ("eof"|"reset",
    b"") when the fresh engine refuses it, or ("timeout", b""). Waiting
    bytes are read first: a reset can discard a TCP receive queue."""
    try:
        pending, eof = drain_buffered(sock, 0)
    except (ConnectionResetError, BrokenPipeError):
        return "reset", b""
    if pending:
        return f"data {pending[:40]!r}", pending
    if eof:
        return "eof", b""
    sock.settimeout(timeout)
    try:
        sock.sendall(b"SSH-2.0-stale\r\n")
        new = sock.recv(256)
        return ("eof", b"") if new == b"" else (f"data {new[:40]!r}", new)
    except (ConnectionResetError, BrokenPipeError):
        return "reset", b""
    except socket.timeout:
        return "timeout", b""


def ssh_stream_summary(data):
    """The identification line and the SSH binary packets' message numbers
    (RFC 4253 6: uint32 length, byte padding, byte type) in `data`, plus the
    first kex algorithm of a KEXINIT, for the record."""
    line, _, rest = data.partition(b"\r\n")
    types, kex = [], None
    while len(rest) >= 6:
        length = struct.unpack(">I", rest[:4])[0]
        types.append(rest[5])
        if rest[5] == 20 and len(rest) >= 26 and kex is None:
            n = struct.unpack(">I", rest[22:26])[0]
            kex = rest[26:26 + n].split(b",")[0].decode("ascii", "replace")
        if length < 2 or len(rest) < 4 + length:
            break
        rest = rest[4 + length:]
    return {"bytes": len(data), "banner": line.decode("ascii", "replace"), "packet_types": types,
            "first_kex": kex, "sha256": hashlib.sha256(data).hexdigest()}


def stale_socket_cases(module, settle_s=0.3):
    """restart's stale-socket reading against a local peer: generation 1
    sends its banner, then KEXINIT as a second segment; a pre-buffered
    KEXINIT followed by EOF passes, a KEXINIT sent after the reboot fails.
    Returns failures (empty = holds)."""
    banner = b"SSH-2.0-absd\r\n"
    body = bytes([20]) + bytes(16) + struct.pack(">I", 14) + b"mlkem768x25519" + bytes(40)
    pad = 8 - (len(body) + 5) % 8 + 8
    kexinit = struct.pack(">IB", len(body) + 1 + pad, pad) + body + bytes(pad)
    bad = []
    for label, after_reboot, expect in (("pre-buffered KEXINIT then EOF", b"", ("eof", "reset")),
                                        ("KEXINIT after the reboot", kexinit, ("data",))):
        ours, peer = socket.socketpair()
        try:
            peer.sendall(banner)

            def late():
                time.sleep(settle_s / 4)
                peer.sendall(kexinit)
            sender = threading.Thread(target=late)
            sender.start()
            buffered, eof = module["drain_buffered"](ours, settle_s)
            sender.join()
            summary = ssh_stream_summary(buffered)
            if eof or summary["packet_types"] != [20] or summary["first_kex"] != "mlkem768x25519":
                bad.append(f"{label}: drained {summary} eof={eof}")
            if after_reboot:                                  # the "reboot": then new bytes, then close
                peer.sendall(after_reboot)
            peer.close()
            outcome, new = module["stale_outcome"](ours, 5)
            if not outcome.startswith(expect) or (expect == ("data",)) != bool(new):
                bad.append(f"{label}: outcome {outcome}")
        finally:
            ours.close()
    return bad


# Each reintroduces the 5a5c5cb7 development run's ambiguity; the cases must catch it.
STALE_MUTANTS = {
    "one read before the reboot (gen-1 KEXINIT left buffered)": ("drain_buffered", [(
        "            data += chunk\n", "            data += chunk\n            break\n")]),
    "bytes after the reboot ignored": ("stale_outcome", [
        ("    if pending:\n", "    if pending and False:\n"),
        ("        new = sock.recv(256)\n", "        while sock.recv(256):\n            pass\n        new = b\"\"\n")]),
}


def stale_mutants():
    import inspect
    killed = []
    for label, (name, edits) in STALE_MUTANTS.items():
        text = inspect.getsource(globals()[name])
        for old, new in edits:
            require(text.count(old) == 1, f"stale mutant {label}: anchor not found once")
            text = text.replace(old, new)
        scope = dict(globals())
        exec(compile(text, f"<stale mutant {label}>", "exec"), scope)
        require(stale_socket_cases(scope), f"stale mutant survived: {label}")
        killed.append(label)
    return killed


def staggered(start, n, children):
    """`n` sessions from `start()` (Popen-like), each started once the
    previous one is authenticated, and each still running then: a session
    that ended before its session child was counted means `children` is
    not counting this boot's sessions (4c0a9b9d development run: generation 1's
    log after the restart), and is raised, not waited out."""
    procs = []
    for i in range(n):
        before = children()
        procs.append(start())
        await_authenticated(children, before, lambda p=procs[-1]: p.poll() is None, f"session {i}")
        if procs[-1].poll() is not None:
            raise RuntimeError(f"session {i} ended (rc={procs[-1].poll()}) before its session child was counted")
    return procs


def flap_connections(start, login, children):
    """flap's connections, in order: the long session and the transfer (each
    waited for, as link-matrix session()/transfer() do), then none across the
    FLAPS flaps and the outage (established connections ride them out; every
    link transition is a point where a reconnect would show), then the login
    after the outage. Returns the two held sessions and the login's result."""
    held = staggered(start, 2, children)
    for _ in range(2 * FLAPS + 2):      # each down and up, the outage included
        pass                            # no connection is opened on a transition
    return held, login()


class PreauthModel:
    """sshd's per-source pre-auth rule (conn::preauth_source_has_room) for
    one source, as the self-test's stand-in: a connection is refused when
    PREAUTH_PER_SOURCE accepted connections are still unauthenticated; an
    accepted one authenticates after `auth_s` (then one SSH SESSION CHILD
    line), unless it is a raw socket, which never does."""

    def __init__(self, auth_s=0.03):
        self.lock, self.auth_s = threading.Lock(), auth_s
        self.unauth = self.peak = self.refused = self.child_lines = 0

    def children(self):
        with self.lock:
            return self.child_lines

    def connect(self):
        with self.lock:
            if self.unauth >= PREAUTH_PER_SOURCE:
                self.refused += 1
                return False
            self.unauth += 1
            self.peak = max(self.peak, self.unauth)
            return True

    def authenticate(self):
        time.sleep(self.auth_s)
        with self.lock:
            self.unauth -= 1
            self.child_lines += 1

    def run(self, command, stdin, timeout):
        """A whole session (load()'s `run`): refused -> rc 255."""
        if not self.connect():
            return 255, b"", b"Too many unauthenticated connections"
        self.authenticate()
        time.sleep(0.1)
        if command.startswith("/bin/sshtest zeros "):
            return 0, b"\0" * int(command.split()[2]), b""
        return 0, stdin, b""

    def session(self, seconds=0.3):
        """A Popen-like session (restart's held and concurrent ones)."""
        model = self

        class Proc:
            def __init__(self):
                self.returncode = None
                self.thread = threading.Thread(target=self.body, daemon=True)
                self.thread.start()

            def body(self):
                if not model.connect():
                    self.returncode = 255
                    return
                model.authenticate()
                time.sleep(seconds)
                self.returncode = 0

            def poll(self):
                return None if self.thread.is_alive() else self.returncode

            def wait(self, timeout=None):
                self.thread.join(timeout)
                return self.returncode
        return Proc()

    def raw(self):
        return "raw" if self.connect() else None


def preauth_cases(module):
    """The cases' connection patterns against PreauthModel, with `module`'s
    load/hold_then_open/staggered: no refusal and never more than
    PREAUTH_PER_SOURCE unauthenticated. Returns failures (empty = holds)."""
    bad = []
    m = PreauthModel()
    rec = module["load"](m.run, m.children)
    if not rec["exact"] or m.refused or m.peak > PREAUTH_PER_SOURCE:
        bad.append(f"compare load: exact={rec['exact']} refused={m.refused} peak={m.peak}")
    m = PreauthModel()
    held, raw = module["hold_then_open"](lambda: m.session(1.0), m.raw, m.children)
    login = m.run("/bin/sshtest exit 0", b"", 30)[0]     # the reboot login
    if raw is None or login != 0 or held.poll() is not None or m.refused or m.peak > PREAUTH_PER_SOURCE:
        bad.append(f"restart held+preauth+reboot: raw={raw} login_rc={login} refused={m.refused} peak={m.peak}")
    held.wait(5)
    m = PreauthModel()
    sessions, login = module["flap_connections"](
        lambda: m.session(1.0), lambda: m.run("/bin/cat /etc/motd", b"", 30)[0], m.children)
    reboot = m.run("reboot", b"", 30)[0]                  # streak_kept's login
    live = [p.poll() is None for p in sessions]
    if not all(live) or login != 0 or reboot != 0 or m.refused or m.peak > PREAUTH_PER_SOURCE:
        bad.append(f"flap: live={live} login_rc={login} reboot_rc={reboot} refused={m.refused} peak={m.peak}")
    for p in sessions:
        p.wait(5)
    m = PreauthModel()
    procs = module["staggered"](lambda: m.session(0.5), LOAD_SESSIONS, m.children)
    live = [p.poll() is None for p in procs]
    codes = [p.wait(5) for p in procs]
    if not all(live) or codes != [0] * LOAD_SESSIONS or m.refused or m.peak > PREAUTH_PER_SOURCE:
        bad.append(f"restart concurrent: live={live} rc={codes} refused={m.refused} peak={m.peak}")
    # A counter that never sees this boot's session children (the wrong
    # boot's log): staggered must raise, not wait each session out.
    m = PreauthModel()
    try:
        module["staggered"](lambda: m.session(0.2), 2, lambda: 0)
        bad.append("restart concurrent, counter blind to this boot: sessions waited out, not raised")
    except RuntimeError:
        pass
    return bad


# Each reintroduces the d4e539f5 harness defect; the model must catch it.
PREAUTH_MUTANTS = {
    "load starts all sessions at once": ("load", [(
        "        await_authenticated(children, before, t.is_alive, f\"load session {i}\")\n", "")]),
    "held session not waited for": ("hold_then_open", [(
        "    await_authenticated(children, before, lambda: held.poll() is None, \"held session\")\n", "")]),
    "flap reconnects at every transition unwaited": ("flap_connections", [(
        "        pass                            # no connection is opened on a transition\n",
        "        start()\n")]),
    "ended session accepted as authenticated": ("staggered", [(
        "        if procs[-1].poll() is not None:\n", "        if False:\n")]),
    "concurrent sessions started at once": ("staggered", [(
        "        await_authenticated(children, before, lambda p=procs[-1]: p.poll() is None, f\"session {i}\")\n",
        "")]),
}


def preauth_mutants():
    import inspect
    killed = []
    for label, (name, edits) in PREAUTH_MUTANTS.items():
        text = inspect.getsource(globals()[name])
        for old, new in edits:
            require(text.count(old) == 1, f"preauth mutant {label}: anchor not found once")
            text = text.replace(old, new)
        scope = dict(globals())
        exec(compile(text, f"<preauth mutant {label}>", "exec"), scope)
        try:
            found = preauth_cases(scope)
        except RuntimeError as exc:     # staggered refusing an ended session is a catch too
            found = [f"raised: {exc}"]
        require(found, f"preauth mutant survived: {label}")
        if label.startswith("flap"):     # killed by flap's own case, by name
            require(any(b.startswith("flap:") for b in found), f"flap mutant not killed by flap: {found}")
        killed.append(label)
    return killed


def summarize(boots, footprint):
    """Per-engine metrics: timings pooled over that engine's boots, memory
    the median of its boots, footprint from the ELF."""
    out = {}
    for engine in ("default", "native"):
        mine = [b for b in boots if b["engine"] == engine]
        zeros = {s: [x for b in mine for x in b["zeros_ms"][s]] for s in ZEROS_SIZES}
        echo = {s: [x for b in mine for x in b["echo_ms"][s]] for s in ECHO_SIZES}
        m = {"download_kibps": slope_kibps(ZEROS_SIZES, zeros), "echo_kibps": slope_kibps(ECHO_SIZES, echo),
             "login_ms": statistics.median([x for b in mine for x in b["login_ms"]])}
        m.update({f"zeros_ms_{s}": statistics.median(zeros[s]) for s in ZEROS_SIZES})
        m.update({f"echo_ms_{s}": statistics.median(echo[s]) for s in ECHO_SIZES})
        for phase in ("idle", "load"):
            m[f"{phase}_heap_pages"] = statistics.median([b[phase]["heap_pages"] for b in mine])
            m[f"{phase}_frames"] = statistics.median([b[phase]["frames"] for b in mine])
        m["elf_bytes"] = footprint[engine]["elf_bytes"]
        m["elf_load_bytes"] = footprint[engine]["elf_load_bytes"]
        out[engine] = m
    return out


def judge(boots, footprint):
    """(disposition, table, reasons), in this order: FAIL on any inexact
    transfer, a missing or wrong engine proof or a missing boot (noise or
    not); INDETERMINATE when an engine's two boots disagree beyond NOISE or
    a metric is unmeasurable, threshold breaches included in the reasons but
    not judged; FAIL on a threshold breach; else PASS."""
    reasons, noisy = [], []
    for b in boots:
        if not b["exact"] or not b["load_exact"]:
            reasons.append(f"{b['name']}: transfer not byte-exact: {b['errors'][:3]}")
        if b["engine_line"] != (b["engine"] == "native"):
            reasons.append(f"{b['name']}: engine line {'missing' if b['engine'] == 'native' else 'present'}")
    for engine in ("default", "native"):
        mine = [b for b in boots if b["engine"] == engine]
        if len(mine) != 2:
            reasons.append(f"{engine}: {len(mine)} boots, expected 2")
            continue
        rates = [slope_kibps(ZEROS_SIZES, b["zeros_ms"]) for b in mine]
        logins = [statistics.median(b["login_ms"]) for b in mine]
        if None in rates or abs(rates[0] - rates[1]) > NOISE * max(rates):
            noisy.append(f"{engine}: download rates {rates}")
        if abs(logins[0] - logins[1]) > NOISE * max(logins) + 20:
            noisy.append(f"{engine}: login medians {logins}")
    if reasons:
        return "FAIL", None, reasons
    metrics = summarize(boots, footprint)
    table, breaches = [], []
    for name, (direction, ratio, slack) in THRESHOLDS.items():
        d, n = metrics["default"][name], metrics["native"][name]
        if d is None or n is None:
            noisy.append(f"{name}: not measurable (default={d} native={n})")
            ok = None
        else:
            bound = d * ratio - slack if direction == "higher" else d * ratio + slack
            ok = n >= bound if direction == "higher" else n <= bound
            if not ok:
                breaches.append(f"{name}: native {n:.1f} beyond the declared bound {bound:.1f} (default {d:.1f})")
        table.append({"metric": name, "default": d, "native": n, "rule": [direction, ratio, slack], "ok": ok})
    if noisy:
        return "INDETERMINATE", table, noisy + breaches
    if breaches:
        return "FAIL", table, breaches
    return "PASS", table, []


def render(table):
    lines = [f"{'metric':<22} {'default':>14} {'native':>14}  rule            ok"]
    for row in table or []:
        f = lambda v: "-" if v is None else f"{v:,.1f}"
        d, r, s = row["rule"]
        lines.append(f"{row['metric']:<22} {f(row['default']):>14} {f(row['native']):>14}  "
                     f"{'>=' if d == 'higher' else '<='} x{r} {'-' if d == 'higher' else '+'}{s:<5} {row['ok']}")
    return "\n".join(lines)


# ---------------------------------------------------------------- self-test

def require(condition, message):
    if not condition:
        raise AssertionError(message)


def local_run(command, stdin, timeout):
    """The guest commands on this host, as real processes, for timing."""
    words = command.split()
    if words[:2] == ["/bin/sshtest", "zeros"]:
        argv = ["head", "-c", words[2], "/dev/zero"]
    elif words[:2] == ["/bin/sshtest", "exit"]:
        argv = ["sh", "-c", f"exit {words[2]}"]
    elif words == ["/bin/cat"]:
        argv = ["cat"]
    else:
        raise ValueError(command)
    p = subprocess.run(argv, input=stdin, capture_output=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def synthetic_boot(name, engine, scale=1.0, heap=100, frames=2000, exact=True):
    z = {s: [10 + s / 1024 / 4000 * 1000 * scale] * ROUNDS for s in ZEROS_SIZES}
    e = {s: [10 + 2 * s / 1024 / 4000 * 1000 * scale] * ROUNDS for s in ECHO_SIZES}
    return {"name": name, "engine": engine, "engine_line": engine == "native", "exact": exact, "load_exact": True,
            "errors": [], "zeros_ms": z, "echo_ms": e, "login_ms": [200.0 * scale] * LOGIN_ROUNDS,
            "idle": {"heap_pages": heap, "frames": frames}, "load": {"heap_pages": heap + 40, "frames": frames + 200}}


def synthetic_elf(path, load_sizes):
    ph = b"".join(struct.pack("<IIQQQQQQ", 1, 5, 0x1000, 0, 0, size // 2, size, 0x1000) for size in load_sizes)
    header = b"\x7fELF" + bytes([2, 1, 1]) + bytes(9) + struct.pack("<HHIQQQIHHHHHH", 2, 0x3E, 1, 0, 64, 0, 0,
                                                                     64, 56, len(load_sizes), 0, 0, 0)
    pathlib.Path(path).write_bytes(header + ph + bytes(100))


def ordering_cases(good):
    """label -> (boots, expected verdict): the noise rule against threshold
    breaches and correctness defects."""
    noisy_default = synthetic_boot("default-2", "default", 1.6)
    slow = [synthetic_boot("native-1", "native", 1.5), synthetic_boot("native-2", "native", 1.5)]
    return {
        "noisy + over threshold": ([good[0], slow[0], noisy_default, slow[1]], "INDETERMINATE"),
        "noisy + heap over threshold": ([good[0], synthetic_boot("native-1", "native", heap=200), noisy_default,
                                         synthetic_boot("native-2", "native", heap=200)], "INDETERMINATE"),
        "noisy + inexact transfer": ([good[0], synthetic_boot("native-1", "native", exact=False), noisy_default,
                                      good[3]], "FAIL"),
        "noisy + inexact + over threshold": ([good[0], synthetic_boot("native-1", "native", 1.5, exact=False),
                                              noisy_default, slow[1]], "FAIL"),
        "noisy + wrong engine": ([good[0], dict(good[1], engine_line=False), noisy_default, good[3]], "FAIL"),
        "noisy + missing boot": ([good[0], good[1], noisy_default], "FAIL"),
    }


# Source mutations of judge() that break the ordering; the self-test
# requires every one to change at least one ordering verdict.
JUDGE_MUTANTS = {
    "breach before noise": [(
        '    if noisy:\n        return "INDETERMINATE", table, noisy + breaches\n'
        '    if breaches:\n        return "FAIL", table, breaches\n',
        '    if breaches:\n        return "FAIL", table, breaches\n'
        '    if noisy:\n        return "INDETERMINATE", table, noisy + breaches\n')],
    "correctness after noise": [(
        '    if reasons:\n        return "FAIL", None, reasons\n    metrics', '    metrics'), (
        '    if breaches:\n        return "FAIL", table, breaches\n',
        '    if reasons:\n        return "FAIL", table, reasons\n'
        '    if breaches:\n        return "FAIL", table, breaches\n')],
    "noise excuses correctness": [(
        '    if reasons:\n        return "FAIL", None, reasons\n    metrics',
        '    if reasons and not noisy:\n        return "FAIL", None, reasons\n    metrics')],
}


def judge_mutants(good, footprint):
    import inspect
    source = inspect.getsource(judge)
    killed = []
    for label, edits in JUDGE_MUTANTS.items():
        text = source
        for old, new in edits:
            require(text.count(old) == 1, f"mutant {label}: anchor not found once")
            text = text.replace(old, new)
        scope = dict(globals())
        exec(compile(text, f"<mutant {label}>", "exec"), scope)
        mutant = scope["judge"]
        caught = []
        for case, (boots, expect) in ordering_cases(good).items():
            try:
                verdict = mutant(boots, footprint)[0]
            except Exception as exc:  # a crash is a different verdict too
                verdict = f"raised {type(exc).__name__}"
            if verdict != expect:
                caught.append(case)
        require(caught, f"mutant survived: {label}")
        killed.append(label)
    return killed


PREFLIGHT_FREE_BYTES = 64_424_509_440


def launcher_preflight(link, qemu, work):
    compiler = os.environ.get("RUSTC") or "rustc"
    for dependency in ("openssl", link.sm.KEYGEN, compiler, "cargo", "make"):
        if shutil.which(dependency) is None:
            raise RuntimeError(f"launcher preflight {dependency} dependency is absent")
    root_free = shutil.disk_usage("/").free
    if root_free < PREFLIGHT_FREE_BYTES:
        raise RuntimeError(f"launcher preflight root free_bytes={root_free} below {PREFLIGHT_FREE_BYTES}")
    free = shutil.disk_usage(work).free
    if free < PREFLIGHT_FREE_BYTES:
        raise RuntimeError(f"launcher preflight free_bytes={free} below {PREFLIGHT_FREE_BYTES}")
    command = [*link.served_qemu(qemu), "-S", "-display", "none", "-nic", "none",
               "-qmp", "unix:QMP_SOCKET_PLACEHOLDER,server,nowait"]
    directory = pathlib.Path(tempfile.mkdtemp(prefix="absd-qmp-preflight-"))
    path = directory / "qmp.sock"
    command[-1] = f"unix:{path},server,nowait"
    process = None
    try:
        link.host_rules()
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        deadline = time.monotonic() + 20
        while not path.exists():
            rc = process.poll()
            if rc is not None:
                detail = process.stdout.read()[-2000:]
                raise RuntimeError(f"launcher preflight QEMU exited {rc}: {detail}")
            if time.monotonic() >= deadline:
                raise RuntimeError("launcher preflight QMP socket timeout")
            time.sleep(0.05)
        qmp = link.served.Qmp(str(path), time.monotonic() + 5)
        qmp.close()
        return {"free_bytes": free, "qmp": str(path), "command": command}
    finally:
        if process is not None:
            if process.poll() is None:
                process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=10)
        shutil.rmtree(directory, ignore_errors=True)


def preflight_cases():
    import io
    import types
    from unittest import mock

    class Process:
        def __init__(self, command, stdout, stderr, text=None, **kwargs):
            self.command = command
            self.rc = 0 if command[0] == "openssl" else None if command[1] == "running" else 1
            self.returncode = self.rc
            self.stdout = io.StringIO("simulated launcher failure")
            if self.rc is None:
                pathlib.Path(command[-1].split(":", 1)[1].split(",", 1)[0]).write_text("socket")

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def poll(self):
            return self.rc

        def terminate(self):
            self.rc = 0

        def wait(self, timeout):
            return self.rc

    class Qmp:
        def __init__(self, path, deadline):
            require(pathlib.Path(path).exists(), "preflight QMP socket missing")

        def close(self):
            pass

    link = types.SimpleNamespace(
        served_qemu=lambda qemu: list(qemu),
        host_rules=lambda: None,
        served=types.SimpleNamespace(Qmp=Qmp),
        sm=types.SimpleNamespace(KEYGEN="/configured/ssh-keygen"),
    )
    with tempfile.TemporaryDirectory() as directory:
        work = pathlib.Path(directory)
        with mock.patch("subprocess.Popen", Process), mock.patch(
            "shutil.disk_usage", lambda path: types.SimpleNamespace(free=PREFLIGHT_FREE_BYTES)
        ), mock.patch("shutil.which", lambda name: "/usr/bin/true"):
            observation = launcher_preflight(link, ["qemu", "running"], work)
            require(observation["free_bytes"] == PREFLIGHT_FREE_BYTES, "preflight storage observation")
            require("qmp.sock" in observation["qmp"], "preflight generated QMP path")
            try:
                launcher_preflight(link, ["qemu", "failed"], work)
                require(False, "preflight accepted an early QEMU exit")
            except RuntimeError as error:
                require("simulated launcher failure" in str(error), "preflight lost launcher diagnostics")
        with mock.patch("shutil.disk_usage", lambda path: types.SimpleNamespace(free=0)), \
                mock.patch("shutil.which", lambda name: "/usr/bin/true"), \
                mock.patch("subprocess.Popen", Process):
            try:
                launcher_preflight(link, ["qemu", "running"], work)
                require(False, "preflight accepted insufficient storage")
            except RuntimeError as error:
                require("free_bytes=0 below" in str(error), "preflight lost insufficient-storage diagnostic")
        for executable, dependency in (("openssl", "openssl"), (link.sm.KEYGEN, "ssh-keygen"),
                                       ("rustc", "rustc"), ("cargo", "cargo"), ("make", "make")):
            with mock.patch("shutil.which", lambda name, missing=executable: None if name == missing else "/usr/bin/true"), \
                    mock.patch("subprocess.Popen", Process):
                try:
                    launcher_preflight(link, ["qemu", "running"], work)
                    require(False, f"preflight accepted missing {dependency}")
                except RuntimeError as error:
                    require(dependency in str(error).lower(), f"preflight lost {dependency} diagnostic")
        with mock.patch("shutil.which", lambda name: "/usr/local/bin/ssh-keygen" if name == "ssh-keygen"
                        else None if name == link.sm.KEYGEN else "/usr/bin/true"), \
                mock.patch("subprocess.Popen", Process):
            try:
                launcher_preflight(link, ["qemu", "running"], work)
                require(False, "preflight accepted an unavailable configured key generator")
            except RuntimeError as error:
                require("ssh-keygen" in str(error), "preflight lost configured key-generator diagnostic")
        with mock.patch.dict(os.environ, {"RUSTC": "/configured/rustc"}), \
                mock.patch("shutil.which", lambda name: None if name == "/configured/rustc" else "/usr/bin/true"), \
                mock.patch("subprocess.Popen", Process):
            try:
                launcher_preflight(link, ["qemu", "running"], work)
                require(False, "preflight accepted an unavailable configured compiler")
            except RuntimeError as error:
                require("/configured/rustc" in str(error), "preflight lost configured compiler diagnostic")
        require(PREFLIGHT_FREE_BYTES == 64_424_509_440, "preflight reserve is not the workspace floor")
        with mock.patch("shutil.disk_usage", lambda path: types.SimpleNamespace(free=PREFLIGHT_FREE_BYTES - 1)), \
                mock.patch("shutil.which", lambda name: "/usr/bin/true"), mock.patch("subprocess.Popen", Process):
            try:
                launcher_preflight(link, ["qemu", "running"], work)
                require(False, "preflight accepted storage below the reserve")
            except RuntimeError as error:
                require("below" in str(error), "preflight lost reserve diagnostic")
    return 10


def preflight_order_cases():
    import types
    from unittest import mock

    link = guest_module()
    args = types.SimpleNamespace(native_elf="native.elf", default_elf=None)
    called = []
    with tempfile.TemporaryDirectory() as directory:
        with mock.patch.object(link.sm.Matrix, "__init__", side_effect=RuntimeError("key generation")):
            try:
                make_matrix(link, args, ["--kernel", "/nonexistent/kernel", "--shell", "/nonexistent/sh"],
                            pathlib.Path(directory), before_matrix=lambda target: called.append(target.qemu))
                require(False, "matrix construction unexpectedly succeeded")
            except RuntimeError as error:
                require("key generation" in str(error), f"unexpected construction error {error}")
    require(called, "preflight did not run before matrix key generation")
    return 1


def self_test(default_elf=None, native_elf=None):
    result = {}
    with tempfile.TemporaryDirectory() as d:
        synthetic_elf(pathlib.Path(d) / "a.elf", [4096, 8192])
        fp = elf_footprint(pathlib.Path(d) / "a.elf")
        require(fp["elf_load_bytes"] == 12288 and fp["elf_load_file_bytes"] == 6144, f"{fp}")
        line = (f"NETSTACK ELF OK role=native smoltcp=0 absd_netstack=1 engine_line=1 "
                f"provenance=guarded-tree sha256={fp['sha256']} {d}/sha256={'b' * 64}")
        gated = gated_elf_digests([line])
        require(gated == {"native": fp["sha256"]}, f"gated identity {gated}")
        require(elf_identity_refusal("native", fp, gated) is None, "gated ELF accepted")
        synthetic_elf(pathlib.Path(d) / "a.elf", [8192])
        substituted = elf_footprint(pathlib.Path(d) / "a.elf")
        require(elf_identity_refusal("native", substituted, gated), "post-gate substitution accepted")
        synthetic_elf(pathlib.Path(d) / "a.elf", [4096, 8192])
        snapshots = snapshot_elfs({"native": pathlib.Path(d) / "a.elf"}, pathlib.Path(d), gated)
        synthetic_elf(pathlib.Path(d) / "a.elf", [8192])
        require(elf_footprint(snapshots["native"]) == fp, "ISO input changed with the source ELF")
        (pathlib.Path(d) / "b").write_bytes(b"#!/bin/sh\n")
        try:
            elf_footprint(pathlib.Path(d) / "b")
            require(False, "a non-ELF accepted")
        except ValueError:
            pass
        bad_offset = bytearray(64)
        bad_offset[:7] = b"\x7fELF\x02\x01\x01"
        struct.pack_into("<Q", bad_offset, 0x20, 2**64 - 1)
        struct.pack_into("<HH", bad_offset, 0x36, 56, 1)
        for name, data in (("four-byte", b"\x7fELF"), ("five-byte", b"\x7fELF\x02"),
                           ("bad-offset", bytes(bad_offset))):
            (pathlib.Path(d) / name).write_bytes(data)
            try:
                elf_footprint(pathlib.Path(d) / name)
                require(False, f"{name} ELF accepted")
            except ValueError:
                pass
    with tempfile.TemporaryDirectory() as d:
        worker = pathlib.Path(d) / "worker"
        transport = pathlib.Path(d) / "transport"
        worker.write_bytes(b"worker")
        transport.write_bytes(b"transport")
        boot = pathlib.Path(d) / "boot"
        staged = stage_worker(boot, worker, transport)
        require(staged.name == "sshd.elf" and staged.read_bytes() == b"worker", "worker staging")
        require((staged.with_name("ssh-transport.elf")).read_bytes() == b"transport", "transport staging")
        boot.mkdir()
    footprint = {"default": {"elf_bytes": 1_000_000, "elf_load_bytes": 1_200_000},
                 "native": {"elf_bytes": 950_000, "elf_load_bytes": 1_150_000}}
    for engine, path in (("default", default_elf), ("native", native_elf)):
        if path:
            footprint[engine] = elf_footprint(path)
            result[f"{engine}_elf"] = footprint[engine]
    # The capacity line as sshd prints it (ssh/src/absd.rs).
    line = ("SERVED CAPACITY boot=" + "a" * 32 + " accepted_reclaimed=3 slots=0 pool=0 net_sockets=1 net_closing=0 "
            "processes=4 handles=30 pipes=6 cells=2 frames=2100 heap_pages_peak=140 link=up heap_free_pages=12\n")
    parsed = capacity_lines("x\n" + line + line.replace("=3 ", "=4 ", 1))
    require(len(parsed) == 2 and parsed[0]["frames"] == 2100 and parsed[0]["heap_pages"] == 140
            and parsed[1]["accepted_reclaimed"] == 4 and parsed[0]["link"] == "up", f"{parsed}")
    require(capacity_lines(line.replace(" heap_free_pages=12", ""))[0]["heap_free_pages"] is None, "optional field")
    require(not capacity_lines(line.replace("frames=2100", "frames=")), "malformed refused")
    require(current_journal_ready("LOGD READY boot=ok\n"), "initial collector readiness")
    require(not current_journal_ready("LOGD READY boot=ok\nLOGD TRANSIENT attachment failed\n"), "collector restart is not ready")
    require(current_journal_ready("LOGD READY boot=ok\nLOGD TRANSIENT attachment failed\nlogd: generation ended. service=logd\nLOGD READY boot=ok\n"), "replacement collector readiness")
    require(not current_journal_ready("LOGD READY boot=ok\nlogd: generation ended. service=logd\n"), "ended collector is not ready")
    # Slopes: 4000 KiB/s by construction.
    good = [synthetic_boot("default-1", "default"), synthetic_boot("native-1", "native"),
            synthetic_boot("default-2", "default"), synthetic_boot("native-2", "native")]
    rate = slope_kibps(ZEROS_SIZES, good[0]["zeros_ms"])
    require(abs(rate - 4000) < 1, f"slope {rate}")
    verdict, table, why = judge(good, footprint)
    require(verdict == "PASS" and len(table) == len(THRESHOLDS), f"{verdict} {why}")
    # Each declared regression is caught, and only by its own rule.
    cases = {
        "slow native": [good[0], synthetic_boot("native-1", "native", 1.5), good[2],
                        synthetic_boot("native-2", "native", 1.5)],
        "native heap": [good[0], synthetic_boot("native-1", "native", heap=200), good[2],
                        synthetic_boot("native-2", "native", heap=200)],
        "native frames": [good[0], synthetic_boot("native-1", "native", frames=2500), good[2],
                          synthetic_boot("native-2", "native", frames=2500)],
        "inexact": [good[0], synthetic_boot("native-1", "native", exact=False), good[2], good[3]],
        "missing boot": good[:3],
        "no engine line": [good[0], dict(good[1], engine_line=False), good[2], good[3]],
        "engine line on default": [dict(good[0], engine_line=True), good[1], good[2], good[3]],
    }
    for label, boots in cases.items():
        verdict, _, why = judge(boots, footprint)
        require(verdict == "FAIL", f"{label}: {verdict} {why}")
    big = dict(footprint, native={"elf_bytes": footprint["default"]["elf_bytes"] * 1.2,
                                  "elf_load_bytes": footprint["default"]["elf_load_bytes"]})
    require(judge(good, big)[0] == "FAIL", "ELF growth caught")
    noisy = [good[0], good[1], synthetic_boot("default-2", "default", 1.6), good[3]]
    require(judge(noisy, footprint)[0] == "INDETERMINATE", "noisy default pair is indeterminate")
    # Noise outranks a threshold breach; it never excuses a correctness defect.
    ordering = ordering_cases(good)
    for label, (boots, expect) in ordering.items():
        verdict, _, why = judge(boots, footprint)
        require(verdict == expect, f"{label}: {verdict} (expected {expect}) {why}")
    # Mutants of the ordering, each caught by the cases above.
    killed = judge_mutants(good, footprint)
    # Within the bounds: 10% slower and 20% more heap still passes.
    near = [good[0], synthetic_boot("native-1", "native", 1.1, heap=120), good[2],
            synthetic_boot("native-2", "native", 1.1, heap=120)]
    require(judge(near, footprint)[0] == "PASS", f"near: {judge(near, footprint)[2]}")
    # The measurement loop with real processes (timing path, exactness).
    rec = measure(local_run, rounds=2, login_rounds=2)
    require(rec["exact"] and not rec["errors"] and len(rec["zeros_ms"][ZEROS_SIZES[-1]]) == 2, f"{rec['errors']}")
    bad = measure(lambda c, s, t: (0, b"x", b""), rounds=1, login_rounds=1)
    require(not bad["exact"] and bad["errors"], "an inexact transfer is recorded")
    # A timed-out sample must remain a failure. Earlier samples and the
    # received byte count must survive without writing the payload to logs.
    samples = []

    def partial(command, stdin, timeout):
        if command.endswith("exit 0"):
            return 0, b"", b""
        raise subprocess.TimeoutExpired(command, timeout, output=b"abc")

    try:
        measure(partial, sizes=(8,), rounds=1, login_rounds=1, observe=samples.append)
    except subprocess.TimeoutExpired:
        pass
    else:
        require(False, "timed-out sample accepted")
    require([(s["outcome"], s["received"], s["expected"]) for s in samples] ==
            [("exact", 0, 0), ("timeout", 3, 8)], "missing partial measurement")
    require("abc" not in json.dumps(samples), "partial payload disclosed")
    loaded = load(local_run, itertools.count().__next__)   # local stand-in: authenticated at once
    require(loaded["exact"], f"{loaded}")
    # The per-source pre-auth limit (PREAUTH_PER_SOURCE): every case's
    # connection pattern against a model of sshd's rule, and mutants that
    # reintroduce the d4e539f5 harness defect, each caught.
    preauth = preauth_cases(globals())
    require(not preauth, f"pre-auth limit exceeded: {preauth}")
    preauth_killed = preauth_mutants()
    # restart's stale pre-auth socket: generation 1's bytes drained before
    # the reboot, only bytes after it judged (5a5c5cb7 development run).
    stale = stale_socket_cases(globals())
    require(not stale, f"stale socket reading: {stale}")
    stale_killed = stale_mutants()
    require(banner_cases(globals()) == 2, "banner readiness must retry a pre-DHCP connection")
    preflight = preflight_cases()
    preflight_order = preflight_order_cases()
    result.update({"thresholds": len(THRESHOLDS), "rejected_cases": len(cases) + 1,
                   "preflight_controls": preflight, "preflight_order_controls": preflight_order,
                   "ordering_cases": len(ordering), "ordering_mutants_killed": killed,
                   "preauth_per_source": PREAUTH_PER_SOURCE, "preauth_mutants_killed": preauth_killed,
                   "stale_mutants_killed": stale_killed, "local_measure_ms": {
        "login": rec["login_ms"], "zeros_largest": rec["zeros_ms"][ZEROS_SIZES[-1]]}, "local_load": loaded,
        "table_example": render(table).splitlines()[:3]})
    return result


# ---------------------------------------------------------------- guest cases

def elf_gate():
    """scripts/check-native-netstack-elf.py: the engine an ELF links, read
    from the artifact (the build script's tree guard covers only what it
    compiles; a booted ELF may come from anywhere)."""
    spec = importlib.util.spec_from_file_location("elf_gate", here / "check-native-netstack-elf.py")
    gate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gate)
    return gate


def check_elfs(native_elf, default_elf):
    """The OK lines, or SystemExit before anything boots."""
    gate = elf_gate()
    return [gate.check(p, role) for role, p in (("native", native_elf), ("default", default_elf)) if p]


def gated_elf_digests(lines):
    digests = {}
    for line in lines:
        match = re.match(r"^NETSTACK ELF OK role=(native|default) smoltcp=\d+ absd_netstack=\d+ "
                         r"engine_line=\d+ provenance=\S+ sha256=([0-9a-f]{64}) ", line)
        if not match or match.group(1) in digests:
            raise ValueError(f"malformed or duplicate ELF gate line: {line!r}")
        digests[match.group(1)] = match.group(2)
    return digests


def elf_identity_refusal(role, observed, gated):
    expected = gated.get(role)
    if expected is None:
        return f"{role}: no gated artifact identity"
    actual = observed.get("sha256")
    if actual != expected:
        return f"{role}: artifact sha256={actual} differs from gated sha256={expected}"
    return None


def snapshot_elfs(paths, work, gated):
    destination = work / "gated-inputs"
    destination.mkdir(mode=0o700)
    snapshots = {}
    for role, path in paths.items():
        snapshot = destination / f"{role}.elf"
        shutil.copyfile(path, snapshot)
        refusal = elf_identity_refusal(role, elf_footprint(snapshot), gated)
        if refusal:
            raise ValueError(f"snapshot: {refusal}")
        snapshots[role] = snapshot
    return snapshots


def guest_module():
    spec = importlib.util.spec_from_file_location("link_matrix", here / "link-matrix.py")
    link = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(link)
    return link


def stage_worker(boot_directory, worker, transport):
    directory = boot_directory.with_name(boot_directory.name + "-worker")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    staged = directory / "sshd.elf"
    shutil.copy2(worker, staged)
    shutil.copy2(transport, directory / "ssh-transport.elf")
    return staged


def make_matrix(link, args, rest, work, before_matrix=None):
    ssh_absd = link.ssh_absd

    class EngineTarget(link.LinkTarget):
        sshd_elf = None

        def sshd_iso(self, regenerate=False):
            iso = self.iso(0, self.sshd_elf, options="net fsd served", server=self.root / "absd-fsd.elf")
            link.host_rules()
            return iso

    class EngineMatrix(link.LinkMatrix):
        def boot(self, name, link_up=True, reboot="allow"):
            return super().boot(name, link_up, reboot, self.work / name / "network.pcap")

        def run(self, command, stdin=b"", timeout=300):
            return self.client.run(self.op, command, stdin=stdin, timeout=timeout)

        def idle_capacity(self, at_least=0, timeout=120):
            """The first quiescent capacity line once at least `at_least`
            connections were reclaimed."""
            lines = self.until("quiescent capacity line", lambda: [c for c in capacity_lines(self.part()[1])
                                                                     if c["accepted_reclaimed"] >= at_least], timeout)
            return lines[0]

        def engine_boot(self, name, engine):
            self.t.sshd_elf = stage_worker(self.work / name, elfs[engine], self.t.root / "ssh-transport.elf")
            pid = self.boot(name)
            self.await_net(1, "up")
            self.until("current journal collector readiness", lambda: current_journal_ready(self.t.serial()))
            await_ssh_banner(self.t.port, lambda: self.t.proc.poll() is None)
            worker = self.part()[1]
            return pid, (ENGINE_LINE in worker)

        def compare(self):
            boots = []
            for i, engine in enumerate(BOOTS):
                name = f"compare-{i + 1}-{engine}"
                _, line = self.engine_boot(name, engine)
                idle = self.idle_capacity()
                # Diagnostic observations only. A partial series never reaches judge().
                with (self.work / name / "samples.jsonl").open("x") as samples:
                    rec = measure(self.run, observe=lambda sample: print(
                        json.dumps(sample), file=samples, flush=True))
                done = self.idle_capacity(idle["accepted_reclaimed"] + MEASURE_CONNECTIONS)
                loaded = load(lambda c, s, t: self.run(c, s, t), self.children)
                after = self.idle_capacity(done["accepted_reclaimed"] + LOAD_SESSIONS, timeout=300)
                rec.update(name=name, engine=engine, engine_line=line, idle=idle, load=after,
                           load_exact=loaded["exact"], load_seconds=loaded["seconds"])
                boots.append(rec)
                self.halt(name)
                self.qmp.close()
                print(f"NETSTACK ENGINE COMPARE BOOT {name} engine_line={line} exact={rec['exact']} "
                      f"load_exact={loaded['exact']}", flush=True)
            footprint = {e: elf_footprint(p) for e, p in elfs.items()}
            verdict, table, why = judge(boots, footprint)
            self.result = {"boots": boots, "footprint": footprint, "table": table, "reasons": why,
                           "thresholds": THRESHOLDS, "noise": NOISE, "disposition": verdict}
            print(render(table), flush=True)
            self.check(f"engine comparison within the declared thresholds ({verdict})", verdict != "FAIL",
                       "; ".join(why))
            self.mark(f"NETSTACK ENGINE COMPARE {verdict}")

        def flap(self):
            t, result = self.t, {}
            pid, line = self.engine_boot("flap", "native")
            self.check("the booted sshd runs the ABSD engine", line, self.part()[1][-400:])
            idle = self.idle_capacity()
            self.check("the idle capacity line says link=up", idle["link"] == "up", repr(idle))
            long = self.session(t.sleep_command(600))
            transfer = self.transfer(result, 600)
            for cycle in range(FLAPS):
                self.qmp.set_link(False)
                self.await_net(2 + 2 * cycle, "down")
                time.sleep(FLAP_SECONDS)
                self.qmp.set_link(True)
                self.await_net(3 + 2 * cycle, "up")
                time.sleep(FLAP_SECONDS)
            self.check("the transfer was still in flight across the flaps", transfer.is_alive())
            self.qmp.set_link(False)
            self.await_net(2 + 2 * FLAPS, "down")
            time.sleep(OUTAGE_SECONDS)
            self.qmp.set_link(True)
            self.await_net(3 + 2 * FLAPS, "up")
            transfer.join(600)
            rc, out, err = result.get("r", (None, b"", b"no result"))
            self.check("established connection: the transfer outstanding across flaps and outage arrives intact",
                       rc == 0 and out == t.large_output_expect(TRANSFER_BYTES), f"rc={rc} len={len(out)} {err!r}")
            self.check("established connection: the long session survived", long.poll() is None)
            lines = link.NET.findall(self.part()[1])
            self.check("one SSH NET line per transition, none repeated",
                       len(lines) == 3 + 2 * FLAPS and all(a[0] != b[0] for a, b in zip(lines, lines[1:])),
                       repr(lines))
            self.motd("a new login after the outage")
            long.kill()
            long.communicate(timeout=30)
            # The transfer, the long session and the login: three reclaimed.
            after = self.idle_capacity(idle["accepted_reclaimed"] + 3, timeout=180)
            self.check("no residue: the next quiescent occupancy equals the idle one, link=up",
                       all(after[k] == idle[k] for k in OCCUPANCY) and after["link"] == "up", f"{idle} -> {after}")
            self.check("no SSH NET TX line (QEMU completes every send)", "SSH NET TX " not in self.part()[1])
            self.result = {"idle": idle, "after": after, "net_lines": lines, "flaps": FLAPS,
                           "outage_s": OUTAGE_SECONDS, "transfer_bytes": TRANSFER_BYTES}
            self.streak_kept("flap", pid)
            self.mark(f"NETSTACK ENGINE FLAP OK cycles={FLAPS} outage_s={OUTAGE_SECONDS} transfer_bytes={TRANSFER_BYTES}")

        def restart(self):
            t = self.t
            pid, line = self.engine_boot("restart", "native")
            self.check("generation 1 runs the ABSD engine", line, self.part()[1][-400:])
            first = self.idle_capacity()
            public = re.search(r"SSH HOST KEY (?:GENERATED|LOADED) (ssh-ed25519 \S+)", self.part()[1]).group(1)
            # Mid-matrix: traffic before the stop.
            for _ in range(3):
                self.motd("a login before the restart")
            rc, out, _ = self.run(t.large_output(1 << 20))
            self.check("a transfer before the restart", rc == 0 and out == t.large_output_expect(1 << 20))
            # PREAUTH_PER_SOURCE: the held session is authenticated (its own
            # child, not any earlier one) before the raw pre-auth socket
            # opens, so the reboot login is the second unauthenticated
            # connection, not the third (d4e539f5 development run: refused).
            held, raw = hold_then_open(
                lambda: subprocess.Popen(self.client.base(self.op) + [t.sleep_command(600)], stdin=subprocess.PIPE,
                                         stdout=subprocess.PIPE, stderr=subprocess.PIPE),
                lambda: socket.create_connection(("127.0.0.1", t.port), timeout=30), self.children)
            self.check("the held session is authenticated", held.poll() is None, f"rc={held.returncode}")
            # Everything generation 1 sends this socket (banner, KEXINIT)
            # is drained and recorded now, so the check after the reboot
            # judges only bytes sent after it (5a5c5cb7 development run: one
            # recv left generation 1's KEXINIT buffered).
            buffered, early_eof = drain_buffered(raw)
            gen1 = ssh_stream_summary(buffered)
            print(f"NETSTACK ENGINE RESTART PREAUTH BUFFERED bytes={gen1['bytes']} banner={gen1['banner']!r} "
                  f"packet_types={gen1['packet_types']} first_kex={gen1['first_kex']} sha256={gen1['sha256']}", flush=True)
            self.check("a pre-auth connection is held (server banner read)",
                       buffered.startswith(b"SSH-2.0-") and not early_eof, f"{gen1} eof={early_eof}")
            rc, out, err = self.ssh("reboot")
            self.check("sshd stopped by an orderly reboot", rc == 0, f"rc={rc} {err!r}")
            _, serial2, worker2 = link.recovery.ready(t, 1, pid)
            link.recovery.recovery_lines(serial2, worker2, 0, "ended")
            self.check("generation 2: same QEMU, the ABSD engine, SSH LISTENING",
                       t.proc.pid == pid and ENGINE_LINE in worker2 and "SSH LISTENING" in worker2, worker2[-400:])
            again = re.search(r"SSH HOST KEY (GENERATED|LOADED) (ssh-ed25519 \S+)", worker2)
            self.check("generation 2 loaded the same host key", again is not None and again.group(1) == "LOADED"
                       and again.group(2) == public, repr(again and again.groups()))
            second = self.until("generation 2 capacity", lambda: capacity_lines(link.recovery.boot_parts(t)[1][1]))[0]
            self.check("the same idle occupancy as generation 1 (no stale socket or reservation)",
                       all(second[k] == first[k] for k in OCCUPANCY) and second["link"] == "up", f"{first} -> {second}")
            # The old connections: closed by the orderly stop, or their next
            # segment meets the fresh engine; either way they end, never hang.
            held_before = "closed-by-stop" if held.poll() is not None else "open"
            try:
                held.stdin.write(b"x\n")
                held.stdin.flush()
            except BrokenPipeError:
                pass
            try:
                held.wait(timeout=90)
            except subprocess.TimeoutExpired:
                held.kill()
                held.wait(timeout=30)
                self.check("the held session's next segment is refused by the fresh engine", False, "client hung 90 s")
            self.check("the held session ended with an error status (stop or reset), not a clean exit",
                       held.returncode != 0, f"rc={held.returncode}")
            try:
                outcome, new = stale_outcome(raw)
            finally:
                raw.close()
            if new:
                print(f"NETSTACK ENGINE RESTART PREAUTH NEW AFTER REBOOT {ssh_stream_summary(new)}", flush=True)
            self.check("the held pre-auth connection is refused (EOF or reset, no byte after the reboot)",
                       outcome in ("eof", "reset"), outcome)
            # The listener's admission is back: the connection limit, all
            # live at once, started one at a time (PREAUTH_PER_SOURCE).
            # Counted in generation 2's log: self.children() reads boot 1's.
            procs = staggered(lambda: subprocess.Popen(self.client.base(self.op) + [t.sleep_command(30)],
                                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE),
                              LOAD_SESSIONS, lambda: len(re.findall(r"SSH SESSION CHILD pid=\d+", self.part(1)[1])))
            live = [p.poll() is None for p in procs]
            codes = [p.wait(timeout=120) for p in procs]
            self.check(f"{LOAD_SESSIONS} concurrent sessions admitted after the restart",
                       all(live) and codes == [0] * LOAD_SESSIONS, f"live={live} rc={codes}")
            self.motd("a login after the restart")
            self.result = {"first": first, "second": second, "held_rc": held.returncode, "held_before": held_before,
                           "preauth": outcome, "preauth_gen1_buffered": gen1,
                           "concurrent": codes}
            self.halt("restart")
            self.qmp.close()
            self.mark("NETSTACK ENGINE RESTART OK generations=2 held_refused=2 concurrent=4")

    elfs = {"native": pathlib.Path(args.native_elf).resolve()}
    if args.default_elf:
        elfs["default"] = pathlib.Path(args.default_elf).resolve()
    base = ssh_absd.target(rest)
    target = EngineTarget.__new__(EngineTarget)
    target.__dict__.update(base.__dict__)
    if before_matrix is not None:
        before_matrix(target)
    return EngineMatrix(target, work), target


def main():
    import argparse
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--dry-run", type=pathlib.Path, metavar="WORK")
    ap.add_argument("--case", choices=CASES)
    ap.add_argument("--work", type=pathlib.Path)
    ap.add_argument("--native-elf")
    ap.add_argument("--default-elf")
    args, rest = ap.parse_known_args()
    if args.self_test or args.dry_run:
        gated = check_elfs(args.native_elf, args.default_elf)
        tested = self_test(args.default_elf, args.native_elf)
        tested["elf_gate"] = gated
        if args.dry_run:
            args.dry_run.mkdir(mode=0o700, parents=True, exist_ok=False)
            plan = {"self_test": tested, "cases": CASES, "thresholds": THRESHOLDS, "noise": NOISE,
                    "boots": BOOTS, "zeros_sizes": ZEROS_SIZES, "echo_sizes": ECHO_SIZES, "rounds": ROUNDS,
                    "login_rounds": LOGIN_ROUNDS, "load": {"sessions": LOAD_SESSIONS, "echo": LOAD_ECHO,
                                                           "zeros": LOAD_ZEROS},
                    "flap": {"cycles": FLAPS, "seconds": FLAP_SECONDS, "outage_s": OUTAGE_SECONDS,
                             "transfer_bytes": TRANSFER_BYTES},
                    "runs": {c: f"python3 -I scripts/netstack-engine-matrix.py --case {c} --work WORK-{c} "
                                f"--native-elf sshd-netstack.elf{' --default-elf sshd.elf' if c == 'compare' else ''} "
                                "--kernel KERNEL-RUN --shell commands/absd-sh "
                                "--qemu 'qemu-system-x86_64 -accel kvm -cpu max,vendor=GenuineIntel,+rdrand'"
                             for c in CASES}}
            (args.dry_run / "PLAN.json").write_text(json.dumps(plan, indent=2) + "\n")
            print("NETSTACK ENGINE MATRIX DRY-RUN PASS plan=" + str(args.dry_run / "PLAN.json"))
        else:
            print(json.dumps(tested, indent=2))
            print("NETSTACK ENGINE MATRIX SELF-TEST PASS")
        return
    if not (args.case and args.work and args.native_elf) or (args.case == "compare" and not args.default_elf):
        ap.error("a guest run needs --case, --work, --native-elf (and --default-elf for compare)")
    raise SystemExit("private guest execution unavailable in the source snapshot")
    gated_lines = check_elfs(args.native_elf, args.default_elf)
    for line in gated_lines:
        print(line, flush=True)
    link = guest_module()
    work = args.work.resolve()
    matrix, target = None, None
    result, preflight = {}, {}
    owns_work = False
    preflight_complete = False
    disposition, error = "FAIL", None
    initial_footprints, gated_digests = {}, {}
    artifact_snapshots = {}
    try:
        work.mkdir(mode=0o700, parents=True, exist_ok=False)
        owns_work = True
        gated_digests = gated_elf_digests(gated_lines)
        paths = {role: pathlib.Path(path) for role, path in
                 (("native", args.native_elf), ("default", args.default_elf)) if path}
        for role, path in paths.items():
            initial_footprints[role] = elf_footprint(path)
            refusal = elf_identity_refusal(role, initial_footprints[role], gated_digests)
            if refusal:
                raise ValueError(refusal)
        snapshots = snapshot_elfs(paths, work, gated_digests)
        artifact_snapshots = {role: str(path) for role, path in snapshots.items()}
        run_args = argparse.Namespace(**vars(args))
        for role, path in snapshots.items():
            setattr(run_args, f"{role}_elf", str(path))
        def preflight_target(selected):
            nonlocal preflight_complete
            preflight.update(launcher_preflight(link, selected.qemu, work))
            preflight_complete = True
        matrix, target = make_matrix(link, run_args, rest, work, before_matrix=preflight_target)
        matrix.result = {}
        matrix.preflight = preflight
        print("NETSTACK ENGINE PREFLIGHT OK", flush=True)
        getattr(matrix, args.case)()
        disposition = matrix.result.get("disposition", "PASS")
    except (link.sm.Failed, link.ssh_absd.Failed, RuntimeError, link.Refused, OSError, ValueError,
            subprocess.CalledProcessError, subprocess.TimeoutExpired, SystemExit) as e:
        error = repr(e)
        if not preflight_complete and (matrix is None or not matrix.preflight):
            preflight["error"] = error
            if matrix is not None:
                matrix.preflight = preflight
    finally:
        if target is not None:
            target.stop()
        if matrix is not None:
            result = matrix.result
            preflight = matrix.preflight
        result["preflight"] = preflight
        if owns_work:
            footprints = {}
            for role, path in (("native", args.native_elf), ("default", args.default_elf)):
                if not path:
                    continue
                try:
                    footprints[role] = elf_footprint(path)
                except (OSError, ValueError, struct.error, IndexError, OverflowError) as observation_error:
                    footprints[role] = {"error": repr(observation_error)}
            for role, observed in footprints.items():
                if "error" in observed:
                    if disposition == "PASS":
                        disposition = "FAIL"
                    if error is None:
                        error = observed["error"]
                else:
                    identity_refusal = elf_identity_refusal(role, observed, gated_digests)
                    if observed != initial_footprints.get(role) or identity_refusal:
                        disposition = "FAIL"
                        observed["identity_mismatch"] = True
                        if error is None:
                            error = identity_refusal or f"{role} artifact identity changed"
            (work / "RESULT.json").write_text(json.dumps({
            "schema": "absd-netstack-engine-wire/1", "case": args.case, "disposition": disposition,
            "error": error, "checks": matrix.checks if matrix else 0, "marks": matrix.passed if matrix else [],
            "gated_elf_sha256": gated_digests, "artifact_snapshots": artifact_snapshots,
            "result": result, "elfs": footprints}, indent=2, default=str) + "\n")
    print(f"NETSTACK ENGINE {args.case.upper()} {disposition}" + (f" {error}" if error else ""))
    sys.exit({"PASS": 0, "INDETERMINATE": 2}.get(disposition, 1))


if __name__ == "__main__":
    main()
