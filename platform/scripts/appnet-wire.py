#!/usr/bin/env python3
"""#225 first-slice wire test: an ordinary shell-launched program obtains
policy-authorized outbound TCP through the session's issuer and fetches
exact bytes from an independent Linux fixture; the refusals hold.

Not general-networking acceptance. It establishes only the first slice
(issue #225 milestone 3 subset) on QEMU user networking; DESIGN.md and
RESULT.md in the #225 lane say what remains (link-down, firewall, local
console, concurrency on the wire, IPv6, TLS, inbound).

The fixtures run on this Linux host, outside the guest, reached through
QEMU's user network at 10.0.2.2 (the host's loopback):

  * an HTTP/1.1 server (allowed port), a second one on a port the policy
    does not allow, both counting the connections they accepted;
  * a UDP DNS server answering fixture.absd.test -> 10.0.2.2,
    rebind.absd.test -> 127.0.0.1, and logging every question.

The image's /etc/net-access.conf allows fixture.absd.test and
rebind.absd.test on the HTTP port only, with resolver 10.0.2.2:DNSPORT and
the fixture's name bound to QEMU's private network by an `in` range.
The client is the lane's net-fetch.elf, uploaded to /home/operator/fetch
(not installed in /bin by this lane).

Markers (each printed only when every check behind it held):

  APPNET FETCH OK          `net fetch` from a non-PTY shell session and from
                           an interactive shell resolves the name, connects
                           and writes the exact fixture bytes (sha256);
                           a same-host redirect and a chunked body too
  APPNET REFUSALS OK       forbidden port (no connection reached the port),
                           name not in policy (no DNS question asked),
                           unlisted literal address, loopback DNS answer,
                           redirect to a forbidden name and byte budget all
                           refuse, typed; the session keeps working afterwards
  APPNET REVOCATION OK     a grant ends with its lifetime; a disconnect
                           ends the session and the fixture sees its
                           connection torn down long before the drip ends;
                           `config show` from another session fences
                           nothing (no APPNET FENCE record) while that
                           session's grant keeps delivering bytes to its
                           client; a malformed request stream (impossible
                           length, stalled partial frame; `appnet-probe`)
                           poisons only that command's scope and the next
                           command on the same session and channel is served
  APPNET MANAGEMENT OK     two hostile sessions (started one at a time) hold
                           and churn the whole application capacity, half of
                           it through resisting clients (one floods requests
                           and never reads replies, one keeps OPENing through
                           a drain then parks a partial frame); a third
                           principal's net command is
                           refused `quota`; fresh management SSH logins stay
                           within max(5 s, 3 x the unloaded median). The
                           SSH connection limit (four, #234) is separate and
                           not what this shows.
  APPNET ADMINISTRATION OK with the same load at capacity, `config apply`
                           and shutdown complete within their bounds, and
                           each fences every held grant, the resisting
                           clients' included, together (one 1.5 s cluster)
                           within the 2 s drain of the request, shutdown's
                           before QEMU exits; during the apply's drain OPENs
                           keep arriving (refused) and a parked partial
                           frame is poisoned, and the journal holds each
                           administrative fence
  APPNET WIRE OK           all of the above, and sshd's journal names the
                           scopes, grants and refusals

The half-capacity throughput measurement runs in a separate one-session cell.
Physical drip freshness is only a setup hint. The quota verdict requires the
exact EXEC's trusted version 1 LEASE and first-OPEN POOL audit records, showing
six live grants with positive remaining lifetime at the broker decision. A
missing, ambiguous, incomplete or non-full witness is INDETERMINATE (exit 2),
never retried into a pass. See docs/APPNET-WIRE.md for audit and receipt fields.

Observation (owner, m54fix-3): every journal record from before the first
net command to the shutdown request is streamed live (`Follower`); any
sequence gap, loss flag, suppression, producer drop or follower lag fails
the run, checked after each case that judges by the journal and under the
hostile load.
"""

import os as _oracle_os
import sys as _oracle_sys

if not __debug__ or (not _oracle_sys.flags.ignore_environment and _oracle_os.environ.get("PYTHONOPTIMIZE")):
    raise SystemExit("appnet-wire: optimized Python is refused")


def _oracle_require(condition, message=None):
    """Keep verdict checks and lazy AssertionError diagnostics under optimization."""
    if not condition:
        if message is None:
            raise AssertionError("oracle check failed")
        raise AssertionError(message())


import argparse
import errno
import hashlib
import http.server
import importlib.util
import json
import os
import pathlib
import queue
import random
import re
import select
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time
import traceback
import uuid

here = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(here))
spec = importlib.util.spec_from_file_location("operator_matrix", here / "operator-matrix.py")
om = importlib.util.module_from_spec(spec)
spec.loader.exec_module(om)
sm = om.sm

NAME = "fixture.absd.test"
REBIND = "rebind.absd.test"
OTHER = "other.absd.test"
TTL0 = "ttl0.absd.test"
# Declared bounds (ssh/src/appnet_session.rs): drain 2 s, configuration hold 5 s.
DRAIN_S = 2
HOLD_S = 5
# Generous allowances for guest scheduling and the configuration commit itself.
CONFIG_BOUND_S = HOLD_S + 15
SHUTDOWN_BOUND_S = 60
HOSTILE_SESSIONS = 2
LIFETIME_S = 30  # the wire policy's lifetime-ms
CLUSTER_S = 1.5  # closes are seen when they happen (drip_peer_gone); allowance for guest scheduling
DOC = bytes(random.Random(225).getrandbits(8) for _ in range(200_000))
BIG = bytes(random.Random(226).getrandbits(8) for _ in range(2 << 20))
DRIP_SECONDS = 90


class BigDiagnostics:
    """Opt-in host-leg observations. These records do not judge teardown."""

    def __init__(self, path, expiry_window=None, *, exhaust_only=False):
        self.expiry_window = expiry_window
        self.exhaust_only = exhaust_only
        self.expiry_closed = threading.Event()
        self.exhaust_started = None
        self.retained_ordinal = None
        self.path = pathlib.Path(path)
        os.close(os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        self.lock = threading.Lock()
        self.requests = {}
        self.starts = {}
        self.admission_failures = set()
        self.ordinal = 0
        self.selection = None
        self.pending = queue.SimpleQueue()
        self.finished = False
        self.write_error = None
        self.writer = threading.Thread(target=self.persist, daemon=True)
        self.writer.start()

    def write_row(self, stream, row):
        stream.write(json.dumps(row, sort_keys=True) + "\n")
        stream.flush()

    def persist(self):
        try:
            with self.path.open("a", encoding="utf-8") as stream:
                while (row := self.pending.get()) is not None:
                    self.write_row(stream, row)
        except OSError as error:
            self.write_error = error

    def record(self, identity, event, *, observed_ns=None, **detail):
        with self.lock:
            if not self.finished:
                self.enqueue(identity, event, observed_ns, detail)

    def enqueue(self, identity, event, observed_ns, detail):
        stamp = time.monotonic_ns() if observed_ns is None else observed_ns
        self.pending.put(dict(identity, event=event, monotonic_ns=stamp, **detail))

    def begin(self, sock):
        with self.lock:
            if self.finished or self.exhaust_only and self.exhaust_started is None:
                return None
            self.ordinal += 1
            ordinal = self.ordinal
            started = time.monotonic_ns()
            self.starts[ordinal] = started
            identity = {"request": ordinal}
            try:
                identity.update(local=sock.getsockname(), peer=sock.getpeername())
                if self.expiry_window is not None and self.exhaust_started is not None and self.retained_ordinal is None:
                    self.retained_ordinal = ordinal
                    watch = ExpiryPeerWatch(self, identity, sock, started, self.expiry_window)
                else:
                    watch = BigPeerWatch(self, identity, sock)
            except (OSError, RuntimeError) as error:
                self.admission_failures.add(ordinal)
                self.enqueue(identity, "observer-admission-error", started, {
                    "error_type": type(error).__name__, "errno": getattr(error, "errno", None),
                })
                return None
            self.enqueue(identity, "request", started, {})
            self.requests[sock] = watch
        return watch

    def stop_observing(self, sock):
        with self.lock:
            watch = self.requests.get(sock)
        if watch is not None:
            watch.stop()
        return watch

    def local_closed(self, sock, watch, observed_ns):
        watch.thread.join()
        with self.lock:
            if not self.finished:
                if not watch.observed:
                    self.enqueue(watch.identity, "no-peer-event-before-local-close", observed_ns, {})
                self.enqueue(watch.identity, "local-close", observed_ns, {})
            self.requests.pop(sock, None)
            if watch.identity["request"] == self.retained_ordinal:
                self.expiry_closed.set()

    def begin_exhaust(self):
        with self.lock:
            started = time.monotonic_ns()
            self.exhaust_started = started
            self.retained_ordinal = None
            self.expiry_closed.clear()
            self.enqueue({}, "exhaust-begin", started, {})
        return started

    def end_exhaust(self, started):
        ended = time.monotonic_ns()
        with self.lock:
            self.exhaust_started = None
            eligible = [ordinal for ordinal, begin in self.starts.items() if started <= begin <= ended]
            unique = len(eligible) == 1 and eligible[0] not in self.admission_failures
            selected = eligible[0] if unique else None
            self.selection = selected
            self.enqueue({}, "exhaust-selection", ended, {
                "status": "unique" if selected is not None else "incomplete",
                "started_ns": started, "ended_ns": ended,
                "eligible_requests": eligible, "selected_request": selected,
            })

    def finish_expiry(self):
        with self.lock:
            started = self.starts.get(self.selection)
        if started is not None:
            deadline = started + int((LIFETIME_S + 3.5) * 1e9)
            self.expiry_closed.wait(max(0, (deadline - time.monotonic_ns()) / 1e9))
        if not self.finish(wait_seconds=1):
            return False, "expiry trace drain timed out"
        if self.write_error is not None:
            return False, "expiry trace write failed"
        try:
            with self.path.open("rb") as stream:
                trace = stream.read(131073)
            if len(trace) > 131072 or not trace.endswith(b"\n"):
                return False, "expiry trace incomplete"
            return expiry_witness([json.loads(line) for line in trace.splitlines()])
        except (OSError, ValueError):
            return False, "expiry trace unreadable"

    def finish(self, wait_seconds=None):
        with self.lock:
            if self.finished:
                return not self.writer.is_alive()
            active = sorted(watch.identity["request"] for watch in self.requests.values())
            complete = self.selection is not None and not active and not self.admission_failures
            self.enqueue({}, "diagnostic-terminal", None, {
                "status": "complete" if complete else "incomplete",
                "selected_request": self.selection, "active_requests": active,
                "observer_admission_failures": sorted(self.admission_failures),
            })
            self.finished = True
            self.pending.put(None)
        self.writer.join(wait_seconds)
        if self.write_error is not None:
            print(f"appnet /big diagnostics incomplete: {self.write_error}", file=sys.stderr)
        return not self.writer.is_alive()

    @staticmethod
    def write_status(error):
        return "write-reset" if error.errno == errno.ECONNRESET else "write-error"


class BigPeerWatch:
    """Observe readiness before local close without recv or reading SO_ERROR."""

    def __init__(self, diagnostics, identity, sock):
        self.diagnostics = diagnostics
        self.identity = identity
        self.sock = sock
        self.fd = sock.fileno()
        self.stopped = threading.Event()
        self.observed = False
        self.poller = select.poll()
        self.poller.register(self.fd, select.POLLRDHUP | select.POLLHUP | select.POLLERR)
        self.thread = threading.Thread(target=self.observe, daemon=True)
        self.thread.start()

    def stop(self):
        self.stopped.set()

    def record(self, event, **detail):
        self.diagnostics.record(self.identity, event, **detail)

    def observe(self):
        while not self.stopped.is_set():
            events = self.poller.poll(25)
            if events and not self.stopped.is_set():
                _, flags = events[0]
                try:
                    tcp_state = self.sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1)[0]
                except OSError as error:
                    if not self.stopped.is_set():
                        self.observed = True
                        self.record("peer-inspection-error", readiness=flags, errno=error.errno)
                    return
                observed_ns = time.monotonic_ns()
                if self.stopped.is_set():
                    return
                if flags & (select.POLLERR | select.POLLNVAL):
                    event = "peer-error-unclassified"
                elif flags & select.POLLRDHUP and tcp_state == 8:  # Linux TCP_CLOSE_WAIT
                    event = "peer-write-eof"
                else:
                    event = "peer-hangup-unclassified"
                self.observed = True
                self.record(event, observed_ns=observed_ns, readiness=flags, tcp_state=tcp_state)
                return


def expiry_bracket(lower, upper, opening, closing):
    if upper < opening:
        return "early"
    if lower > closing:
        return "late"
    if opening <= lower <= upper <= closing:
        return "within"
    return "straddling"


def expiry_witness(rows):
    """Accept only a finalized, unique, same-socket pre-cleanup reset bracket."""
    def require(condition, message):
        if not condition:
            raise ValueError(message)

    def one(records, kind):
        matched = [row for row in records if row["event"] == kind]
        require(len(matched) == 1, f"expected one {kind}")
        return matched[0]

    def stamp(row):
        value = row["monotonic_ns"]
        require(type(value) is int and value >= 0, "invalid monotonic timestamp")
        return value

    try:
        begin = one(rows, "exhaust-begin")
        selection = one(rows, "exhaust-selection")
        terminal = one(rows, "diagnostic-terminal")
        ordinal = selection["selected_request"]
        require(type(ordinal) is int and ordinal > 0 and selection["status"] == "unique" and
                selection["eligible_requests"] == [ordinal], "exhaust request is not unique")
        require(terminal is rows[-1] and terminal["status"] == "complete" and
                terminal["selected_request"] == ordinal and terminal["active_requests"] == [] and
                terminal["observer_admission_failures"] == [], "expiry trace is not finalized")
        start, end = stamp(begin), stamp(selection)
        require(selection["started_ns"] == start <= end == selection["ended_ns"], "exhaust boundaries disagree")
        registrations = [row for row in rows if row["event"] in ("request", "observer-admission-error")]
        eligible = [row for row in registrations if start <= stamp(row) <= end]
        request = one(eligible, "request")
        require(len(eligible) == 1 and request["request"] == ordinal, "unrelated exhaust request")
        require(sum(row["request"] == ordinal for row in registrations) == 1,
                "selected exhaust ordinal was registered more than once")
        for endpoint in (request["local"], request["peer"]):
            require(type(endpoint) is list and len(endpoint) == 2 and endpoint[0] == "127.0.0.1" and
                    type(endpoint[1]) is int and 1 <= endpoint[1] <= 65535, "invalid private socket identity")
        events = [row for row in rows if row.get("request") == ordinal]
        require(all((row["local"], row["peer"]) == (request["local"], request["peer"]) for row in events),
                "exhaust socket identity changed")
        invalid = {"observer-admission-error", "expiry-inspection-error", "peer-inspection-error",
                   "expiry-peer-unclassified", "expiry-local-cancel", "expiry-cancel-error",
                   "expiry-write-cancelled", "write-error", "peer-error-unclassified",
                   "peer-hangup-unclassified", "no-peer-event-before-local-close"}
        require(not any(row["event"] in invalid for row in events), "expiry observer or local cleanup failed")
        reset = one(events, "expiry-peer-reset")
        closed = one(events, "local-close")
        writer = one(events, "write-begin")
        born, lower, upper = stamp(request), reset["lower_ns"], reset["upper_ns"]
        require(type(lower) is int and type(upper) is int and upper == stamp(reset) and
                expiry_bracket(lower, upper, born + (LIFETIME_S - 3) * 10**9,
                               born + (LIFETIME_S + 3) * 10**9) == reset["window"] == "within",
                "reset bracket is outside the expiry window")
        require(upper <= end, "reset was observed after the exhaust command returned")
        require(born <= stamp(writer) <= upper < stamp(closed) <= stamp(terminal) and end <= stamp(terminal),
                "reset and local close ordering disagree")
        if reset["source"] == "stock-writer":
            failure = one(events, "write-reset")
            require(failure["errno"] == errno.ECONNRESET and stamp(failure) == upper and
                    not any(row["event"] == "write-complete" for row in events), "unproven stock writer reset")
        else:
            require(reset["source"] == "socket-error" and
                    stamp(writer) <= stamp(one(events, "write-complete")) <= upper and
                    not any(row["event"] == "write-reset" for row in events), "unproven post-write socket reset")
        return True, f"request={ordinal} reset_bracket_s=[{(lower-born)/1e9:.6f},{(upper-born)/1e9:.6f}]"
    except (KeyError, TypeError, ValueError) as error:
        return False, str(error)


class ExpiryPeerWatch(BigPeerWatch):
    """Hold one private exhaust socket and observe only its host TCP leg."""

    def __init__(self, diagnostics, identity, sock, started, window):
        self.lifecycle = threading.Lock()
        self.released = threading.Event()
        self.writer_finished = False
        self.cancelled = False
        self.fin_seen = False
        self.last_clear = started
        self.opening, self.closing = (started + int(edge * 1e9) for edge in window)
        # A small cleanup margin is outside the acceptance window. It never qualifies.
        self.cancel_at = self.closing + 100_000_000
        super().__init__(diagnostics, identity, sock)
        self.owner_timer = threading.Timer(self.remaining(), self.cancel)
        self.owner_timer.daemon = True
        try:
            self.owner_timer.start()
        except RuntimeError:
            self.stopped.set()
            raise

    def remaining(self):
        return max(0, (self.cancel_at - time.monotonic_ns()) / 1e9)

    def stop(self):
        super().stop()
        self.owner_timer.cancel()

    def wait_after_write(self):
        if not self.released.wait(self.remaining()):
            self.cancel()

    def record_reset(self, stamp, source):
        lower = self.last_clear
        self.observed = True
        self.record("expiry-peer-reset", observed_ns=stamp, source=source,
                    lower_ns=lower, upper_ns=stamp,
                    window=expiry_bracket(lower, stamp, self.opening, self.closing))

    def writer_result(self, error):
        """Record the stock result and return whether it still counts as a stock error."""
        stamp = time.monotonic_ns()
        with self.lifecycle:
            if self.cancelled:
                self.record("expiry-write-cancelled", observed_ns=stamp,
                            errno=None if error is None else error.errno)
                return False
            if error is None:
                self.record("write-complete", observed_ns=stamp)
                self.writer_finished = True
                return False
            self.record(self.diagnostics.write_status(error), observed_ns=stamp, errno=error.errno)
            if error.errno == errno.ECONNRESET:
                self.record_reset(stamp, "stock-writer")
            self.released.set()
            return True

    def observe(self):
        try:
            self.watch_until_released()
        except OSError as error:
            if not self.stopped.is_set() and not self.cancelled:
                self.record("expiry-inspection-error", errno=error.errno)
            # The socket owner, not this observer, still enforces the cutoff.

    def watch_until_released(self):
        while not self.stopped.is_set() and not self.released.is_set():
            sampled_from = time.monotonic_ns()
            events = self.poller.poll(25)
            stamp = time.monotonic_ns()
            if self.stopped.is_set() or self.released.is_set() or self.cancelled:
                return
            if not events:
                self.last_clear = sampled_from
                continue
            _, flags = events[0]
            if flags & (select.POLLERR | select.POLLHUP | select.POLLNVAL):
                if self.writer_finished:
                    self.observe_pending_error(flags)
                    return
            elif flags & select.POLLRDHUP and not self.fin_seen:
                self.fin_seen = True
                state = self.sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1)[0]
                # CLOSE_WAIT needs no further FIN readiness notification.
                self.poller.modify(self.fd, select.POLLERR | select.POLLHUP)
                with self.lifecycle:
                    if self.stopped.is_set() or self.cancelled:
                        return
                    if state == 8:
                        self.observed = True
                        self.last_clear = sampled_from
                        self.record("peer-write-eof", observed_ns=stamp, readiness=flags, tcp_state=state)
            # Level-triggered readiness may persist until the writer returns.
            self.released.wait(0.025)

    def cancel(self):
        """Stamp the local cutoff before any shutdown, without waiting for observation."""
        with self.lifecycle:
            if self.cancelled or self.stopped.is_set() or self.released.is_set():
                return
            self.cancelled = True
            self.record("expiry-local-cancel")
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError as error:
            self.record("expiry-cancel-error", errno=error.errno)
        finally:
            self.released.set()

    def observe_pending_error(self, flags):
        # Only a completed successful writer may leave the error to observation.
        error = self.sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
        stamp = time.monotonic_ns()
        with self.lifecycle:
            if self.stopped.is_set() or self.cancelled:
                return
            if error == errno.ECONNRESET:
                self.record_reset(stamp, "socket-error")
            else:
                self.observed = True
                self.record("expiry-peer-unclassified", readiness=flags, errno=error)
            self.released.set()


class Fixture:
    """The independent Linux side: two HTTP servers and a DNS server."""

    def __init__(self, big_diagnostics=None):
        self.big_diagnostics = big_diagnostics
        self.accepted = {"http": 0, "deny": 0}
        self.questions = []
        self.drip_closed = threading.Event()
        self.drip_started = threading.Event()
        self.drips = 0
        self.closes = []
        self.starts = {}
        self.drips_lock = threading.Lock()
        # Per-request tags (`/drip?tag=NAME`): each case waits only on its own
        # connection, never on a close left over from an earlier case.
        self.tag_started = {}
        self.tag_closed = {}
        # /big connections: when each began and when the guest tore it down.
        self.big_starts = []
        self.big_closes = []
        self.http = self.serve_http("http")
        self.deny = self.serve_http("deny")
        self.dns = self.serve_dns()
        self.http_port = self.http.server_address[1]
        self.deny_port = self.deny.server_address[1]
        self.dns_port = self.dns.getsockname()[1]

    def serve_http(self, label):
        fixture = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def setup(self):
                fixture.accepted[label] += 1
                super().setup()

            def log_message(self, *args):
                pass

            def send(self, status, body, headers=()):
                self.send_response(status)
                for k, v in headers:
                    self.send_header(k, v)
                if body is not None:
                    self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if body:
                    self.wfile.write(body)

            def do_GET(self):
                host = self.headers.get("Host", "")
                if self.path == "/doc.bin" and host in (f"{NAME}:{fixture.http_port}", f"{TTL0}:{fixture.http_port}"):
                    return self.send(200, DOC)
                if self.path == "/redirect":
                    return self.send(302, b"", [("Location", "/doc.bin")])
                if self.path == "/redirect-out":
                    return self.send(302, b"", [("Location", f"http://{OTHER}:{fixture.http_port}/doc.bin")])
                if self.path == "/chunked":
                    self.send_response(200)
                    self.send_header("Transfer-Encoding", "chunked")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    for at in range(0, len(DOC), 7000):
                        part = DOC[at:at + 7000]
                        self.wfile.write(b"%x\r\n" % len(part) + part + b"\r\n")
                    self.wfile.write(b"0\r\n\r\n")
                    return
                if self.path == "/big":
                    fixture.big_starts.append(time.monotonic())
                    # A small send buffer keeps the write blocked, so the
                    # guest's teardown is seen when it happens (r6 W2).
                    self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 65536)
                    diagnostics = fixture.big_diagnostics
                    watch = diagnostics.begin(self.connection) if diagnostics is not None else None
                    if watch is not None:
                        watch.record("write-begin")
                    retained = isinstance(watch, ExpiryPeerWatch)
                    try:
                        self.send(200, BIG)
                    except OSError as error:
                        if not retained or watch.writer_result(error):
                            fixture.big_closes.append(time.monotonic())
                        if watch is not None and not retained:
                            watch.record(diagnostics.write_status(error), errno=error.errno)
                    else:
                        if retained:
                            watch.writer_result(None)
                            watch.wait_after_write()
                        elif watch is not None:
                            watch.record("write-complete")
                    return
                if self.path == "/drip" or self.path.startswith("/drip?tag="):
                    tag = self.path.partition("?tag=")[2] or None
                    self.send_response(200)
                    self.send_header("Content-Length", str(DRIP_SECONDS * 10))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    fixture.drip_started.set()
                    if tag:
                        fixture.event(fixture.tag_started, tag).set()
                    born = time.monotonic()
                    with fixture.drips_lock:
                        fixture.drips += 1
                        fixture.starts[id(self)] = (born, tag)
                    try:
                        for _ in range(DRIP_SECONDS):
                            self.wfile.write(b"x" * 10)
                            self.wfile.flush()
                            # Wait for the next drip on the socket itself, so a
                            # teardown (FIN or RST) is seen when it happens. A
                            # failing write noticed it only a write or two later
                            # (after a FIN the first write still succeeds): up
                            # to 2 s late, which failed merge57's drain bound
                            # though the guest fenced at +2.0 s.
                            if drip_peer_gone(self.connection, 1.0):
                                raise ConnectionResetError("drip peer closed")
                    except OSError:
                        fixture.drip_closed.set()
                        if tag:
                            fixture.event(fixture.tag_closed, tag).set()
                        fixture.closes.append((time.monotonic(), born, tag))
                    finally:
                        with fixture.drips_lock:
                            fixture.drips -= 1
                            fixture.starts.pop(id(self), None)
                    return
                self.send(404, b"no\n")

        server_type = socketserver.ThreadingTCPServer
        if self.big_diagnostics is not None:
            class DiagnosticServer(socketserver.ThreadingTCPServer):
                def shutdown_request(self, request):
                    diagnostics = fixture.big_diagnostics
                    watch = diagnostics.stop_observing(request)
                    observed_ns = time.monotonic_ns()
                    try:
                        super().shutdown_request(request)
                    finally:
                        if watch is not None:
                            diagnostics.local_closed(request, watch, observed_ns)

            server_type = DiagnosticServer
        server = server_type(("127.0.0.1", 0), Handler)
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return server

    def event(self, table, tag):
        with self.drips_lock:
            return table.setdefault(tag, threading.Event())

    def serve_dns(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        answers = {NAME: [bytes([10, 0, 2, 2])], REBIND: [bytes([127, 0, 0, 1])], OTHER: [bytes([10, 0, 2, 2])],
                   TTL0: [bytes([10, 0, 2, 2])]}
        ttls = {TTL0: 0}

        def loop():
            while True:
                try:
                    packet, peer = sock.recvfrom(1500)
                except OSError:
                    return
                labels, at = [], 12
                while at < len(packet) and packet[at] != 0:
                    labels.append(packet[at + 1:at + 1 + packet[at]].decode(errors="replace"))
                    at += 1 + packet[at]
                if len(packet) < 17 or at + 5 > len(packet):
                    continue
                question = packet[12:at + 5]
                qtype = struct.unpack("!H", packet[at + 1:at + 3])[0]
                name = ".".join(labels).lower()
                self.questions.append((name, qtype))
                found = answers.get(name) if qtype == 1 else None
                rcode = 0 if name in answers else 3
                ttl = struct.pack("!I", ttls.get(name, 60))
                records = b"".join(b"\xc0\x0c\x00\x01\x00\x01" + ttl + b"\x00\x04" + a for a in (found or []))
                header = packet[:2] + struct.pack("!HHHHH", 0x8180 | rcode, 1, len(found or []), 0, 0)
                sock.sendto(header + question + records, peer)

        threading.Thread(target=loop, daemon=True).start()
        return sock

    def policy(self):
        return (f"absd-net-access/1\n"
                f"resolver 10.0.2.2:{self.dns_port}\n"
                f"allow {NAME} {self.http_port} in 10.0.2.0/24\n"
                f"allow {REBIND} {self.http_port}\n"
                f"allow {TTL0} {self.http_port} in 10.0.2.0/24\n"
                f"connections 2\n"
                f"opens 16\n"
                f"bytes 262144\n"
                f"lifetime-ms 30000\n"
                f"scope-ms 120000\n"
                f"lookups 8\n").encode()


def drip_peer_gone(sock, timeout):
    """Waits up to `timeout` s; True as soon as the peer has closed or reset the
    connection. A drip client sends nothing after its request, so readable
    means end of stream or an error; stray bytes are read and ignored."""
    deadline = time.monotonic() + timeout
    while (left := deadline - time.monotonic()) > 0:
        readable, _, _ = select.select([sock], [], [], left)
        if not readable:
            return False
        try:
            if not sock.recv(4096):
                return True
        except OSError:
            return True
    return False


def cluster(times, width):
    """The most close events inside any window of `width` seconds: one global
    fence closes every held grant together; per-grant deadlines would not."""
    times = sorted(times)
    return max((sum(1 for u in times[i:] if u - t <= width) for i, t in enumerate(times)), default=0)


def fenced(fixture, start, end, exclude=()):
    """Close times (relative to `start`) in [start, end] of drips that were not
    ending by their own lifetime (age >= lifetime - 1.5 s)."""
    return [t - start for t, born, tag in fixture.closes
            if start <= t <= end and t - born < LIFETIME_S - 1.5 and tag not in exclude]


def fenced_tagged(fixture, start, end, tags):
    """How many of `fenced` were drips tagged one of `tags`."""
    tags = (tags,) if isinstance(tags, str) else tags
    return sum(1 for t, born, which in fixture.closes
               if which in tags and start <= t <= end and t - born < LIFETIME_S - 1.5)


def young(fixture, start, window, exclude=()):
    """Drips live at `start` that would outlive `window` seconds unfenced."""
    with fixture.drips_lock:
        return sum(1 for born, tag in fixture.starts.values()
                   if start - born < LIFETIME_S - window - 1.5 and tag not in exclude)


RESISTING = ("resist", "flood")


def resisting(fixture):
    """Drips held right now by resisting clients (both kinds)."""
    return sum(live_tagged(fixture, tag) for tag in RESISTING)


def young_tagged(fixture, start, window, tags):
    """Like `young`, for drips tagged one of `tags`."""
    with fixture.drips_lock:
        return sum(1 for born, which in fixture.starts.values()
                   if which in tags and start - born < LIFETIME_S - window - 1.5)


def live_tagged(fixture, tag):
    """Drips tagged `tag` held open right now."""
    with fixture.drips_lock:
        return sum(1 for _, which in fixture.starts.values() if which == tag)


def selftest():
    """Host-only: the fixtures answer as the guest will see them (run before
    booting anything; also the dry-run for review)."""
    f = Fixture()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(2)
    query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07fixture\x04absd\x04test\x00\x00\x01\x00\x01"
    s.sendto(query, ("127.0.0.1", f.dns_port))
    answer = s.recv(1500)
    _oracle_require((answer[:2] == b"\x12\x34" and answer[-4:] == bytes([10, 0, 2, 2])), lambda: (answer))
    s.sendto(query.replace(b"\x07fixture", b"\x07nothere"), ("127.0.0.1", f.dns_port))
    _oracle_require((s.recv(1500)[3] & 15 == 3))
    def get(path, port, host):
        c = socket.create_connection(("127.0.0.1", port))
        c.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
        data = b""
        while chunk := c.recv(65536):
            data += chunk
        return data
    body = get("/doc.bin", f.http_port, f"{NAME}:{f.http_port}")
    _oracle_require((body.endswith(DOC) and body.startswith(b"HTTP/1.1 200")), lambda: (body[:80]))
    _oracle_require((get("/doc.bin", f.http_port, "wrong").startswith(b"HTTP/1.1 404")))
    _oracle_require((b"Location: /doc.bin" in get("/redirect", f.http_port, "x")))
    chunked = get("/chunked", f.http_port, "x")
    _oracle_require((b"Transfer-Encoding: chunked" in chunked and chunked.endswith(b"0\r\n\r\n")))
    _oracle_require((f.accepted["http"] == 4 and f.accepted["deny"] == 0))
    # A tagged drip reports its own start and close, nothing else's.
    c = socket.create_connection(("127.0.0.1", f.http_port))
    c.sendall(b"GET /drip?tag=t HTTP/1.1\r\nHost: x\r\n\r\n")
    _oracle_require((f.event(f.tag_started, "t").wait(5) and not f.event(f.tag_started, "u").is_set()))
    c.close()
    _oracle_require((f.event(f.tag_closed, "t").wait(5) and not f.event(f.tag_closed, "u").is_set()))
    # merge54 run 3: the old checks cleared global events and waited on ANY
    # drip, so an earlier case's late-noticed teardown satisfied the next
    # case's wait; cases now wait on their own tags. merge57: a teardown is
    # recorded when it happens, not at a later failing write. An orderly
    # close right after a drip write must be seen well before the next one.
    c = socket.create_connection(("127.0.0.1", f.http_port))
    c.sendall(b"GET /drip?tag=earlier HTTP/1.1\r\nHost: x\r\n\r\n")
    _oracle_require((f.event(f.tag_started, "earlier").wait(5)))
    c.settimeout(5)
    seen = b""
    while b"xxxxxxxxxx" not in seen:
        seen += c.recv(4096)  # the handler's first write is done; the next comes a second later
    closed_at = time.monotonic()
    c.close()
    _oracle_require((f.event(f.tag_closed, "earlier").wait(0.9)), lambda: ("an orderly close is noticed only at a later write"))
    _oracle_require((fenced_tagged(f, closed_at, closed_at + 0.9, "earlier") == 1), lambda: (f.closes[-3:]))
    _oracle_require((not f.event(f.tag_closed, "later").is_set()), lambda: ("a tagged wait is not"))
    _oracle_require((f.policy().startswith(b"absd-net-access/1\n")))
    # Tagged drips are counted while held and attributed when cut.
    c = socket.create_connection(("127.0.0.1", f.http_port))
    c.sendall(b"GET /drip?tag=resist HTTP/1.1\r\nHost: x\r\n\r\n")
    _oracle_require((f.event(f.tag_started, "resist").wait(5) and live_tagged(f, "resist") == 1))
    cut_at = time.monotonic()
    c.close()
    _oracle_require((f.event(f.tag_closed, "resist").wait(5) and live_tagged(f, "resist") == 0))
    _oracle_require((fenced_tagged(f, cut_at, time.monotonic(), "resist") == 1))
    _oracle_require((fenced_tagged(f, cut_at, time.monotonic(), "show") == 0))
    # A /big connection the client abandons is recorded as torn down.
    c = socket.create_connection(("127.0.0.1", f.http_port))
    c.sendall(b"GET /big HTTP/1.1\r\nHost: x\r\n\r\n")
    c.recv(1000)
    c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    c.close()
    deadline = time.monotonic() + 5
    while not f.big_closes and time.monotonic() < deadline:
        time.sleep(0.05)
    _oracle_require((len(f.big_starts) == 1 and len(f.big_closes) == 1), lambda: ((f.big_starts, f.big_closes)))
    follower_selftest()
    print("APPNET FIXTURE SELFTEST OK")


def follower_selftest():
    """The journal follower refuses every kind of loss (negative controls)
    and accepts a clean stream (positive control)."""
    boot = b"0123456789abcdef0123456789abcdef"

    def record(seq, flags=0, text=b"pid=8 stream=stderr APPNET GRANT minted\\x0a", source=b"service.sshd"):
        return b"J1 %s %d %d 6 %s %d %d %s\n" % (boot, seq, seq * 10, source, seq, flags, text)

    class Fake:
        def __init__(self, out, err=b""):
            self.stdout = __import__("io").BytesIO(out)
            self.stderr = __import__("io").BytesIO(err)
            self.stdin = __import__("io").BytesIO()

        def poll(self):
            return 0

    route = b"logs: volatile independent kernel/service ring; bounded retention; persistent sink not consulted\n"

    def judge(out, err=route):
        j = Follower(None, Fake(out, err))
        deadline = time.monotonic() + 5
        while not j.ended and time.monotonic() < deadline:
            time.sleep(0.01)
        time.sleep(0.05)  # the stderr reader
        with j.lock:
            j.ended = False  # a finished fake stream is not a dead follower
        return j

    clean = record(5) + record(6, source=b"kernel") + record(7)
    j = judge(clean)
    _oracle_require((j.complete()[0]), lambda: (j.complete()))
    _oracle_require((j.sshd() == ["APPNET GRANT minted", "APPNET GRANT minted"]), lambda: (j.sshd()))
    _oracle_require((sum("APPNET GRANT" in line for line in j.sshd(5)) == 1))
    for bad, why in ((record(5) + record(7), "sequence gap"),
                     (record(5) + record(6, flags=LOSS_FLAG), "LOSS flag"),
                     (record(5) + record(6, text=b"[suppressed=3] pid=8 stream=stderr x"), "suppressed"),
                     (record(5) + b"garbage\n", "unparsed"),
                     (record(5) + record(6)[:-1], "partial line")):
        _oracle_require((not judge(bad).complete()[0]), lambda: (why))
    _oracle_require((not judge(clean, route + b"logs: volatile gap lost=4 producer_dropped=0\n").complete()[0]), lambda: ("gap notice"))
    _oracle_require((not judge(b"").complete()[0]), lambda: ("no records"))
    j = Follower(None, Fake(clean, route))
    deadline = time.monotonic() + 5
    while not j.ended and time.monotonic() < deadline:
        time.sleep(0.01)
    _oracle_require((not j.complete()[0]), lambda: ("an ended follower"))
    _oracle_require((LOSS_FLAG == 16))  # kernel_log::LOSS

    class Health:
        def __init__(self, *answers):
            self.answers = list(answers)

        def ssh(self, command):
            _oracle_require((command == "logs --volatile --health"))
            return self.answers.pop(0)

    def health(end, dropped):
        return 0, b"volatile next=1 oldest=1 end=%d producer_dropped=%d\n" % (end, dropped), b""

    def synced(*answers, timeout=1):
        j = judge(clean)
        j.m = Health(*answers)
        for _ in answers:
            j.sync(timeout)
        return j.complete()[0]

    _oracle_require((synced(health(8, 0), health(8, 0))), lambda: ("caught up, nothing dropped"))
    _oracle_require((not synced(health(9, 0))), lambda: ("one record behind"))
    _oracle_require((not synced(health(8, 0), health(8, 1))), lambda: ("producer_dropped moved"))
    _oracle_require((not synced((1, b"", b"no"))), lambda: ("health unreadable"))

def heartbeat(proc):
    """sshd's idle-timeout (45 s here) counts client input as activity; the
    guest programs of a long quiet session never read it."""
    while proc.poll() is None:
        try:
            proc.stdin.write(b"\n")
            proc.stdin.flush()
        except (OSError, ValueError):
            return
        time.sleep(10)


# J1 export line (fsd/src/journal.rs): boot, sequence, ticks, severity,
# source, kernel sequence, flags, message.
J1_HEAD = re.compile(rb"J1 [0-9a-f]{32} (\d+) \d+ [0-7] (\S+) (\S+) (\d+) ")
LOSS_FLAG = 16  # kernel_log::LOSS: the producer lost records before this one
HEALTH = re.compile(rb"volatile next=(\d+) oldest=(\d+) end=(\d+) producer_dropped=(\d+)")


class Follower:
    """Every record of the guest's volatile journal (all sources, one global
    sequence; a 128-record ring), streamed live by `logs --volatile --export
    -f` in an SSH session of its own from before the first net command.

    Loss is refused, never assumed away: a sequence that does not follow the
    previous one, a `volatile gap` notice (the reader fell behind the ring),
    a record flagged LOSS or `[suppressed=N]`, any other diagnostic, the
    follower ending, or the kernel's producer_dropped count (records that
    never got a sequence) moving between `sync` points. `sync` also proves
    the follower has caught up with the journal's end at that moment."""

    def __init__(self, m, proc=None):
        self.m = m
        self.records = []      # (sequence, source, raw line)
        self.anomalies = []
        self.ended = False
        self.dropped = None
        self.lock = threading.Lock()
        self.proc = proc or subprocess.Popen(m.client.base(m.op) + ["logs --volatile --export -f"],
                                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        threading.Thread(target=self._stdout, daemon=True).start()
        threading.Thread(target=self._stderr, daemon=True).start()
        threading.Thread(target=self._heartbeat, daemon=True).start()

    def _note(self, what):
        with self.lock:
            self.anomalies.append(what)

    def _stdout(self):
        for raw in iter(self.proc.stdout.readline, b""):
            line = raw.rstrip(b"\n")
            head = J1_HEAD.match(line)
            if head is None or not raw.endswith(b"\n"):
                self._note(f"unparsed output {line[:160]!r}")
                continue
            seq, flags = int(head.group(1)), int(head.group(4))
            with self.lock:
                if self.records and seq != self.records[-1][0] + 1:
                    self.anomalies.append(f"sequence gap {self.records[-1][0] + 1}..{seq - 1}")
                if flags & LOSS_FLAG or b"[suppressed=" in line:
                    self.anomalies.append(f"record {seq} reports lost or suppressed records: {line[:160]!r}")
                self.records.append((seq, head.group(2), line))
        with self.lock:
            self.ended = True

    def _stderr(self):
        for raw in iter(self.proc.stderr.readline, b""):
            notice = raw.decode(errors="replace").rstrip("\n")
            if notice != "logs: volatile independent kernel/service ring; bounded retention; persistent sink not consulted":
                self._note(f"diagnostic {notice!r}")

    def _heartbeat(self):
        heartbeat(self.proc)

    def last(self):
        with self.lock:
            return self.records[-1][0] if self.records else 0

    def sync(self, timeout=60):
        """Waits until the follower holds every record up to the journal's end
        as read now, and checks producer_dropped; returns the last sequence."""
        rc, out, err = self.m.ssh("logs --volatile --health")
        health = HEALTH.search(out)
        if rc != 0 or health is None:
            self._note(f"health unreadable: rc={rc} {out[-200:]!r} {err[-200:]!r}")
            return self.last()
        end, dropped = int(health.group(3)), int(health.group(4))
        if self.dropped is not None and dropped != self.dropped:
            self._note(f"kernel producer dropped {dropped - self.dropped} record(s)")
        self.dropped = dropped
        deadline = time.monotonic() + timeout
        while self.last() < end - 1 and time.monotonic() < deadline and not self.ended:
            time.sleep(0.2)
        if self.last() < end - 1:
            self._note(f"follower behind the journal: holds {self.last()}, end {end}")
        return self.last()

    def complete(self, upto=None):
        """(ok, detail): nothing lost so far."""
        with self.lock:
            problems = list(self.anomalies) + (["the follower ended"] if self.ended else [])
            first = self.records[0][0] if self.records else None
            count = len(self.records)
        if first is None:
            problems.append("the follower holds no records")
        return not problems, f"records {first}..{self.last()} ({count}); problems={problems[:8]}"

    def sshd(self, after=0):
        """sshd's lines (rejoined) from records after sequence `after`."""
        with self.lock:
            raw = [line for seq, source, line in self.records if source == b"service.sshd" and seq > after]
        return [text for _, _, text in om.sshd_lines(b"\n".join(raw) + b"\n")[0]] if raw else []

    def count(self, text, after):
        """Records with `text` after sequence `after`, once caught up."""
        self.sync()
        return sum(text in line for line in self.sshd(after))

    def stop(self):
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait()


class AppnetIndeterminate(Exception):
    """The apparatus cannot establish the decision-time capacity witness."""

    def __init__(self, reason, evidence=None):
        super().__init__(reason)
        self.result = dict(evidence or {}, schema_version=1, disposition="INDETERMINATE", category="apparatus", reason=reason)


def quota_witness(lines, request_sha256, complete=True):
    """Select one exact EXEC lease and its sole first-OPEN pool observation.

    Input is the trusted sshd service view from the complete journal follower,
    reassembled by its canonical parser, after the pre-command synchronization.
    Observed milliseconds belong to the issuer clock and are not host time.
    """
    if not complete:
        raise AppnetIndeterminate("journal follower incomplete")
    lease_pattern = re.compile(r"APPNET LEASE v=1 lease=([0-9]{1,20}) pid=([0-9]{1,10}) request_sha256=([0-9a-f]{64}|none)")
    pool_pattern = re.compile(r"APPNET POOL v=1 lease=([0-9]{1,20}) channel=([0-9]{1,20}) scope=([0-9]{1,20}) "
                              r"observed_ms=([0-9]{1,20}) live=([0-9]{1,20}) capacity=([0-9]{1,20}) "
                              r"min_remaining_ms=([0-9]{1,20}|none) status=([0-9]{1,3})")
    leases = []
    for index, line in enumerate(lines):
        if line.startswith("APPNET LEASE"):
            match = lease_pattern.fullmatch(line)
            if match is None:
                raise AppnetIndeterminate("malformed APPNET LEASE record")
            lease, pid = int(match[1]), int(match[2])
            if not 0 < lease <= 2**64 - 1 or not 0 < pid <= 2**32 - 1:
                raise AppnetIndeterminate("APPNET LEASE integer outside schema")
            leases.append((index, lease, pid, match[3]))
    selected = [lease for lease in leases if lease[3] == request_sha256]
    if len(selected) != 1:
        raise AppnetIndeterminate("missing or ambiguous exact-request lease")
    index, lease, pid, digest = selected[0]
    if sum(record[1] == lease for record in leases) != 1:
        raise AppnetIndeterminate("ambiguous lease identity")
    pools = []
    for position, line in enumerate(lines):
        if not line.startswith("APPNET POOL"):
            continue
        identity = re.match(r"APPNET POOL v=1 lease=([0-9]{1,20}) ", line)
        if identity is not None and int(identity[1]) != lease:
            continue  # This observation belongs to another request's lease.
        match = pool_pattern.fullmatch(line)
        if match is None:
            raise AppnetIndeterminate("malformed APPNET POOL record")
        values = [int(match[i]) for i in range(1, 7)]
        remaining = None if match[7] == "none" else int(match[7])
        status = int(match[8])
        if any(value > 2**64 - 1 for value in values) or (remaining is not None and remaining > 2**64 - 1) or status > 255:
            raise AppnetIndeterminate("APPNET POOL integer outside schema")
        if values[1] not in (0, 1) or values[2] == 0:
            raise AppnetIndeterminate("APPNET POOL channel or scope outside current schema")
        pools.append((position, dict(zip(("lease", "channel", "scope", "observed_ms", "live", "capacity"), values),
                                     min_remaining_ms=remaining, status=status)))
    observed = [(position, pool) for position, pool in pools if pool["lease"] == lease]
    if len(observed) != 1 or observed[0][0] <= index:
        raise AppnetIndeterminate("missing, ambiguous or out-of-order first-OPEN pool witness")
    witness = dict(observed[0][1], pid=pid, request_sha256=digest)
    if witness["live"] != 6 or witness["capacity"] != 6 or witness["min_remaining_ms"] is None or witness["min_remaining_ms"] <= 0:
        raise AppnetIndeterminate("issuer pool not full with positive remaining lifetime at decision", witness)
    return witness


def quota_result(witness, rc, err, elapsed):
    """A full decision witness makes failure to deliver the typed refusal FAIL."""
    passed = witness["status"] == 17 and rc == 3 and b"quota" in err and elapsed < 30
    return dict(witness, schema_version=1, disposition="PASS" if passed else "FAIL",
                reason="typed quota refusal at full issuer pool" if passed else "full issuer pool did not deliver prompt typed quota refusal",
                rc=rc, quota_text=b"quota" in err, elapsed_seconds=elapsed)


class Wire(om.OperatorMatrix):
    journal = None

    def build_image(self, fixture):
        site = self.work / "site-etc"
        site.mkdir()
        # max-connections 4 (the maximum, #234): two hostile sessions, the
        # journal follower and one management session at a time.
        _oracle_require((b"max-connections 3\n" in om.SITE_SSHD))
        (site / "sshd.conf").write_bytes(om.SITE_SSHD.replace(b"max-connections 3\n", b"max-connections 4\n"))
        (site / "network.conf").write_bytes(om.SITE_NETWORK)
        (site / "net-access.conf").write_bytes(fixture.policy())
        keys = self.work / "authorized_keys"
        keys.write_bytes((self.work / "id_operator.pub").read_bytes())
        p = subprocess.run([str(here / "build-operator-image.sh"), "--authorized-keys", str(keys), "--etc", str(site),
                            str(self.out)], env=self.env(), capture_output=True, text=True)
        self.check("build-operator-image.sh builds the image with /etc/net-access.conf",
                   p.returncode == 0 and "OPERATOR IMAGE BUILT" in p.stdout, f"rc={p.returncode}\n{p.stdout[-1500:]}\n{p.stderr[-1500:]}")
        tree = om.oi.tree(self.out / om.oi.IMAGE)
        self.check("the image carries the policy", tree.get("/etc/net-access.conf") == fixture.policy())

    def fetch(self, url, out=None, shell=True, timeout=240):
        target = f" {out}" if out else ""
        # `true;` is shell syntax: sshd runs the text under absd-sh, which
        # holds the session control channel the relay needs.
        return self.ssh(f"true; net /home/operator/fetch {url}{target}" if shell else f"net /home/operator/fetch {url}",
                        timeout=timeout)

    def hostile(self, url, fixture, sessions=2):
        """Two sessions, started one at a time (sshd admits two unauthenticated
        connections per source), each an endless loop of `net fetch drip |
        net appnet-probe resist` (one drip, plus two held by a client that
        floods requests and never reads its replies: it resists draining)
        and a refused lookup between rounds; every refusal is retried at
        once. Two principals aim to hold the application capacity (6), with
        fair share 6/2 = 3 each; fixture drips are only a setup hint. The second session's resisting
        client is `openflood` instead: it keeps OPENs reaching the issuer
        through a drain and then parks a partial frame. The third SSH
        connection is the journal follower's, the fourth management's (#234:
        four in all). `sessions=1` is reserved for the independent throughput
        cell. No measurement is interposed while acquiring the two-session pair."""
        port = url.rsplit(":", 1)[1]
        procs = []
        try:
            for n, (mode, tag) in enumerate((("resist", "resist"), ("openflood", "flood"))[:sessions], 1):
                loop = (f"while true; do net /home/operator/fetch {url}/drip | "
                        f"net /home/operator/appnet-probe {mode} {NAME} {port} {tag}; "
                        f"net /home/operator/fetch http://{OTHER}:1/; done")
                p = subprocess.Popen(self.client.base(self.op) + [loop], stdin=subprocess.PIPE,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                procs.append(p)
                threading.Thread(target=heartbeat, args=(p,), daemon=True).start()
                held = self.wait_drips(fixture, 3 * n, 90) and live_tagged(fixture, tag) >= 2
                if not held:
                    raise AppnetIndeterminate(f"hostile session {n} setup incomplete",
                                              dict(drips=fixture.drips, tag=tag, tagged_drips=live_tagged(fixture, tag)))
                self.check(f"hostile session {n} has three fixture drips, two through `{mode}`", True)
        except BaseException:
            self.stop_hostile(procs)
            raise
        return procs

    def quota_probe(self, url, fixture):
        """Judge one marked request by its broker observation, never by drips."""
        if not self.at_capacity(fixture, 60, fresh_window=8):
            raise AppnetIndeterminate("fresh physical setup hint unavailable")
        try:
            mark = self.journal.sync()
            ok, detail = self.journal.complete()
        except Exception as error:
            raise AppnetIndeterminate(f"journal unavailable before quota command: {type(error).__name__}") from error
        if not ok:
            raise AppnetIndeterminate(f"journal incomplete before quota command: {detail}")
        marker = f"APPNET_QUOTA_{uuid.uuid4().hex}"
        command = f"true {marker}; net /home/operator/fetch {url}/doc.bin"
        digest = hashlib.sha256(command.encode("utf-8")).hexdigest()
        start = time.monotonic()
        fetch_error = None
        try:
            rc, out, err = self.ssh(command, timeout=60)
        except Exception as error:
            rc, err = None, b""
            fetch_error = type(error).__name__
        elapsed = time.monotonic() - start
        context = dict(request_sha256=digest, marker=marker, rc=rc, quota_text=b"quota" in err,
                       elapsed_seconds=elapsed, fetch_error=fetch_error)
        try:
            self.journal.sync()
            ok, detail = self.journal.complete()
            context["follower_detail"] = detail
            witness = quota_witness(self.journal.sshd(mark), digest, complete=ok)
        except AppnetIndeterminate as error:
            error.result.update(context)
            raise
        except Exception as error:
            raise AppnetIndeterminate(f"journal witness unavailable: {type(error).__name__}", context) from error
        result = quota_result(witness, rc, err, elapsed)
        result.update(context)
        (self.work / "appnet-quota-result.json").write_text(json.dumps(result, sort_keys=True) + "\n")
        print("APPNET QUOTA " + json.dumps(result, sort_keys=True))
        self.check("a further principal's net command is refused with a typed quota refusal at capacity, never hanging",
                   result["disposition"] == "PASS", json.dumps(result, sort_keys=True))
        return result

    def stop_hostile(self, procs):
        """Reap every SSH process this cell created, including partial setup.

        A cleanup failure is fatal on success and diagnostic while preserving
        an already active failure; it must not replace the original verdict.
        """
        failed = sys.exc_info()[0] is not None
        errors = []
        for p in procs:
            try:
                if p.poll() is None:
                    p.kill()
            except Exception as error:
                errors.append(f"kill: {error}")
            try:
                p.wait(timeout=10)
            except Exception as error:
                errors.append(f"wait: {error}")
        if errors:
            detail = f"hostile SSH cleanup incomplete: {errors}"
            if failed:
                print(detail, file=sys.stderr)
            else:
                self.check("every owned hostile SSH process is reaped", False, detail)

    def hostile_throughput(self, url, fixture):
        """Measure half-capacity load in its own cell, then retire its load."""
        procs = self.hostile(url, fixture, sessions=1)
        try:
            self.throughput(url, "hostile load: one resisting session (3 grants) + follower",
                            "/home/operator/hostile.bin")
        finally:
            failed = sys.exc_info()[0] is not None
            self.stop_hostile(procs)
            drained = self.wait_drips(fixture, 0, 60, at_most=True)
            if failed and not drained:
                print("throughput cell drips did not drain", file=sys.stderr)
            elif not failed:
                self.check("the throughput cell releases every drip before the fresh pair", drained,
                           f"drips={fixture.drips}")

    def throughput(self, url, condition, out):
        """One 200000-byte fetch, timed; prints an APPNET THROUGHPUT line
        (coordinator, m54fix-4: a number per load condition, not tuned here)
        with what else moved meanwhile: console bytes and journal records."""
        console = len(self.boot.text()) if self.boot else 0
        records = self.journal.last() if self.journal else 0
        begun = time.monotonic()
        rc, stdout, err = self.fetch(f"{url}/doc.bin", out)
        took = time.monotonic() - begun
        console = (len(self.boot.text()) if self.boot else 0) - console
        records = (self.journal.last() if self.journal else 0) - records
        rate = f"{200000 / 1024 / took:.1f}" if rc == 0 else "none"
        print(f"APPNET THROUGHPUT condition={condition!r} rc={rc} seconds={took:.1f} KiB/s={rate} "
              f"console_bytes={console} journal_records={records}")
        return rc, stdout, err, took

    def at_capacity(self, fixture, timeout, fresh_flood=False, fresh_window=None):
        """The whole capacity is held, resisting clients among the holders.
        `fresh_flood`: the flood's grants are young enough (under ~20 s) that
        it is still OPENing through the coming drain (it stops at ~27 s: r5 W1).
        `fresh_window`: all six fixture drips have this much lifetime headroom
        plus the existing 1.5 s observation margin. This is a bounded host
        precondition, not an atomic issuer snapshot or an arbitrary-delay guarantee."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if (fixture.drips >= 6 and all(live_tagged(fixture, tag) >= 1 for tag in RESISTING)
                    and (fresh_window is None or young(fixture, time.monotonic(), fresh_window) >= 6)
                    and (not fresh_flood or young_tagged(fixture, time.monotonic(), 8, ("flood",)) >= 2)):
                return True
            time.sleep(0.5)
        return False

    def alive(self, procs, when):
        self.check(f"every hostile session is still running {when}", all(p.poll() is None for p in procs),
                   repr([p.poll() for p in procs]))

    def size_of(self, path):
        """Bytes in `path` on the guest now (None: unreadable)."""
        rc, out, err = self.ssh(f"wc -c {path}")
        found = re.match(rb"\s*(\d+)", out) if rc == 0 else None
        return int(found.group(1)) if found else None

    def keep_forensics(self):
        """On failure: the whole console and, if sshd still answers, its journal."""
        try:
            if self.boot:
                (self.work / "console-on-failure.log").write_text(self.boot.text())
            journal, why = self.sshd_journal()
            text = "\n".join(line for _, _, line in journal[0]) if journal else f"unavailable: {why}"
            (self.work / "sshd-journal-on-failure.log").write_text(text)
            if self.journal:
                with self.journal.lock:
                    raw = b"\n".join(line for _, _, line in self.journal.records)
                    problems = list(self.journal.anomalies)
                (self.work / "journal-follower-on-failure.log").write_bytes(raw + b"\n")
                (self.work / "journal-follower-problems.txt").write_text("\n".join(problems) + "\n")
        except Exception as error:  # forensics must never mask the failure
            print(f"(forensics incomplete: {error})", file=sys.stderr)

    def wait_drips(self, fixture, count, timeout, at_most=False):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if (fixture.drips <= count) if at_most else (fixture.drips >= count):
                return True
            time.sleep(0.5)
        return False

    def management_latency(self, rounds=5):
        """Seconds per fresh SSH login running one command (`uptime`)."""
        times = []
        for _ in range(rounds):
            start = time.monotonic()
            rc, out, err = self.ssh("uptime", timeout=120)
            times.append(round(time.monotonic() - start, 2) if rc == 0 and b"up " in out else float("inf"))
        return times

    def sha_of(self, path):
        rc, out, err = self.ssh(f"sha256sum {path}")
        return out.split()[:1] == [hashlib.sha256(DOC).hexdigest().encode()]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--work")
    ap.add_argument("--kernel")
    ap.add_argument("--fetch", help="net-fetch.elf")
    ap.add_argument("--probe", help="appnet-probe.elf")
    ap.add_argument("--qemu", default=om.oi.QEMU)
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--big-diagnostics", type=pathlib.Path,
                    help="write private /big host-leg observations to a new file")
    ap.add_argument("--retain-expiry-peer", action="store_true",
                    help="legacy opt-in spelling for private expiry traces")
    args = ap.parse_args()
    if args.retain_expiry_peer and (args.selftest or args.big_diagnostics is None):
        ap.error("--retain-expiry-peer requires an actual private diagnostic output")
    if args.selftest:
        return selftest()
    work = pathlib.Path(args.work).resolve()
    expiry_window = (LIFETIME_S - 3, LIFETIME_S + 3)
    trace_path = args.big_diagnostics or (work / "big-expiry-oracle.jsonl")
    diagnostics = BigDiagnostics(trace_path, expiry_window, exhaust_only=args.big_diagnostics is None)
    fixture = Fixture(big_diagnostics=diagnostics)
    m = Wire(args, work)
    journal = None
    url = f"http://{NAME}:{fixture.http_port}"
    try:
        m.build_image(fixture)
        m.start()
        m.serving()
        m.host_key()
        elf = pathlib.Path(args.fetch).read_bytes()
        rc, out, err = m.ssh("cat > /home/operator/fetch", stdin=elf, timeout=600)
        m.check("the client is uploaded (not installed in /bin)", rc == 0, repr(err))
        rc, out, err = m.ssh("cat > /home/operator/appnet-probe", stdin=pathlib.Path(args.probe).read_bytes(), timeout=600)
        m.check("the framing probe is uploaded", rc == 0, repr(err))
        rc, out, err = m.ssh("true; net /home/operator/appnet-probe")
        m.check("the uploaded probe knows the resisting modes", b"resist|openflood NAME PORT TAG" in err,
                f"rc={rc} {err!r}")
        # Owner (m54fix-3): no observation gaps. Every journal record from
        # here to the shutdown request is streamed live and loss is refused.
        # Throughput with and without the follower's session (r5 W2: the
        # issuer runs in sshd's loop, so other sessions' activity can slow it).
        m.throughput(url, "unloaded", "/home/operator/doc0.bin")
        journal = m.journal = Follower(m)
        journal.sync()
        m.check("the journal follower holds the journal up to now", *journal.complete())

        # -- APPNET FETCH OK
        rc, out, err, followed = m.throughput(url, "journal follower", "/home/operator/doc.bin")
        m.check("net fetch resolves, connects and exits 0", rc == 0
                and f"fetch: {NAME} is 10.0.2.2".encode() in err and b" 200 bytes=200000" in err, f"rc={rc} {err!r}")
        m.check("the fetched bytes are exact (sha256)", m.sha_of("/home/operator/doc.bin"))
        rc, out, err = m.ssh(None, stdin=f"net /home/operator/fetch {url}/redirect /home/operator/r.bin\nstatus\nexit\n".encode())
        m.check("from an interactive shell, a same-host redirect is followed", b"fetch: 302" in err
                and b" 200 bytes=200000" in err and m.sha_of("/home/operator/r.bin"), f"rc={rc} {err!r}")
        rc, out, err = m.fetch(f"{url}/chunked", "/home/operator/c.bin")
        m.check("a chunked body is decoded exactly", rc == 0 and m.sha_of("/home/operator/c.bin"), f"rc={rc} {err!r}")
        # Standard streams are the program's own: pipelines and redirection.
        rc, out, err = m.ssh(f"net /home/operator/fetch {url}/doc.bin | sha256sum")
        m.check("net fetch | sha256sum", rc == 0 and out.split()[:1] == [hashlib.sha256(DOC).hexdigest().encode()],
                f"rc={rc} {out!r} {err!r}")
        rc, out, err = m.ssh(f"net /home/operator/fetch {url}/doc.bin > /home/operator/p.bin")
        m.check("net fetch > FILE", rc == 0 and m.sha_of("/home/operator/p.bin"), f"rc={rc} {err!r}")
        rc, out, err = m.ssh(f"net /home/operator/fetch {url}/doc.bin | net /home/operator/fetch {url}/chunked /home/operator/c2.bin")
        m.check("two net commands in one pipeline each get a channel", rc == 0 and m.sha_of("/home/operator/c2.bin"),
                f"rc={rc} {err!r}")
        m.mark("APPNET FETCH OK")

        # -- APPNET REFUSALS OK
        before = fixture.accepted["deny"]
        rc, out, err = m.fetch(f"http://{NAME}:{fixture.deny_port}/doc.bin")
        m.check("a port the policy does not allow is refused before any connection", rc == 3
                and b"port not allowed by policy" in err and fixture.accepted["deny"] == before, f"rc={rc} {err!r}")
        asked = len([q for q in fixture.questions if q[0] == OTHER])
        rc, out, err = m.fetch(f"http://{OTHER}:{fixture.http_port}/doc.bin")
        m.check("a name not in policy is refused without a DNS question", rc == 3
                and b"destination not allowed by policy" in err
                and len([q for q in fixture.questions if q[0] == OTHER]) == asked, f"rc={rc} {err!r}")
        rc, out, err = m.fetch(f"http://10.0.2.2:{fixture.http_port}/doc.bin")
        m.check("an address the policy does not name literally is refused", rc == 3
                and b"destination not allowed by policy" in err, f"rc={rc} {err!r}")
        rc, out, err = m.fetch(f"http://{REBIND}:{fixture.http_port}/doc.bin")
        m.check("a loopback DNS answer is refused (special-purpose filter)", rc == 3 and b"address class refused" in err,
                f"rc={rc} {err!r}")
        rc, out, err = m.fetch(f"{url}/redirect-out")
        m.check("a redirect to a forbidden name is refused at its own OPEN", rc == 3 and b"fetch: 302" in err
                and b"destination not allowed by policy" in err, f"rc={rc} {err!r}")
        # 256 KiB, not 512: test host m54fix-4 ran past the 30 s grant lifetime
        # (stale grant) before 512 KiB arrived with the journal follower on.
        begun = time.monotonic()
        rc, out, err = m.fetch(f"{url}/big", "/home/operator/big.bin")
        to_budget = time.monotonic() - begun
        print(f"  (/big: {to_budget:.1f} s to the refusal)")
        if b"lifetime over" in err:
            print(f"  (/big ran past the 30 s grant lifetime: an envelope miss at about "
                  f"{200000 / 1024 / followed:.1f} KiB/s, not a byte-budget verdict)")
        # Owner (m54fix-5) guarantee 1: budget before expiry. The refusal
        # names the budget and comes with lifetime to spare (the budget, not
        # the 30 s lifetime, stopped the bytes).
        m.check("the per-command byte total (256 KiB) ends a 2 MiB body, named, with lifetime to spare", rc == 3
                and b"byte budget for this command exhausted" in err and to_budget < LIFETIME_S - 5,
                f"rc={rc} to_budget={to_budget:.1f} s {err!r}")
        # Owner (m54fix-5): a grant left open after its budget is spent is
        # inert (every READ refused, nothing moves) and is released at its
        # lifetime; the fixture sees that connection torn down then.
        mark = journal.sync()
        exhaust_started = diagnostics.begin_exhaust()
        try:
            rc, out, err = m.ssh(f"true; net /home/operator/appnet-probe exhaust {NAME} {fixture.http_port}", timeout=180)
        finally:
            diagnostics.end_exhaust(exhaust_started)
        got = re.search(rb"PROBE EXHAUST bytes=(\d+) inert_reads=(\d+) moved_after=(\d+) ended=\"([^\"]*)\" "
                        rb"after_ms=(\d+)", err)
        time.sleep(3)
        refused = journal.count("APPNET REFUSED op=3 status=8", mark)
        if got:
            bytes_, inert, moved, ended, after = (int(got.group(1)), int(got.group(2)), int(got.group(3)),
                                                  got.group(4).decode(), int(got.group(5)) / 1000)
        m.check("an exhausted grant left open is inert: every further READ refused by the budget, nothing moved",
                rc == 0 and got is not None and 0 < bytes_ <= 262144 and inert >= 3 and moved == 0
                and refused >= inert, f"rc={rc} {err[-300:]!r} budget_refusals_logged={refused}")
        peer_reset, peer_detail = diagnostics.finish_expiry()
        m.check("and it is released at its lifetime (refused 'lifetime over'; the fixture's connection torn down)",
                got is not None and "lifetime over" in ended and LIFETIME_S - 2 <= after <= LIFETIME_S + 4
                and peer_reset, f"{err[-300:]!r} {peer_detail}")
        if got:
            print(f"  (exhausted grant: {bytes_} bytes, {inert} inert READs, released at {after:.1f} s)")
        rc, out, err = m.ssh("true; net echo hi")
        m.check("builtins cannot take net", rc == 2 and b"applies to programs" in err, f"rc={rc} {err!r}")
        rc, out, err = m.ssh("/home/operator/fetch " + f"{url}/doc.bin")
        m.check("without `net` the program has no channel", rc == 2 and b"no network request channel" in err,
                f"rc={rc} {err!r}")
        m.mark("APPNET REFUSALS OK")

        # -- APPNET REVOCATION OK
        start = time.monotonic()
        rc, out, err = m.fetch(f"{url}/drip?tag=life", "/home/operator/drip", timeout=180)
        took = time.monotonic() - start
        # Owner (m54fix-5) guarantee 2: expiry regardless of budget (a drip
        # moves 10 B/s, far inside the 256 KiB budget).
        m.check("a grant with budget left ends with its 30 s lifetime ('lifetime over')", rc != 0 and 25 <= took < 60
                and b"lifetime over" in err, f"rc={rc} took={took:.0f} {err!r}")
        client = subprocess.Popen(m.client.base(m.op) + [f"true; net /home/operator/fetch {url}/drip?tag=disc /home/operator/d2"],
                                  stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        started = fixture.event(fixture.tag_started, "disc").wait(60)
        time.sleep(3)
        client.kill()
        client.wait()
        killed = time.monotonic()
        closed = fixture.event(fixture.tag_closed, "disc").wait(20)
        m.check("a disconnect revokes the session's grant: the fixture's connection is torn down",
                started and closed, f"started={started} closed={closed} after {time.monotonic() - killed:.1f} s")
        # A read-only configuration request from another session is not an
        # administrative change: it must not fence anyone's grant (r2 M2).
        # (The r1 form of this check waited on any drip's close and could see
        # the previous case's connection go: merge54 run 3. Tags fix that.)
        # Independent positive check (owner, m54fix-3): the other session's
        # grant keeps moving bytes across the call, measured at the client.
        mark = journal.sync()
        reader = subprocess.Popen(m.client.base(m.op) + [f"true; net /home/operator/fetch {url}/drip?tag=show /home/operator/d4"],
                                  stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        started = fixture.event(fixture.tag_started, "show").wait(60)
        time.sleep(2)
        before = m.size_of("/home/operator/d4")
        measured = time.monotonic()
        rc, out, err = m.ssh("true; config show")
        # Longer than the 2 s drain plus the fixture's 1 s close detection.
        time.sleep(5)
        after = m.size_of("/home/operator/d4")
        measured = time.monotonic() - measured
        show_closed = fixture.event(fixture.tag_closed, "show").is_set()
        fences = journal.count("APPNET FENCE", mark)
        m.check("config show from another session leaves a live grant alone, and its bytes keep flowing",
                started and rc == 0 and not show_closed and fences == 0 and before is not None and after is not None
                and after - before >= 30, f"started={started} rc={rc} closed={show_closed} fence_records_since={fences} "
                f"client_bytes {before}->{after} over {measured:.1f} s {err!r}")
        m.check("the journal follower missed nothing across the config show", *journal.complete())
        reader.kill()
        reader.wait()
        # Malformed request streams (r3 runner finding): a program that breaks
        # the framing loses only its own scope; the session and the channel
        # go on working.
        for mode in ("length", "stall"):
            mark = journal.sync()
            rc, out, err = m.ssh(f"true; net /home/operator/appnet-probe {mode}", timeout=60)
            poisoned = journal.count("APPNET POISONED framing", mark)
            # Positive control: sshd itself recorded exactly this poisoning
            # (silence alone could also mean a stalled issuer).
            m.check(f"a malformed request stream ({mode}) poisons only that command's scope",
                    rc == 0 and f"PROBE POISONED mode={mode}".encode() in err
                    and poisoned == 1, f"rc={rc} poisoned_records_since={poisoned} {err!r}")
        rc, out, err = m.ssh(None, stdin=f"net /home/operator/appnet-probe length\nnet /home/operator/fetch {url}/doc.bin /home/operator/after.bin\nexit\n".encode())
        m.check("after a poisoned scope the same session and channel serve the next command",
                b"PROBE POISONED" in err and m.sha_of("/home/operator/after.bin"), f"rc={rc} {err!r}")
        journal.sync()
        m.check("the journal follower missed nothing through the revocation cases", *journal.complete())
        m.mark("APPNET REVOCATION OK")

        # The volatile journal is a 128-record ring: the follower has every
        # record since before the first net command.
        journal.sync()
        text = "\n".join(journal.sshd())
        m.check("sshd's journal named scopes, grants and refusals during the run", "APPNET GRANT minted" in text
                and "APPNET REFUSED" in text and "APPNET SCOPE begin policy=installed admitted=true" in text
                and "APPNET SCOPE end" in text, f"seen={[l for l in journal.sshd() if 'APPNET' in l][:20]}")
        m.check("the journal follower missed nothing so far", *journal.complete())
        # TTL 0 (owner DNS ruling): honoured as "do not reuse"; the one OPEN
        # right after the answer still works.
        rc, out, err = m.fetch(f"http://{TTL0}:{fixture.http_port}/doc.bin", "/home/operator/t0.bin")
        m.check("a TTL-0 answer serves its one connection", rc == 0 and m.sha_of("/home/operator/t0.bin"), f"rc={rc} {err!r}")

        # -- APPNET MANAGEMENT OK (landing condition 4): hostile sessions hold
        # and churn the whole application capacity; management SSH is not starved.
        baseline = m.management_latency()
        median = sorted(baseline)[len(baseline) // 2]
        m.hostile_throughput(url, fixture)
        hostile = m.hostile(url, fixture)
        try:
            m.alive(hostile, "after they took the capacity")
            m.quota_probe(url, fixture)
            loaded = m.management_latency()
            bound = max(5.0, 3 * median)
            m.check(f"management SSH logins stay within max(5 s, 3 x baseline median) = {bound:.1f} s under hostile load",
                    all(t <= bound for t in loaded), f"baseline={baseline} loaded={loaded}")
            print(f"  (management latency s: baseline {baseline}, under hostile load {loaded})")
            m.alive(hostile, "after the management checks")
            journal.sync()
            m.check("the journal follower missed nothing under the hostile load", *journal.complete())
            m.mark("APPNET MANAGEMENT OK")

            # -- APPNET ADMINISTRATION OK (landing condition 3): config apply
            # and shutdown under the same load; one global 2 s drain each.
            rc, out, err = m.ssh("true; mkdir /home/operator/cfg; echo appnet-wire > /home/operator/cfg/hostname")
            rc, out, err = m.ssh("true; config show")
            revision = re.search(rb"revision=(\d+)", out + err)
            m.check("config show names a revision", revision is not None, f"{out!r} {err!r}")
            m.check("the load is at capacity before the apply, both kinds of resisting client holding",
                    m.at_capacity(fixture, 90, fresh_flood=True), f"drips={fixture.drips} resisting={resisting(fixture)}")
            mark = journal.sync()
            start = time.monotonic()
            # The flood's own grants end when its parked frame poisons its
            # scope (about 1 s before the fence: r5 V1), so they are judged
            # on their own, not in the fence's cluster.
            live = young(fixture, start, median + DRAIN_S + 3, exclude=("flood",))
            stubborn = young_tagged(fixture, start, median + DRAIN_S + 3, RESISTING)
            rc, out, err = m.ssh(f"true; config apply {revision.group(1).decode()} hostname /home/operator/cfg/hostname",
                                 timeout=120)
            took = time.monotonic() - start
            # The fixture notices a torn-down connection at its next write
            # (<= 1 s after the RST), so an apply that returns right after the
            # fence can return before its closes are seen (test host m54fix-5:
            # FENCE at +2.0 s, no close inside `took`). Judge the closes over
            # the drain plus that detection delay, whatever `took` was.
            window = max(took, median + DRAIN_S + 3)
            while time.monotonic() < start + window:
                time.sleep(0.2)
            during = fenced(fixture, start, start + window, exclude=("flood",))
            print(f"  (config apply returned after {took:.1f} s; closes judged to {window:.1f} s)")
            m.check(f"config apply completes under hostile load within {CONFIG_BOUND_S} s (hold {HOLD_S} s)",
                    rc == 0 and took < CONFIG_BOUND_S, f"rc={rc} took={took:.1f} {out!r} {err!r}")
            m.check(f"one global drain: every grant live at the apply is fenced together (within {CLUSTER_S} s), "
                    f"at most {DRAIN_S} s + login after the request",
                    live > 0 and cluster(during, CLUSTER_S) >= live and min(during, default=99) <= median + DRAIN_S + 2,
                    f"live={live} closes_after_request_s={sorted(round(t, 2) for t in during)}")
            cut = fenced_tagged(fixture, start, start + median + DRAIN_S + 2, RESISTING)
            m.check("every resisting client's grant live at the request ends within the drain (fence or poison)",
                    stubborn > 0 and cut >= stubborn, f"resisting_at_request={stubborn} resisting_cut={cut}")
            # The park poisons FRAME_MS (1 s) after it is read: poll a while.
            deadline = time.monotonic() + 4
            while True:
                journal.sync()
                lines = journal.sshd(mark)
                if any("APPNET POISONED framing" in l for l in lines) or time.monotonic() >= deadline:
                    break
                time.sleep(0.5)
            m.check("during the apply's drain the issuer recorded the administrative fence, OPENs still arriving "
                    "(refused unavailable) and the parked partial frame (poisoned)",
                    any("APPNET FENCE reason=administration" in l for l in lines)
                    and any("APPNET REFUSED op=2 status=12" in l for l in lines)
                    and any("APPNET POISONED framing" in l for l in lines),
                    f"{[l for l in lines if 'FENCE' in l or 'POISONED' in l or 'status=12' in l][:12]}")
            print(f"  (config apply under hostile load: {took:.1f} s; closes at {sorted(round(t, 2) for t in during)})")
            m.alive(hostile, "after the apply")
            journal.sync()
            m.check("the journal follower missed nothing through the apply under hostile load", *journal.complete())
            m.check("hostile clients reacquire the capacity, both kinds of resisting client holding (load persists into shutdown)",
                    m.at_capacity(fixture, 120), f"drips={fixture.drips} resisting={resisting(fixture)}")
            journal.sync()
            m.check("the journal follower missed nothing up to the shutdown request", *journal.complete())
            before_shutdown = journal.last()
            start = time.monotonic()
            live = young(fixture, start, median + DRAIN_S + 3, exclude=("flood",))
            stubborn = young_tagged(fixture, start, median + DRAIN_S + 3, RESISTING)
            m.shutdown()
            exited = time.monotonic()
            took = exited - start
            # The fence must come within the drain of the request and before
            # QEMU's exit (which closes everything at once and would look
            # like a perfect fence: r5 M1, r3 R3F-2).
            window_end = min(start + median + DRAIN_S + 2, exited - 1)
            during = fenced(fixture, start, window_end, exclude=("flood",))
            m.check(f"shutdown completes under hostile load within {SHUTDOWN_BOUND_S} s (drain {DRAIN_S} s)",
                    took < SHUTDOWN_BOUND_S, f"took={took:.1f}")
            m.check("shutdown fences every held grant together within the drain of the request",
                    live > 0 and cluster(during, CLUSTER_S) >= live,
                    f"live={live} took={took:.1f} closes_after_request_s={sorted(round(t, 2) for t in during)}")
            cut = fenced_tagged(fixture, start, window_end, RESISTING)
            m.check("every resisting client's grant live at the shutdown request ends within the drain (fence or poison)",
                    stubborn > 0 and cut >= stubborn, f"resisting_at_request={stubborn} resisting_cut={cut}")
            # The guest is off: no sync is possible; the follower's records
            # up to the power-off must hold the fence itself.
            fences = [l for l in journal.sshd(before_shutdown) if "APPNET FENCE" in l]
            m.check("the follower received shutdown's administrative fence record before power-off",
                    any("reason=administration" in l for l in fences), repr(fences))
            print(f"  (shutdown under hostile load: {took:.1f} s; closes at {sorted(round(t, 2) for t in during)})")
            # After the shutdown request no health read is possible, so this
            # stretch is sequence-checked only (shown, not judged).
            ok, detail = journal.complete()
            print(f"  (journal after the shutdown request: {journal.last() - before_shutdown} more records; {detail})")
            m.mark("APPNET ADMINISTRATION OK")
        finally:
            m.stop_hostile(hostile)
    except AppnetIndeterminate as error:
        (work / "appnet-quota-result.json").write_text(json.dumps(error.result, sort_keys=True) + "\n")
        print("APPNET WIRE INDETERMINATE: " + json.dumps(error.result, sort_keys=True), file=sys.stderr)
        m.keep_forensics()
        print(f"APPNET WIRE work kept for forensics: {work}", file=sys.stderr)
        sys.exit(2)
    except (sm.Failed, Exception) as error:
        # An instrument defect (merge54 m54fix-3: a TypeError) keeps the
        # forensics too, and is named as such.
        kind = "" if isinstance(error, sm.Failed) else f"instrument error {type(error).__name__}: "
        print(f"APPNET WIRE FAILED: {kind}{error}", file=sys.stderr)
        if kind:
            traceback.print_exc()
        m.keep_forensics()
        if m.boot:
            print(m.boot.text()[-3000:], file=sys.stderr)
        print(f"APPNET WIRE work kept for forensics: {work}", file=sys.stderr)
        sys.exit(1)
    finally:
        try:
            if journal:
                journal.stop()
            if m.boot:
                m.boot.kill()
        finally:
            diagnostics.finish(wait_seconds=1)
    print(f"APPNET WIRE OK checks={m.checks}")


if __name__ == "__main__":
    main()
