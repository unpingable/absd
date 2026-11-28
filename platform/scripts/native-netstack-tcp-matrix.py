#!/usr/bin/env python3
"""Integrated wire loop for absd-coord #156 N2: TCP services on the
ABSD-written engine (netstack-tcp-service-probe.elf, `NativeStack`) against
Linux's own TCP over the direct TAP Ethernet path of the N1 DNS loop
(scripts/native-netstack-dns-matrix.py, whose lab plumbing this reuses).

    QEMU e1000 (guest 198.51.100.2, fd00:156::2) | tap ns156tap, filter-dump
    fresh network namespace: 198.51.100.1/24, fd00:156::1/64, Linux TCP clients

Cases, clean and then under netem on the tap (Linux-to-guest direction:
delay, loss, duplication, reordering, corruption): echo 1 MiB, discard
4 MiB, source 4 MiB, half-close count, four concurrent echoes, a Linux
reset, and a closed guest port (refused by the guest's RST). The probe is
dual stack (#156 N3): the same cases run over IPv4 and then over IPv6
(neighbor discovery, the guest's DAD, the IPv6 pseudo-header), clean and
impaired each. Then UDP over IPv6, clean (phase udp6): the probe's echo on
7007 is granted through the IPv6 datagram contract for exactly the peer's
port 47007; datagrams of 1 to 1232 bytes come back exactly once, while a
datagram from another port, a 1233-byte datagram and one to a closed port
(answered with ICMPv6 port unreachable) are refused.

Modes:
  --self-test       host-only: the peer's clients against a loopback stand-in
                    of the probe, and the verdict against good and
                    deliberately wrong transcripts. No root, no QEMU.
  --dry-run WORK    --self-test plus the launch plan (PLAN.json).
  WORK --kernel DIR --elf PROBE
                    the guest run: root in the disposable lab VM only;
                    refuses to run on crow.
  --peer WORK       internal: the client process inside the namespace.

The product is never compiled here (scripts/build-native-netstack-tcp.sh).
"""

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import uuid

SCRIPTS = Path(__file__).resolve().parent
ECHO, DISCARD, SOURCE, COUNT, STOP, CLOSED = 7, 9, 19, 13, 4, 23
NETEM = ["delay", "5ms", "2ms", "loss", "2%", "duplicate", "1%", "reorder", "10%", "corrupt", "0.2%"]
CONCURRENT = 4
# This matrix's capture bound (a TCP run's pcap is tens of MiB; the DNS
# matrix's read_pcap defaults to its own 4 MiB, so it is passed explicitly).
MAX_PCAP = 64 << 20
PHASES = ("clean", "impaired", "clean6", "impaired6")
PHASES6 = ("clean6", "impaired6")
# UDP over IPv6: the probe's granted echo, the one peer port its grant
# names, another port, and a guest port nobody serves.
UDP6_PORT, UDP6_CLOSED = 7007, 7008
UDP6_PEER_PORT, UDP6_WRONG_PORT, UDP6_PROBE_PORT = 47007, 47008, 47009
UDP6_MAX = 1232
UDP6_SIZES = [1, 2, 100, 512, 1000, UDP6_MAX - 1, UDP6_MAX] + [(i * 397) % UDP6_MAX + 1 for i in range(25)]
# What the guest's echo receives and returns: every size, then the one
# byte sent after the oversize datagram (which the contract refuses).
UDP6_DATAGRAMS = len(UDP6_SIZES) + 1
UDP6_BYTES = sum(UDP6_SIZES) + 1
GUEST6 = "fd00:156::2"
HOST6 = "fd00:156::1/64"
# Guest-side connection ends one phase of run_cases produces: echo, discard,
# source, count and each concurrent echo finish; linux_reset ends in a
# reset; refused makes no connection.
FINISHED_PER_PHASE = 4 + CONCURRENT
RESETS_PER_PHASE = 1
UNRUN = ["guest-to-Linux impairment (netem shapes only the tap's egress)",
         "routed, NAT and FreeBSD topologies", "PMTU/ICMP feedback for TCP (IPv4 and IPv6)",
         "IPv6 extension headers and fragments from Linux (refused by declaration)",
         "UDP over IPv6 under impairment (its counts are exact, so it runs clean)"]


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def module(name, filename):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / filename)
    loaded = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    return loaded


def pattern(start, length):
    return bytes(((i * 7 + 3) & 0xFF) for i in range(start, start + length))


# ---------------------------------------------------------------- clients

def connect(address, port, timeout=60):
    s = socket.create_connection((address, port), timeout=timeout)
    s.settimeout(timeout)
    return s


def recv_exact(s, n):
    data = bytearray()
    while len(data) < n:
        chunk = s.recv(min(65536, n - len(data)))
        if not chunk:
            break
        data += chunk
    return bytes(data)


def echo(address, size, seed):
    data = hashlib.shake_256(seed.encode()).digest(size)
    with connect(address, ECHO) as s:
        received = bytearray()

        def reader():
            while len(received) < size:
                chunk = s.recv(65536)
                if not chunk:
                    return
                received.extend(chunk)
        thread = threading.Thread(target=reader)
        thread.start()
        s.sendall(data)
        thread.join(120)
        s.shutdown(socket.SHUT_WR)
        tail = s.recv(1)
    return {"ok": bytes(received) == data and tail == b"", "bytes": len(received)}


def discard(address, size):
    with connect(address, DISCARD) as s:
        s.sendall(b"\0" * size)
        s.shutdown(socket.SHUT_WR)
        tail = s.recv(1)
    return {"ok": tail == b"", "bytes": size}


def source(address, size):
    with connect(address, SOURCE) as s:
        s.sendall(struct.pack(">I", size))
        data = recv_exact(s, size)
        tail = s.recv(1)
    return {"ok": data == pattern(0, size) and tail == b"", "bytes": len(data)}


def count(address, size):
    with connect(address, COUNT) as s:
        s.sendall(b"c" * size)
        s.shutdown(socket.SHUT_WR)
        reply = recv_exact(s, 8)
        tail = s.recv(1)
    value = struct.unpack(">Q", reply)[0] if len(reply) == 8 else None
    return {"ok": value == size and tail == b"", "count": value}


def concurrent(address, size, n):
    results = [None] * n

    def one(i):
        try:
            results[i] = echo(address, size, f"concurrent-{i}")
        except OSError as error:
            results[i] = {"ok": False, "error": repr(error)}
    threads = [threading.Thread(target=one, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(180)
    return {"ok": all(r and r["ok"] for r in results), "each": results}


def linux_reset(address):
    with connect(address, ECHO) as s:
        s.sendall(b"r" * 65536)
        recv_exact(s, 1024)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    return {"ok": True}


def refused(address, port=CLOSED):
    try:
        with connect(address, port, timeout=10):
            return {"ok": False, "result": "connected"}
    except ConnectionRefusedError:
        return {"ok": True, "result": "refused"}
    except OSError as error:
        return {"ok": False, "result": repr(error)}


def run_cases(address, scale=1):
    cases = {}
    for name, call in (("echo", lambda: echo(address, (1 << 20) // scale, "echo")),
                       ("discard", lambda: discard(address, (4 << 20) // scale)),
                       ("source", lambda: source(address, (4 << 20) // scale)),
                       ("count", lambda: count(address, 100_000 // scale)),
                       ("concurrent", lambda: concurrent(address, (256 << 10) // scale, CONCURRENT)),
                       ("linux_reset", lambda: linux_reset(address)),
                       ("refused", lambda: refused(address))):
        start = time.monotonic()
        try:
            cases[name] = call()
        except OSError as error:
            cases[name] = {"ok": False, "error": repr(error)}
        cases[name]["seconds"] = round(time.monotonic() - start, 3)
    return cases


def udp6_cases(address, ports=None):
    """UDP over IPv6 against the probe's granted echo. `ports` maps the
    lab's port numbers to a stand-in's (self-test)."""
    ports = ports or {}
    port = lambda p: ports.get(p, p)

    def bound(local):
        s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        s.bind(("", port(local)))
        return s

    def quiet(s, seconds=1.0):
        s.settimeout(seconds)
        try:
            return s.recv(4096)
        except socket.timeout:
            return None

    cases = {}
    peer, wrong, probe = bound(UDP6_PEER_PORT), bound(UDP6_WRONG_PORT), bound(UDP6_PROBE_PORT)
    try:
        peer.connect((address, port(UDP6_PORT)))
        wrong.connect((address, port(UDP6_PORT)))
        probe.connect((address, port(UDP6_CLOSED)))
        start = time.monotonic()
        mismatched = []
        for i, size in enumerate(UDP6_SIZES):
            data = hashlib.shake_256(f"udp6-{i}".encode()).digest(size)
            peer.send(data)
            peer.settimeout(3)
            try:
                reply = peer.recv(4096)
            except socket.timeout:
                reply = None
            if reply != data:
                mismatched.append({"size": size, "reply": None if reply is None else len(reply)})
        extra = quiet(peer, 0.5)
        cases["udp6_echo"] = {"ok": not mismatched and extra is None, "datagrams": len(UDP6_SIZES),
                              "mismatched": mismatched, "extra": extra is not None,
                              "seconds": round(time.monotonic() - start, 3)}
        wrong.send(b"another peer port")
        reply = quiet(wrong)
        cases["udp6_wrong_port"] = {"ok": reply is None, "reply": reply is not None}
        peer.send(b"o" * (UDP6_MAX + 1))
        oversize = quiet(peer)
        peer.send(b"z")
        after = quiet(peer, 3)
        cases["udp6_oversize"] = {"ok": oversize is None and after == b"z", "oversize_reply": oversize is not None,
                                  "after": None if after is None else after.hex()}
        probe.send(b"nobody")
        probe.settimeout(3)
        try:
            probe.recv(4096)
            result = "answered"
        except ConnectionRefusedError:
            result = "refused"
        except socket.timeout:
            result = "silent"
        cases["udp6_unreachable"] = {"ok": result == "refused", "result": result}
    except OSError as error:
        cases.setdefault("udp6_error", {"ok": False, "error": repr(error)})
    finally:
        for s in (peer, wrong, probe):
            s.close()
    return cases


def stop(address):
    with connect(address, STOP, timeout=20) as s:
        s.shutdown(socket.SHUT_WR)
        s.recv(1)


# ---------------------------------------------------------------- loopback stand-in (self-test)

class StandIn:
    """The probe's services on Linux loopback, to check the clients."""

    def __init__(self, host="127.0.0.1"):
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self.servers = {}
        self.threads = []
        self.ends = {"finished": 0, "reset": 0}
        self.lock = threading.Lock()
        self.closed = socket.socket(family)
        self.closed.bind((host, 0))  # bound, never listening: refused
        for port in (ECHO, DISCARD, SOURCE, COUNT, STOP):
            s = socket.socket(family)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((host, 0))
            s.listen(8)
            self.servers[port] = s
            t = threading.Thread(target=self.accept, args=(port, s), daemon=True)
            t.start()
            self.threads.append(t)

    def accept(self, port, server):
        while True:
            try:
                c, _ = server.accept()
            except OSError:
                return
            threading.Thread(target=self.serve, args=(port, c), daemon=True).start()

    def serve(self, port, c):
        end = "finished"
        try:
            if port == ECHO:
                while chunk := c.recv(65536):
                    c.sendall(chunk)
            elif port == SOURCE:
                n = struct.unpack(">I", recv_exact(c, 4))[0]
                for start in range(0, n, 65536):
                    c.sendall(pattern(start, min(65536, n - start)))
            elif port == COUNT:
                total = 0
                while chunk := c.recv(65536):
                    total += len(chunk)
                c.sendall(struct.pack(">Q", total))
            else:
                while c.recv(65536):
                    pass
        except ConnectionResetError:
            end = "reset"
        except OSError:
            end = "other"
        finally:
            c.close()
            with self.lock:
                self.ends[end] = self.ends.get(end, 0) + 1

    def close(self):
        for s in self.servers.values():
            s.close()
        self.closed.close()


class Udp6StandIn:
    """The probe's IPv6 UDP echo on loopback: echoes only datagrams from the
    granted peer port and of at most UDP6_MAX bytes, and counts as the
    probe's DONE line does."""

    def __init__(self, peer_port):
        self.peer_port = peer_port
        self.counts = {"received": 0, "echoed": 0, "bytes": 0}
        self.socket = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        self.socket.bind(("::1", 0))
        self.socket.settimeout(0.1)
        self.closed = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        self.closed.bind(("::1", 0))
        self.closed_port = self.closed.getsockname()[1]
        self.closed.close()  # free again: nobody serves it
        self.running = True
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        while self.running:
            try:
                data, source = self.socket.recvfrom(65536)
            except socket.timeout:
                continue
            except OSError:
                return
            if source[1] != self.peer_port or len(data) > UDP6_MAX:
                continue
            self.counts["received"] += 1
            self.socket.sendto(data, source)
            self.counts["echoed"] += 1
            self.counts["bytes"] += len(data)

    def close(self):
        self.running = False
        self.thread.join(2)
        self.socket.close()


def free_udp6_port():
    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
        s.bind(("::1", 0))
        return s.getsockname()[1]


def loopback_udp6_cases():
    peer_ports = {p: free_udp6_port() for p in (UDP6_PEER_PORT, UDP6_WRONG_PORT, UDP6_PROBE_PORT)}
    stand = Udp6StandIn(peer_ports[UDP6_PEER_PORT])
    try:
        ports = {**peer_ports, UDP6_PORT: stand.socket.getsockname()[1], UDP6_CLOSED: stand.closed_port}
        cases = udp6_cases("::1", ports)
        time.sleep(0.2)
        return cases, dict(stand.counts)
    finally:
        stand.close()


def loopback_cases(host="127.0.0.1"):
    stand = StandIn(host)
    ports = {p: s.getsockname()[1] for p, s in stand.servers.items()}
    ports[CLOSED] = stand.closed.getsockname()[1]
    global connect
    real = connect

    def mapped(address, port, timeout=60):
        return real(address, ports[port], timeout)
    connect = mapped
    try:
        cases = run_cases(host, scale=16)
        deadline = time.monotonic() + 10
        while sum(stand.ends.values()) < FINISHED_PER_PHASE + RESETS_PER_PHASE and time.monotonic() < deadline:
            time.sleep(0.01)
        return cases, dict(stand.ends)
    finally:
        connect = real
        stand.close()


# ---------------------------------------------------------------- verdict

DONE = re.compile(r"NETSTACK TCP SERVICE DONE finished=(\d+) reset=(\d+) timeout=(\d+) other=(\d+) "
                  r"open=(\d+) closing=(\d+)")
DONE6 = re.compile(r"NETSTACK TCP6 SERVICE DONE finished=(\d+) reset=(\d+) timeout=(\d+) other=(\d+)")
DONE_UDP6 = re.compile(r"NETSTACK UDP6 SERVICE DONE received=(\d+) echoed=(\d+) bytes=(\d+) errors=(\d+)")
FORBIDDEN = ["NETSTACK TCP SERVICE ERROR", "panicked"]


def verdict(serial, peer, capture=None):
    failures = []
    if ("NETSTACK TCP READY engine=absd-netstack" not in serial or f"address6={GUEST6}/64" not in serial
            or f"udp6={UDP6_PORT}" not in serial):
        failures.append("no dual-stack READY line")
    for word in FORBIDDEN:
        if word in serial:
            failures.append(f"serial contains {word!r}")
    done = DONE.search(serial)
    if not done:
        failures.append("no DONE line")
    else:
        finished, reset, timeout, other, open_, closing = map(int, done.groups())
        if timeout or other or open_ or closing:
            failures.append(f"DONE not clean: {done.group(0)}")
        if reset != len(PHASES) * RESETS_PER_PHASE:
            failures.append(f"guest saw {reset} Linux resets, expected {len(PHASES) * RESETS_PER_PHASE}")
        if finished != len(PHASES) * FINISHED_PER_PHASE:
            failures.append(f"{finished} connections finished, expected {len(PHASES) * FINISHED_PER_PHASE}")
    # The IPv6 share of those ends, counted by the guest per family.
    done6 = DONE6.search(serial)
    if not done6:
        failures.append("no DONE6 line")
    else:
        finished6, reset6, timeout6, other6 = map(int, done6.groups())
        if (finished6, reset6, timeout6, other6) != (len(PHASES6) * FINISHED_PER_PHASE,
                                                     len(PHASES6) * RESETS_PER_PHASE, 0, 0):
            failures.append(f"IPv6 ends wrong: {done6.group(0)}")
    # UDP over IPv6: exactly the datagrams the cases send that the grant
    # admits, each echoed once, and no contract error.
    udp6 = DONE_UDP6.search(serial)
    if not udp6:
        failures.append("no UDP6 DONE line")
    elif tuple(map(int, udp6.groups())) != (UDP6_DATAGRAMS, UDP6_DATAGRAMS, UDP6_BYTES, 0):
        failures.append(f"UDP6 counts wrong: {udp6.group(0)}, expected {UDP6_DATAGRAMS} datagrams, {UDP6_BYTES} bytes")
    for phase in PHASES + ("udp6",):
        for name, result in peer.get(phase, {}).items():
            if not result.get("ok"):
                failures.append(f"{phase}/{name}: {result}")
        if not peer.get(phase):
            failures.append(f"phase {phase} missing")
    for key in ("netem", "netem6"):
        if peer.get(key) is not True:
            failures.append(f"impairment not applied: {key}={peer.get(key)}")
    if capture is not None:
        if capture["guest_tcp"] < 1000:
            failures.append(f"capture: {capture['guest_tcp']} guest TCP frames")
        if capture["bad_checksum"] or capture["no_df"]:
            failures.append(f"capture: {capture}")
        if capture["guest_rst"] < 1:
            failures.append("capture: no guest RST (closed port)")
        if capture["guest_tcp6"] < 1000 or capture["guest_rst6"] < 1:
            failures.append(f"capture: IPv6 TCP {capture['guest_tcp6']} frames, {capture['guest_rst6']} RST")
        if capture["bad_checksum6"]:
            failures.append(f"capture: {capture['bad_checksum6']} IPv6 TCP checksums wrong")
        if capture["guest_udp6"] < UDP6_DATAGRAMS or capture["bad_udp6"]:
            failures.append(f"capture: IPv6 UDP {capture['guest_udp6']} frames, {capture['bad_udp6']} bad checksums")
        if capture["guest_unreach6"] < 1:
            failures.append("capture: no guest ICMPv6 port unreachable (closed UDP port)")
    return failures


def synthetic_serial(finished=len(PHASES) * FINISHED_PER_PHASE, reset=len(PHASES) * RESETS_PER_PHASE,
                     finished6=len(PHASES6) * FINISHED_PER_PHASE, reset6=len(PHASES6) * RESETS_PER_PHASE,
                     received=UDP6_DATAGRAMS, echoed=UDP6_DATAGRAMS, udp_bytes=UDP6_BYTES, errors=0):
    """The transcript a correct guest run produces, derived from the cases."""
    return (f"NETSTACK TCP READY engine=absd-netstack address=198.51.100.2/24 address6={GUEST6}/64 ports=7,9,19,13,4"
            f" udp6={UDP6_PORT}\n"
            f"NETSTACK TCP SERVICE DONE finished={finished} reset={reset} timeout=0 other=0 open=0 closing=0\n"
            f"NETSTACK TCP6 SERVICE DONE finished={finished6} reset={reset6} timeout=0 other=0\n"
            f"NETSTACK UDP6 SERVICE DONE received={received} echoed={echoed} bytes={udp_bytes} errors={errors}\n")


def capture_bounds_self_test():
    """The real capture path accepts a capture between the DNS matrix's
    bound and this one's, which the DNS default refuses (the first guest run
    failed exactly there while the dry run passed)."""
    import tempfile
    dns = module("native_dns_matrix", "native-netstack-dns-matrix.py")
    require(dns.MAX_PCAP < MAX_PCAP, "bounds ordered")
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "between.pcap"
        frames = synthetic_capture(path, dns, dns.MAX_PCAP + (1 << 20))
        require(dns.MAX_PCAP < path.stat().st_size <= MAX_PCAP, "capture between the bounds")
        stats = check_capture(path, dns)
        require(stats == {"guest_tcp": frames - 4, "bad_checksum": 0, "no_df": 0, "guest_rst": 1,
                          "guest_tcp6": 2, "bad_checksum6": 0, "guest_rst6": 1,
                          "guest_udp6": 1, "bad_udp6": 0, "guest_unreach6": 1}, f"{stats}")
        try:
            dns.read_pcap(path)
        except AssertionError:
            refused = True
        else:
            refused = False
        require(refused, "the DNS default bound refuses it")
    return {"between_bounds_frames": frames}


def self_test():
    captures = capture_bounds_self_test()
    cases, ends = loopback_cases()
    cases6, ends6 = loopback_cases("::1")
    udp, udp_counts = loopback_udp6_cases()
    # The UDP6 verdict's counts are what the cases deliver to a granted echo.
    require(all(r["ok"] for r in udp.values()), f"IPv6 UDP stand-in cases: {udp}")
    require(udp_counts == {"received": UDP6_DATAGRAMS, "echoed": UDP6_DATAGRAMS, "bytes": UDP6_BYTES},
            f"UDP6 stand-in counts {udp_counts} != the verdict's expectation")
    # The verdict's expected counts are what one phase of the cases really
    # produces at a server, over either family.
    for got in (ends, ends6):
        require(got == {"finished": FINISHED_PER_PHASE, "reset": RESETS_PER_PHASE},
                f"stand-in connection ends {got} != the verdict's expectation")
    require(all(r["ok"] for r in cases.values()), f"loopback stand-in cases: {cases}")
    require(all(r["ok"] for r in cases6.values()), f"IPv6 loopback stand-in cases: {cases6}")
    good = {"clean": cases, "impaired": cases, "clean6": cases6, "impaired6": cases6, "udp6": udp,
            "netem": True, "netem6": True}
    capture = {"guest_tcp": 5000, "bad_checksum": 0, "no_df": 0, "guest_rst": 3,
               "guest_tcp6": 5000, "bad_checksum6": 0, "guest_rst6": 3,
               "guest_udp6": UDP6_DATAGRAMS, "bad_udp6": 0, "guest_unreach6": 1}
    require(verdict(synthetic_serial(), good, capture) == [], "a good transcript passes")
    expected_finished = len(PHASES) * FINISHED_PER_PHASE
    require(expected_finished == 32, "four phases of eight finished connections")
    wrong = [
        synthetic_serial(reset=0),
        synthetic_serial(finished=expected_finished - 1),
        synthetic_serial(finished=expected_finished + 1),
        synthetic_serial().replace("open=0", "open=1"),
        synthetic_serial() + "NETSTACK TCP SERVICE ERROR deadline\n",
        synthetic_serial().replace("READY", "STARTED"),
        synthetic_serial(finished6=0, reset6=0),
        synthetic_serial(reset6=1),
        synthetic_serial().replace(f" address6={GUEST6}/64", ""),
        synthetic_serial().replace("NETSTACK TCP6 SERVICE DONE", "NETSTACK TCP6 SERVICE"),
        synthetic_serial(echoed=UDP6_DATAGRAMS - 1),
        synthetic_serial(received=UDP6_DATAGRAMS + 1, echoed=UDP6_DATAGRAMS + 1),
        synthetic_serial(udp_bytes=UDP6_BYTES + UDP6_MAX + 1),
        synthetic_serial(errors=1),
        synthetic_serial().replace("NETSTACK UDP6 SERVICE DONE", "NETSTACK UDP6 SERVICE"),
        synthetic_serial().replace(f" udp6={UDP6_PORT}", ""),
    ]
    for serial in wrong:
        require(verdict(serial, good, capture), f"wrong serial accepted: {serial!r}")
    broken = json.loads(json.dumps(good))
    broken["impaired"]["source"]["ok"] = False
    require(verdict(synthetic_serial(), broken, capture), "a failed case is caught")
    require(verdict(synthetic_serial(), dict(good, netem="tc failed"), capture), "missing netem caught")
    require(verdict(synthetic_serial(), good, dict(capture, bad_checksum=1)), "bad checksum caught")
    require(verdict(synthetic_serial(), good, dict(capture, bad_checksum6=1)), "bad IPv6 checksum caught")
    require(verdict(synthetic_serial(), good, dict(capture, guest_tcp6=0)), "no IPv6 TCP caught")
    require(verdict(synthetic_serial(), {k: v for k, v in good.items() if k != "impaired6"}, capture),
            "a missing IPv6 phase is caught")
    require(verdict(synthetic_serial(), {k: v for k, v in good.items() if k != "udp6"}, capture),
            "a missing UDP6 phase is caught")
    for case in ("udp6_echo", "udp6_wrong_port", "udp6_oversize", "udp6_unreachable"):
        broken = json.loads(json.dumps(good))
        broken["udp6"][case]["ok"] = False
        require(verdict(synthetic_serial(), broken, capture), f"a failed {case} is caught")
    require(verdict(synthetic_serial(), good, dict(capture, guest_udp6=UDP6_DATAGRAMS - 1)), "few UDP6 frames caught")
    require(verdict(synthetic_serial(), good, dict(capture, bad_udp6=1)), "bad UDP6 checksum caught")
    require(verdict(synthetic_serial(), good, dict(capture, guest_unreach6=0)), "no unreachable caught")
    return {"loopback_cases": {k: v["ok"] for k, v in cases.items()},
            "loopback_cases6": {k: v["ok"] for k, v in cases6.items()},
            "loopback_udp6": {k: v["ok"] for k, v in udp.items()}, "udp6_counts": udp_counts,
            "wrong_transcripts_rejected": len(wrong) + 14,
            "expected_finished": expected_finished, "capture": captures}


# ---------------------------------------------------------------- capture

def check_capture(path, dns):
    """The guest run's capture check, end to end: read under this matrix's
    bound, then count the guest's TCP frames."""
    return tcp_capture(dns.read_pcap(path, MAX_PCAP), dns.GUEST_MAC, dns)


def synthetic_capture(path, dns, size):
    """A pcap of at least `size` bytes of valid guest TCP frames (one RST)."""
    def segment(flags, payload):
        tcp = struct.pack("!HHIIBBHHH", 7, 40000, 1, 1, 5 << 4, flags, 8192, 0, 0) + payload
        pseudo = dns.GUEST_IP + dns.HOST_IP + struct.pack("!BBH", 0, 6, len(tcp))
        tcp = tcp[:16] + struct.pack("!H", dns.checksum(pseudo + tcp)) + tcp[18:]
        return dns.ethernet(dns.HOST_MAC, dns.GUEST_MAC, 0x0800, dns.ipv4(tcp, 6, dns.GUEST_IP, dns.HOST_IP))
    def segment6(flags, payload):
        tcp = struct.pack("!HHIIBBHHH", 7, 40000, 1, 1, 5 << 4, flags, 8192, 0, 0) + payload
        source, destination = socket.inet_pton(socket.AF_INET6, GUEST6), socket.inet_pton(socket.AF_INET6, "fd00:156::1")
        pseudo = source + destination + struct.pack("!IxxxB", len(tcp), 6)
        tcp = tcp[:16] + struct.pack("!H", dns.checksum(pseudo + tcp)) + tcp[18:]
        ip = struct.pack("!IHBB", 6 << 28, len(tcp), 6, 64) + source + destination + tcp
        return dns.ethernet(dns.HOST_MAC, dns.GUEST_MAC, 0x86DD, ip)
    def ip6(next_header, payload):
        source, destination = socket.inet_pton(socket.AF_INET6, GUEST6), socket.inet_pton(socket.AF_INET6, "fd00:156::1")
        pseudo = source + destination + struct.pack("!IxxxB", len(payload), next_header)
        at = 6 if next_header == 17 else 2
        payload = payload[:at] + struct.pack("!H", dns.checksum(pseudo + payload)) + payload[at + 2:]
        ip = struct.pack("!IHBB", 6 << 28, len(payload), next_header, 64) + source + destination + payload
        return dns.ethernet(dns.HOST_MAC, dns.GUEST_MAC, 0x86DD, ip)
    udp6 = ip6(17, struct.pack("!HHHH", UDP6_PORT, UDP6_PEER_PORT, 8 + 5, 0) + b"hello")
    unreach6 = ip6(58, struct.pack("!BBHI", 1, 4, 0, 0) + b"\x60" + b"\0" * 47)
    records = [segment(0x10, b"x" * 1400), segment(0x14, b"")]
    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    count = 0
    for frame in (segment6(0x10, b"y" * 100), segment6(0x14, b""), udp6, unreach6):
        out += struct.pack("<IIII", 0, 0, len(frame), len(frame)) + frame
        count += 1
    while len(out) < size:
        frame = records[0] if count > 4 else records[1]
        out += struct.pack("<IIII", 0, 0, len(frame), len(frame)) + frame
        count += 1
    path.write_bytes(bytes(out))
    return count


def tcp_capture(frames, guest_mac, dns):
    stats = {"guest_tcp": 0, "bad_checksum": 0, "no_df": 0, "guest_rst": 0,
             "guest_tcp6": 0, "bad_checksum6": 0, "guest_rst6": 0,
             "guest_udp6": 0, "bad_udp6": 0, "guest_unreach6": 0}
    for frame in frames:
        if frame[6:12] == guest_mac and frame[12:14] == b"\x86\xdd" and len(frame) >= 62 and frame[20] in (17, 58):
            ip = frame[14:]
            payload = ip[40:40 + struct.unpack(">H", ip[4:6])[0]]
            pseudo = ip[8:40] + struct.pack(">IxxxB", len(payload), ip[6])
            if ip[6] == 17:
                stats["guest_udp6"] += 1
                # Mandatory over IPv6: a zero checksum is wrong too.
                if payload[6:8] == b"\0\0" or dns.checksum(pseudo + payload) != 0:
                    stats["bad_udp6"] += 1
            elif payload[:2] == b"\x01\x04" and dns.checksum(pseudo + payload) == 0:
                stats["guest_unreach6"] += 1
            continue
        if frame[6:12] == guest_mac and frame[12:14] == b"\x86\xdd" and len(frame) >= 74 and frame[20] == 6:
            ip = frame[14:]
            segment = ip[40:40 + struct.unpack(">H", ip[4:6])[0]]
            pseudo = ip[8:40] + struct.pack(">IxxxB", len(segment), 6)
            stats["guest_tcp6"] += 1
            if dns.checksum(pseudo + segment) != 0:
                stats["bad_checksum6"] += 1
            if segment[13] & 0x04:
                stats["guest_rst6"] += 1
            continue
        if frame[6:12] != guest_mac or frame[12:14] != b"\x08\x00" or len(frame) < 54 or frame[23] != 6:
            continue
        ip = frame[14:]
        header = (ip[0] & 0x0F) * 4
        total = struct.unpack(">H", ip[2:4])[0]
        segment = ip[header:total]
        pseudo = ip[12:20] + struct.pack(">BBH", 0, 6, len(segment))
        stats["guest_tcp"] += 1
        if dns.checksum(ip[:header]) != 0 or dns.checksum(pseudo + segment) != 0:
            stats["bad_checksum"] += 1
        if not ip[6] & 0x40:
            stats["no_df"] += 1
        if segment[13] & 0x04:
            stats["guest_rst"] += 1
    return stats


# ---------------------------------------------------------------- lab run

def peer(work, dns):
    address = dns.dotted(dns.GUEST_IP)
    result = {}
    (work / "PEER-READY.json").write_text(json.dumps({"pid": os.getpid()}) + "\n")
    try:
        deadline = time.monotonic() + 60
        while not (work / "CASES-GO").exists():
            require(time.monotonic() < deadline, "no go trigger")
            time.sleep(0.05)
        result["clean"] = run_cases(address)
        tc = subprocess.run(["tc", "qdisc", "add", "dev", dns.TAP, "root", "netem", *NETEM],
                            capture_output=True, text=True, timeout=10)
        result["netem"] = True if tc.returncode == 0 else tc.stderr.strip()
        result["impaired"] = run_cases(address)
        stats = subprocess.run(["tc", "-s", "qdisc", "show", "dev", dns.TAP], capture_output=True, text=True, timeout=10)
        result["netem_stats"] = stats.stdout
        subprocess.run(["tc", "qdisc", "del", "dev", dns.TAP, "root"], capture_output=True, timeout=10)
        # The same cases over IPv6, clean and impaired.
        result["clean6"] = run_cases(GUEST6)
        tc = subprocess.run(["tc", "qdisc", "add", "dev", dns.TAP, "root", "netem", *NETEM],
                            capture_output=True, text=True, timeout=10)
        result["netem6"] = True if tc.returncode == 0 else tc.stderr.strip()
        result["impaired6"] = run_cases(GUEST6)
        subprocess.run(["tc", "qdisc", "del", "dev", dns.TAP, "root"], capture_output=True, timeout=10)
        # UDP over IPv6, clean: its counts are exact.
        result["udp6"] = udp6_cases(GUEST6)
        stop(address)
    finally:
        (work / "PEER-RESULT.json").write_text(json.dumps(result, indent=2) + "\n")


def with_ipv6(launch, namespace, dns):
    """The lab plan with the peer's IPv6 address on the tap (no DAD on the
    peer side, so the guest's DAD is the only one)."""
    up = launch["namespace"].pop()
    launch["namespace"].append(["ip", "-n", namespace, "-6", "addr", "add", HOST6, "dev", dns.TAP, "nodad"])
    launch["namespace"].append(up)
    return launch


def guest(args, work, dns):
    if os.geteuid() != 0:
        raise PermissionError("a fresh network namespace needs root in the disposable lab VM")
    n = dns.module("net_matrix", "net-matrix.py")
    sys.path.insert(0, str(SCRIPTS))
    from served_ram import served_qemu
    namespace = "absd156-" + uuid.uuid4().hex[:12]
    launch = with_ipv6(dns.plan(work, args.kernel, args.elf, namespace), namespace, dns)
    launch["peer"] = ["ip", "netns", "exec", namespace, sys.executable, "-I", str(Path(__file__).resolve()),
                      "--peer", str(work)]
    qemu = fixture = None
    created = False
    logs = []
    errors = []
    try:
        iso, image = n.build_iso(str(args.kernel), str(args.elf), str(work), 1)
        require(Path(iso) == work / "net-1.iso" and Path(image) == work / "net-1.img", "ISO paths")
        for command in launch["namespace"]:
            dns.checked(command)
            created = True
        offload = subprocess.run(["ip", "netns", "exec", namespace, "ethtool", "-k", dns.TAP],
                                 capture_output=True, text=True, timeout=5)
        (work / "TAP-OFFLOAD.txt").write_text(offload.stdout + offload.stderr)
        peer_log = (work / "peer.log").open("wb")
        logs.append(peer_log)
        fixture = subprocess.Popen(launch["peer"], stdout=peer_log, stderr=subprocess.STDOUT)
        deadline = time.monotonic() + 10
        while not (work / "PEER-READY.json").exists():
            require(fixture.poll() is None, "Linux peer exited before ready")
            require(time.monotonic() < deadline, "Linux peer readiness")
            time.sleep(0.05)
        qemu_log = (work / "qemu.log").open("wb")
        logs.append(qemu_log)
        qemu = subprocess.Popen(served_qemu(launch["qemu"]), stdout=qemu_log, stderr=subprocess.STDOUT)
        (work / "LAUNCH.json").write_text(json.dumps(dict(launch, qemu_pid=qemu.pid, peer_pid=fixture.pid,
            probe=dns.identity(args.elf), runner=dns.identity(__file__)), indent=2) + "\n")
        serial = str(work / "netstack.serial.log")
        n.wait_output(serial, rb"NETSTACK TCP READY", qemu, timeout=180)
        (work / "CASES-GO").touch()
        deadline = time.monotonic() + args.timeout
        while qemu.poll() is None:
            require(time.monotonic() < deadline, "guest absolute deadline")
            for path, bound in ((work / "netstack.pcap", MAX_PCAP), (Path(serial), dns.MAX_SERIAL)):
                require(not path.exists() or path.stat().st_size <= bound, f"{path} bound")
            time.sleep(0.05)
        _, nic = n.finish_boot(qemu, serial, rb"NETSTACK TCP SERVICE DONE")
        require(fixture.wait(timeout=30) == 0, "Linux peer failed")
        observed = json.loads((work / "PEER-RESULT.json").read_text())
        output = n.stdout_of(serial).decode("utf-8")
        capture = check_capture(work / "netstack.pcap", dns)
        failures = verdict(output, observed, capture)
        result = {"case": "native-engine-Linux-direct-TCP", "disposition": "FAIL" if failures else "PASS",
                  "failures": failures, "nic": nic, "peer": observed,
                  "capture": dict(capture, **dns.identity(work / "netstack.pcap"))}
        require(not failures, failures)
        return result
    finally:
        for process in (qemu, fixture):
            if process is not None and process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
        for log in logs:
            log.close()
        if created:
            remaining = subprocess.run(["ip", "netns", "pids", namespace], capture_output=True, text=True).stdout.strip()
            if remaining:
                errors.append("namespace still has processes: " + remaining)
            else:
                deleted = subprocess.run(["ip", "netns", "del", namespace], capture_output=True, text=True, timeout=5)
                if deleted.returncode:
                    errors.append("namespace delete: " + deleted.stderr)
        (work / "LOCAL-CLEANUP.json").write_text(json.dumps({"namespace": namespace, "created": created,
            "errors": errors}, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("work", type=Path, nargs="?")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--peer", action="store_true")
    parser.add_argument("--kernel", type=Path)
    parser.add_argument("--elf", type=Path, help="netstack-tcp-service-probe.elf")
    parser.add_argument("--timeout", type=int, default=600)
    args = parser.parse_args()
    if args.self_test:
        print(json.dumps(self_test(), indent=2))
        print("NETSTACK TCP MATRIX SELF-TEST PASS")
        return
    if args.work is None:
        parser.error("WORK is required")
    dns = module("native_dns_matrix", "native-netstack-dns-matrix.py")
    if args.peer:
        peer(args.work.resolve(), dns)
        return
    work = args.work.resolve()
    if not args.dry_run and socket.gethostname().split(".")[0] == "crow":
        raise SystemExit("refused: QEMU never runs on crow")
    work.mkdir(mode=0o700, parents=True, exist_ok=False)
    if args.dry_run:
        tested = self_test()
        launch = with_ipv6(dns.plan(work, args.kernel or Path("KERNEL-SOURCE"), args.elf or Path("PROBE-ELF"),
                                    "absd156-" + "0" * 12), "absd156-" + "0" * 12, dns)
        launch["peer"] = ["ip", "netns", "exec", "absd156-" + "0" * 12, sys.executable, "-I",
                          str(Path(__file__).resolve()), "--peer", str(work)]
        launch["netem"] = NETEM
        (work / "PLAN.json").write_text(json.dumps({"self_test": tested, "launch": launch,
                                                    "unrun_cases": UNRUN}, indent=2) + "\n")
        print("NETSTACK TCP MATRIX DRY-RUN PASS plan=" + str(work / "PLAN.json"))
        return
    if not args.kernel or not args.elf or not args.elf.is_file():
        parser.error("a guest run needs --kernel DIR and an existing --elf")

    def terminate(_signum, _frame):
        raise KeyboardInterrupt("runner terminated")

    signal.signal(signal.SIGTERM, terminate)
    results = []
    try:
        results.append({"case": "self-test", "result": self_test()})
        results.append(guest(args, work, dns))
    except BaseException as error:
        (work / "RESULT.json").write_text(json.dumps({"schema": "absd-netstack-tcp-wire/1", "disposition": "FAIL",
            "results": results, "error": repr(error), "unrun_cases": UNRUN}, indent=2) + "\n")
        raise
    (work / "RESULT.json").write_text(json.dumps({"schema": "absd-netstack-tcp-wire/1", "disposition": "PASS",
        "results": results, "unrun_cases": UNRUN}, indent=2) + "\n")
    print("NETSTACK TCP WIRE LOOP PASS")


if __name__ == "__main__":
    main()
