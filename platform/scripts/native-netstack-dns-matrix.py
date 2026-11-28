#!/usr/bin/env python3
"""Integrated wire loop for absd-coord #156 N0+N1: the unchanged native DNS
client on the ABSD-written engine (absd-netstack) against Linux's own
ARP/IPv4/ICMP/UDP over a direct TAP Ethernet path, with hostile packets.

Topology (issue #156 lab plan, topology 1 "direct Ethernet"):

    QEMU e1000 (guest 198.51.100.2, 52:54:00:9c:01:02)
      | tap ns156tap, QEMU filter-dump capture at the guest's NIC
    fresh network namespace: 198.51.100.1/24 on ns156tap (Linux kernel stack)
      Python DNS fixtures on Linux UDP sockets (42010 suite, 42011 cases),
      42019 closed (Linux answers ICMP port unreachable),
      AF_PACKET injector for hostile frames, ping and closed-port controls.

Modes:
  --self-test         host-only: frame builders, Linux fixtures on loopback,
                      verdict checker against good and deliberately wrong
                      transcripts. No root, no QEMU.
  --dry-run WORK      --self-test plus the exact launch plan (PLAN.json).
  WORK --kernel DIR --elf PROBE
                      the guest run: root in the disposable lab VM only;
                      refuses to run on crow. Builds the durable ISO from the
                      kernel source with the probe as its external program.
  --peer WORK         internal: the fixture process inside the namespace.

The product is never compiled here (scripts/build-native-netstack-dns.sh).
"""

import os as _oracle_os
import sys as _oracle_sys

if not __debug__ or (not _oracle_sys.flags.ignore_environment and _oracle_os.environ.get("PYTHONOPTIMIZE")):
    raise SystemExit("native-netstack-dns-matrix: optimized Python is refused")


def _oracle_require(condition, message=None):
    """Keep verdict checks and lazy AssertionError diagnostics under optimization."""
    if not condition:
        if message is None:
            raise AssertionError("oracle check failed")
        raise AssertionError(message())


import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import uuid

SCRIPTS = Path(__file__).resolve().parent
# The shared guest-RAM policy (scripts/served_ram.py; test_served_ram.py audits every QEMU argv).
sys.path.insert(0, str(SCRIPTS))
from served_ram import served_qemu  # noqa: E402
GUEST_IP = bytes([198, 51, 100, 2])
HOST_IP = bytes([198, 51, 100, 1])
GUEST_MAC = bytes.fromhex("5254009c0102")
HOST_MAC = bytes.fromhex("5255009c0101")
TAP = "ns156tap"
SUITE_PORT, CASE_PORT, CLOSED_PORT = 42010, 42011, 42019
MAX_PCAP = 4 * 1024 * 1024
MAX_SERIAL = 8 * 1024 * 1024
UNRUN = [
    "routed/impaired topology (netem, nftables) and FreeBSD peer: later lab topologies",
    "link flap during an exchange (QMP set_link) on this engine",
    "receive-queue exhaustion from the wire (host-tested only)",
    "TCP, IPv6, DHCP (out of N0+N1 scope)",
]


def module(name, filename):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / filename)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


def dotted(address):
    return ".".join(str(byte) for byte in address)


# ---------------------------------------------------------------- frames
# Written for this lab from RFC 791/768/826; independent of the Rust code.

def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ethernet(destination, source, ethertype, payload):
    return destination + source + struct.pack("!H", ethertype) + payload


def ipv4(payload, protocol, source, destination, ident=0x156, flags_offset=0x4000, options=b""):
    header_length = 20 + len(options)
    _oracle_require(header_length % 4 == 0 and header_length <= 60)
    header = struct.pack("!BBHHHBBH4s4s", 0x40 | header_length // 4, 0, header_length + len(payload),
                         ident, flags_offset, 64, protocol, 0, source, destination) + options
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return header + payload


def udp(source_port, destination_port, payload, source, destination):
    length = 8 + len(payload)
    pseudo = source + destination + struct.pack("!BBH", 0, 17, length)
    segment = struct.pack("!HHHH", source_port, destination_port, length, 0) + payload
    value = checksum(pseudo + segment) or 0xFFFF
    return segment[:6] + struct.pack("!H", value) + segment[8:]


def udp_frame(payload, source_port, destination_port, source=HOST_IP, destination=GUEST_IP,
              eth_destination=GUEST_MAC, **ip):
    segment = udp(source_port, destination_port, payload, source, destination)
    return ethernet(eth_destination, HOST_MAC, 0x0800, ipv4(segment, 17, source, destination, **ip))


def arp(operation, sender_mac, sender_ip, target_mac, target_ip, destination=b"\xff" * 6):
    body = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, operation, sender_mac, sender_ip,
                       target_mac, target_ip)
    return ethernet(destination, sender_mac, 0x0806, body)


def refix_ip(frame):
    """Recompute the IPv4 header checksum of a frame after a mutation."""
    frame = bytearray(frame)
    header_length = (frame[14] & 15) * 4
    frame[24:26] = b"\0\0"
    frame[24:26] = struct.pack("!H", checksum(bytes(frame[14:14 + max(20, header_length)])))
    return bytes(frame)


def hostile(answer, guest_port):
    """Hostile copies of a real answer, each with the engine counter that
    must count it. The real answer is sent afterwards by the Linux socket."""
    good = udp_frame(answer, CASE_PORT, guest_port)
    cases = []
    bad_udp = bytearray(good)
    bad_udp[-1] ^= 1
    cases.append(("udp_checksum", bytes(bad_udp)))
    bad_ip = bytearray(good)
    bad_ip[22] ^= 1
    cases.append(("ipv4_checksum", bytes(bad_ip)))
    truncated = bytearray(good)
    truncated[16:18] = struct.pack("!H", len(good) - 14 + 40)
    cases.append(("ipv4_total_length", refix_ip(truncated)))
    cases.append(("ipv4_fragment", udp_frame(answer, CASE_PORT, guest_port, flags_offset=0x2000)))
    cases.append(("ipv4_fragment", udp_frame(answer, CASE_PORT, guest_port, flags_offset=0x0010)))
    bad_ihl = bytearray(good)
    bad_ihl[14] = 0x44
    cases.append(("ipv4_header_length", refix_ip(bad_ihl)))
    lsrr = bytes([131, 7, 4]) + HOST_IP + b"\0"
    cases.append(("ipv4_source_route", udp_frame(answer, CASE_PORT, guest_port, options=lsrr)))
    short_udp = bytearray(good)
    short_udp[38:40] = struct.pack("!H", len(good) - 34 - 1)
    cases.append(("udp_malformed", bytes(short_udp)))
    cases.append(("udp_peer_mismatch", udp_frame(answer, CASE_PORT + 1, guest_port)))
    cases.append(("udp_peer_mismatch", udp_frame(answer, CASE_PORT, guest_port,
                                                 source=bytes([198, 51, 100, 66]))))
    cases.append(("ipv4_link_broadcast", udp_frame(answer, CASE_PORT, guest_port, eth_destination=b"\xff" * 6)))
    cases.append(("ipv4_destination", udp_frame(answer, CASE_PORT, guest_port,
                                                destination=bytes([198, 51, 100, 3]))))
    return cases


LAB_FRAMES = SCRIPTS.parent / "netstack" / "src" / "tests" / "lab-frames.txt"


def lab_frames():
    """The exact injected bytes, one `counter hex` line each, that the host
    loop feeds to the production engine (netstack tests::lab)."""
    answer = bytes.fromhex("123481800001000100000000") + dns_base().wire("hostile.example") + \
        bytes.fromhex("00010001c00c000100010000003c0004c0000209")
    rows = [("delivered", udp_frame(answer, CASE_PORT, 7005))]
    rows += hostile(answer, 7005)
    rows.append(("arp_conflict", arp(1, bytes.fromhex("02000000dead"), GUEST_IP, b"\0" * 6, GUEST_IP)))
    return "".join(f"{counter} {frame.hex()}\n" for counter, frame in rows)


def parse_frame(frame):
    """Independent validation of a guest-originated frame: (kind, detail)."""
    if len(frame) < 14:
        return ("runt", None)
    ethertype = struct.unpack("!H", frame[12:14])[0]
    if ethertype == 0x0806:
        _oracle_require(len(frame) >= 42)
        operation, sender_mac, sender_ip, _, target_ip = struct.unpack("!6xH6s4s6s4s", frame[14:42])
        return ("arp", (operation, sender_mac, sender_ip, target_ip))
    if ethertype != 0x0800:
        return ("other", ethertype)
    ip = frame[14:]
    header_length = (ip[0] & 15) * 4
    total = struct.unpack("!H", ip[2:4])[0]
    _oracle_require(ip[0] >> 4 == 4 and header_length == 20 and total <= len(ip), lambda: frame.hex())
    _oracle_require(checksum(ip[:20]) == 0, lambda: "guest IPv4 header checksum " + frame.hex())
    _oracle_require(struct.unpack("!H", ip[6:8])[0] == 0x4000, lambda: "guest sends DF, no fragments")
    payload = ip[20:total]
    if ip[9] == 17:
        pseudo = ip[12:20] + struct.pack("!BBH", 0, 17, len(payload))
        _oracle_require(struct.unpack("!H", payload[4:6])[0] == len(payload))
        _oracle_require(checksum(pseudo + payload) == 0, lambda: "guest UDP checksum " + frame.hex())
        return ("udp", struct.unpack("!HH", payload[:4]))
    if ip[9] == 1:
        _oracle_require(checksum(payload) == 0, lambda: "guest ICMP checksum " + frame.hex())
        return ("icmp", (payload[0], payload[1]))
    return ("ipv4", ip[9])


def read_pcap(path, limit=MAX_PCAP):
    """Frames of a capture no larger than `limit` (this matrix's bound by
    default; another matrix passes its own)."""
    data = path.read_bytes()
    _oracle_require(len(data) >= 24 and len(data) <= limit)
    order = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">"}[data[:4]]
    at, frames = 24, []
    while at + 16 <= len(data):
        _, _, included, _ = struct.unpack(order + "IIII", data[at:at + 16])
        frames.append(data[at + 16:at + 16 + included])
        at += 16 + included
    return frames


# ---------------------------------------------------------------- Linux fixtures

base = None


def dns_base():
    global base
    if base is None:
        base = module("native_dns_matrix", "native-dns-matrix.py")
    return base


def suite_fixture(address, port):
    """native-dns-matrix's suite fixture, bound to the lab address."""
    b = dns_base()

    class Suite(b.Fixture):
        def __init__(self):
            self.udp = []; self.tcp = []; self.records = []; self.errors = []
            self.counts = {}; self.saved = {}; self.tcp_accepts = 0
            self.stop = threading.Event()
            udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp_socket.bind((address, port))
            self.udp.append(udp_socket)
            tcp = socket.socket()
            tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            tcp.bind((address, udp_socket.getsockname()[1]))
            tcp.listen(4)
            self.tcp.append(tcp)
            self.thread = threading.Thread(target=self.serve)
            self.thread.start()

    return Suite()


class Cases:
    """Port 42011: big.example (fragmented by Linux), hostile.example
    (injected hostile copies first), anything else answered normally."""

    def __init__(self, address, port, inject=None):
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        # Let Linux fragment the oversized reply instead of refusing it.
        self.socket.setsockopt(socket.IPPROTO_IP, 10, 0)  # IP_MTU_DISCOVER = IP_PMTUDISC_DONT
        self.socket.bind((address, port))
        self.inject = inject
        self.records, self.errors, self.injected = [], [], []
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def port(self):
        return self.socket.getsockname()[1]

    def serve(self):
        b = dns_base()
        while not self.stop.is_set():
            readable, _, _ = select.select([self.socket], [], [], 0.05)
            if not readable:
                continue
            try:
                query, source = self.socket.recvfrom(65535)
                name, _ = b.question(query)
                self.records.append({"name": name, "source": list(source), "id": int.from_bytes(query[:2], "big")})
                if name == "big.example":
                    records = [b.rr(b"\xc0\x0c", 1, bytes([192, 0, 2, i])) for i in range(120)]
                    reply = b.response(query, records)
                    _oracle_require(len(reply) > 1472)
                    self.socket.sendto(reply, source)
                    continue
                reply = b.answers(query)
                if name == "hostile.example" and self.inject is not None:
                    for counter, frame in hostile(reply, source[1]):
                        self.inject(frame)
                        self.injected.append({"counter": counter, "bytes": len(frame)})
                self.socket.sendto(reply, source)
            except BaseException as error:
                self.errors.append(repr(error))

    def close(self):
        self.stop.set()
        self.thread.join(timeout=3)
        self.socket.close()


def query(address, port, name, timeout=2.0):
    b = dns_base()
    packet = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b.wire(name) + b"\x00\x01\x00\x01"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(timeout)
        client.sendto(packet, (address, port))
        return client.recvfrom(65535)[0]


# ---------------------------------------------------------------- verdict

EXPECTED_LINES = [
    "NETSTACK DNS READY engine=absd-netstack address=198.51.100.2/24 peer=198.51.100.1 cases=6",
    "NETSTACK CLIENT DONE case=suite kind=1 status=0",
    "DNS TIMEOUT FENCED fresh-channel-required",
    "NETSTACK CLIENT DONE case=icmp kind=1 status=0",
    "ICMP DNS LOOKUP name=icmp.example result=Err(Transport(Icmp(DestinationUnreachable { code: 3 })))",
    "NETSTACK CLIENT DONE case=oversize kind=1 status=1",
    "DNS LOOKUP name=big.example result=Err(Timeout)",
    "DNS CLIENT ERROR lookup Timeout",
    "NETSTACK CLIENT DONE case=hostile kind=1 status=0",
    "DNS LOOKUP name=hostile.example result=Ok(",
    "NETSTACK CLIENT DONE case=partial kind=1 status=0 channel_live_at_exit=0",
    "NETSTACK CLIENT DONE case=after kind=1 status=0",
    "DNS LOOKUP name=a.example result=Ok(",
    "NETSTACK DNS SERVICE DONE cases=6 endpoints=0",
]
FORBIDDEN = ["NETSTACK DNS SERVICE ERROR", "panicked"]
# Engine counters the run must show, at least these values. Fragments: Linux
# splits big.example's reply in two, the client sends twice, the injector
# adds two. The control phase adds the echo, conflict and port-unreachable rows.
MINIMUM_COUNTERS = {
    "drop.ipv4_fragment": 4, "drop.udp_checksum": 1, "drop.ipv4_checksum": 1,
    "drop.ipv4_total_length": 1, "drop.ipv4_header_length": 1, "drop.ipv4_source_route": 1,
    "drop.udp_malformed": 1, "drop.udp_peer_mismatch": 2, "drop.ipv4_link_broadcast": 1,
    "drop.ipv4_destination": 1, "drop.arp_conflict": 1, "arp_defended": 1, "echo_replies": 4,
    "icmp_errors": 1, "icmp_feedback": 1, "delivered": 10, "arp_replies": 1,
}


def counters(output):
    rows = re.findall(r"NETSTACK COUNTERS final (.*)", output)
    _oracle_require(len(rows) == 1, lambda: "exactly one final counter row")
    values = {}
    for field in rows[0].split():
        key, _, value = field.partition("=")
        _oracle_require(re.fullmatch(r"0|[1-9][0-9]*", value), lambda: "canonical counter " + field)
        values[key] = int(value)
    return values


def verdict(output, controls):
    """Every reason the transcript fails; empty means PASS."""
    failures = [f"missing: {line}" for line in EXPECTED_LINES if line not in output]
    failures += [f"forbidden: {word}" for word in FORBIDDEN if word in output]
    # Only the oversize case's client fails, and only with a timeout.
    if output.count("DNS CLIENT ERROR") != 1:
        failures.append(f"client errors {output.count('DNS CLIENT ERROR')} != 1")
    if output.count("DNS LOOKUP name=") != 18:
        failures.append(f"lookup count {output.count('DNS LOOKUP name=')} != 18")
    try:
        values = counters(output)
    except AssertionError as error:
        return failures + [str(error)]
    for key, minimum in MINIMUM_COUNTERS.items():
        if values.get(key, 0) < minimum:
            failures.append(f"counter {key}={values.get(key, 0)} < {minimum}")
    for key in ("ping_before", "closed_port_refused", "conflict_injected", "ping_after"):
        if not controls.get(key):
            failures.append(f"control {key} failed: {controls.get(key)!r}")
    return failures


def synthetic_pass():
    """A transcript shaped like a passing run, for checking the checker."""
    lines = list(EXPECTED_LINES)
    lines += ["DNS LOOKUP name=x result=Ok(..)"] * (18 - sum(line.count("DNS LOOKUP name=") for line in lines))
    fields = " ".join(f"{key}={value}" for key, value in MINIMUM_COUNTERS.items())
    lines.append("NETSTACK COUNTERS final rx_frames=100 tx_frames=90 " + fields)
    controls = {"ping_before": True, "closed_port_refused": True, "conflict_injected": True, "ping_after": True}
    return "\n".join(lines) + "\n", controls


# ---------------------------------------------------------------- self-test

def self_test():
    results = {}
    # Frame builders: the good frame verifies; each hostile copy breaks
    # exactly the property its counter names.
    answer = b"\x12\x34\x81\x80" + b"\0" * 20
    good = udp_frame(answer, CASE_PORT, 7005)
    ip = good[14:]
    _oracle_require(checksum(ip[:20]) == 0)
    _oracle_require(checksum(ip[12:20] + struct.pack("!BBH", 0, 17, len(ip) - 20) + ip[20:]) == 0)
    seen = set()
    for counter, frame in hostile(answer, 7005):
        seen.add(counter)
        ip = frame[14:]
        header = (ip[0] & 15) * 4
        if counter == "udp_checksum":
            _oracle_require(checksum(ip[:20]) == 0 and checksum(ip[12:20] + struct.pack("!BBH", 0, 17, len(ip) - 20) + ip[20:]) != 0)
        elif counter == "ipv4_checksum":
            _oracle_require(checksum(ip[:20]) != 0)
        elif counter == "ipv4_total_length":
            _oracle_require(struct.unpack("!H", ip[2:4])[0] > len(ip) and checksum(ip[:20]) == 0)
        elif counter == "ipv4_fragment":
            _oracle_require(struct.unpack("!H", ip[6:8])[0] & 0x3FFF != 0 and checksum(ip[:20]) == 0)
        elif counter == "ipv4_header_length":
            _oracle_require(header < 20)
        elif counter == "ipv4_source_route":
            _oracle_require(header == 28 and ip[20] == 131 and checksum(ip[:28]) == 0)
        elif counter == "udp_malformed":
            _oracle_require(struct.unpack("!H", ip[24:26])[0] == len(ip) - 20 - 1)
        elif counter == "udp_peer_mismatch":
            _oracle_require(struct.unpack("!H", ip[20:22])[0] != CASE_PORT or ip[12:16] != HOST_IP)
        elif counter == "ipv4_link_broadcast":
            _oracle_require(frame[:6] == b"\xff" * 6 and ip[16:20] == GUEST_IP)
        elif counter == "ipv4_destination":
            _oracle_require(ip[16:20] != GUEST_IP and checksum(ip[:20]) == 0)
    _oracle_require(seen == {key[5:] for key in MINIMUM_COUNTERS if key.startswith("drop.")} - {"arp_conflict"},
                    lambda: sorted(seen))
    results["hostile_frames"] = sorted(seen)
    # The host loop runs these exact bytes through the production engine.
    _oracle_require(LAB_FRAMES.read_text() == lab_frames(), lambda: "regenerate " + str(LAB_FRAMES))
    results["lab_frames"] = str(LAB_FRAMES)
    # An ARP conflict frame claims the guest's address from another MAC.
    conflict = arp(1, bytes.fromhex("02000000dead"), GUEST_IP, b"\0" * 6, GUEST_IP)
    _oracle_require(parse_frame(conflict)[0] == "arp" and conflict[28:32] == GUEST_IP)
    # Linux fixtures over loopback, read by an ordinary UDP client.
    suite = suite_fixture("127.0.0.1", 0)
    cases = Cases("127.0.0.1", 0)
    try:
        port = suite.udp[0].getsockname()[1]
        reply = query("127.0.0.1", port, "a.example")
        _oracle_require(reply[-4:] == bytes([192, 0, 2, 9]))
        reply = query("127.0.0.1", port, "nx.example")
        _oracle_require(reply[3] & 15 == 3)
        big = query("127.0.0.1", cases.port(), "big.example")
        _oracle_require(len(big) > 1472, lambda: len(big))
        normal = query("127.0.0.1", cases.port(), "a.example")
        _oracle_require(normal[-4:] == bytes([192, 0, 2, 9]))
        results["fixtures"] = {"suite_port": port, "big_reply_bytes": len(big)}
        if shutil.which("dig"):
            text = subprocess.run(["dig", "@127.0.0.1", "-p", str(port), "a.example", "A", "+noedns",
                                   "+noadflag", "+time=1", "+tries=1"], capture_output=True, text=True, timeout=4).stdout
            _oracle_require("192.0.2.9" in text, lambda: text)
            results["dig"] = "192.0.2.9"
    finally:
        try:
            cases.close()
        finally:
            suite.close()
    _oracle_require(not cases.errors, lambda: cases.errors)
    # The verdict accepts a passing transcript and rejects each mutant.
    output, controls = synthetic_pass()
    _oracle_require(verdict(output, controls) == [], lambda: verdict(output, controls))
    mutants = {
        "missing line": output.replace("NETSTACK CLIENT DONE case=hostile kind=1 status=0", ""),
        "wrong status": output.replace("case=oversize kind=1 status=1", "case=oversize kind=1 status=0"),
        "low counter": output.replace("drop.ipv4_fragment=4", "drop.ipv4_fragment=3"),
        "error line": output + "NETSTACK DNS SERVICE ERROR deadline\n",
        "second client error": output + "DNS CLIENT ERROR lookup Malformed\n",
        "two counter rows": output + "NETSTACK COUNTERS final rx_frames=1\n",
        "extra lookup": output + "DNS LOOKUP name=y result=Ok(..)\n",
    }
    for name, text in mutants.items():
        _oracle_require(verdict(text, controls), lambda: "verdict accepted mutant: " + name)
    _oracle_require(verdict(output, dict(controls, ping_after=False)))
    results["verdict_mutants_rejected"] = sorted(mutants) + ["failed control"]
    return results


# ---------------------------------------------------------------- peer (inside the namespace)

def peer(work):
    raw = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    raw.bind((TAP, 0))
    lock = threading.Lock()

    def inject(frame):
        with lock:
            raw.send(frame)

    address = dotted(HOST_IP)
    suite = suite_fixture(address, SUITE_PORT)
    cases = Cases(address, CASE_PORT, inject=inject)
    controls = {}
    (work / "PEER-READY.json").write_text(json.dumps({"pid": os.getpid()}) + "\n")
    try:
        deadline = time.monotonic() + 300
        while not (work / "CONTROLS-GO").exists():
            _oracle_require(time.monotonic() < deadline, lambda: "no controls trigger")
            time.sleep(0.05)
        guest = dotted(GUEST_IP)
        ping = subprocess.run(["ping", "-n", "-c", "3", "-W", "2", guest], capture_output=True, text=True, timeout=15)
        controls["ping_before"] = ping.returncode == 0 and " 0% packet loss" in ping.stdout
        controls["ping_before_output"] = ping.stdout
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.settimeout(2)
            probe.connect((guest, 9))
            probe.send(b"closed port control")
            try:
                probe.recv(64)
                controls["closed_port_refused"] = False
            except ConnectionRefusedError:
                controls["closed_port_refused"] = True
            except socket.timeout:
                controls["closed_port_refused"] = "timeout"
        inject(arp(1, bytes.fromhex("02000000dead"), GUEST_IP, b"\0" * 6, GUEST_IP))
        controls["conflict_injected"] = True
        time.sleep(0.5)
        ping = subprocess.run(["ping", "-n", "-c", "1", "-W", "2", guest], capture_output=True, text=True, timeout=10)
        controls["ping_after"] = ping.returncode == 0
        (work / "CONTROLS.json").write_text(json.dumps(controls, indent=2) + "\n")
        while not (work / "PEER-STOP").exists():
            _oracle_require(time.monotonic() < deadline, lambda: "no stop trigger")
            time.sleep(0.05)
    finally:
        try:
            cases.close()
        finally:
            suite.close()
            raw.close()
        (work / "PEER-RESULT.json").write_text(json.dumps({
            "suite_queries": suite.records, "suite_errors": suite.errors, "suite_tcp_accepts": suite.tcp_accepts,
            "case_queries": cases.records, "case_errors": cases.errors, "injected": cases.injected,
            "controls": controls}, indent=2) + "\n")


# ---------------------------------------------------------------- guest run

def identity(path):
    path = Path(path)
    return {"path": str(path.resolve()), "bytes": path.stat().st_size,
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}


def plan(work, kernel, elf, namespace):
    netns = ["ip", "netns", "exec", namespace]
    mac = ":".join(f"{b:02x}" for b in GUEST_MAC)
    qemu = served_qemu([*netns, os.environ.get("ABSD_QEMU", "qemu-system-x86_64"), "-accel", "tcg,thread=single",
            "-cpu", "max,vendor=GenuineIntel,+rdrand", "-smp", "1", "-m", "256M",
            "-cdrom", str(work / "net-1.iso"), "-drive", f"file={work / 'net-1.img'},format=raw,if=ide,index=0",
            "-display", "none", "-serial", f"file:{work / 'netstack.serial.log'}", "-no-reboot", "-no-shutdown",
            "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
            "-device", f"e1000,netdev=n0,mac={mac}",
            "-netdev", f"tap,id=n0,ifname={TAP},script=no,downscript=no,vnet_hdr=off",
            "-object", f"filter-dump,id=cap0,netdev=n0,file={work / 'netstack.pcap'}"])
    return {
        "namespace": [["ip", "netns", "add", namespace],
                      ["ip", "-n", namespace, "link", "set", "lo", "up"],
                      ["ip", "-n", namespace, "tuntap", "add", "dev", TAP, "mode", "tap"],
                      ["ip", "-n", namespace, "link", "set", TAP, "address", ":".join(f"{b:02x}" for b in HOST_MAC)],
                      ["ip", "-n", namespace, "link", "set", TAP, "mtu", "1500"],
                      ["ip", "-n", namespace, "addr", "add", dotted(HOST_IP) + "/24", "dev", TAP],
                      ["ip", "-n", namespace, "link", "set", TAP, "up"]],
        "peer": [*netns, sys.executable, "-I", str(Path(__file__).resolve()), "--peer", str(work)],
        "iso": {"kernel_source": str(kernel), "external_user_elf": str(elf), "step": 1, "options": "net"},
        "qemu": qemu,
        "expected_lines": EXPECTED_LINES,
        "minimum_counters": MINIMUM_COUNTERS,
        "retirement": "terminate exact peer/QEMU pids; delete the exact namespace; keep logs, pcap, ISO",
    }


def checked(command, timeout=10):
    return subprocess.run(command, check=True, capture_output=True, text=True, timeout=timeout)


def guest(args, work):
    if os.geteuid() != 0:
        raise PermissionError("a fresh network namespace needs root in the disposable lab VM")
    n = module("net_matrix", "net-matrix.py")
    namespace = "absd156-" + uuid.uuid4().hex[:12]
    launch = plan(work, args.kernel, args.elf, namespace)
    qemu = fixture = None
    created = False
    logs = []
    errors = []
    try:
        iso, image = n.build_iso(str(args.kernel), str(args.elf), str(work), 1)
        _oracle_require(Path(iso) == work / "net-1.iso" and Path(image) == work / "net-1.img")
        for command in launch["namespace"]:
            checked(command)
            created = True
        offload = subprocess.run(["ip", "netns", "exec", namespace, "ethtool", "-k", TAP],
                                 capture_output=True, text=True, timeout=5)
        (work / "TAP-OFFLOAD.txt").write_text(offload.stdout + offload.stderr)
        peer_log = (work / "peer.log").open("wb")
        logs.append(peer_log)
        fixture = subprocess.Popen(launch["peer"], stdout=peer_log, stderr=subprocess.STDOUT)
        deadline = time.monotonic() + 10
        while not (work / "PEER-READY.json").exists():
            _oracle_require(fixture.poll() is None, lambda: "Linux fixture exited before ready")
            _oracle_require(time.monotonic() < deadline, lambda: "Linux fixture readiness")
            time.sleep(0.05)
        qemu_log = (work / "qemu.log").open("wb")
        logs.append(qemu_log)
        qemu = subprocess.Popen(served_qemu(launch["qemu"]), stdout=qemu_log, stderr=subprocess.STDOUT)
        (work / "LAUNCH.json").write_text(json.dumps(dict(launch, qemu_pid=qemu.pid, peer_pid=fixture.pid,
            probe=identity(args.elf), runner=identity(__file__)), indent=2) + "\n")
        serial = str(work / "netstack.serial.log")
        n.wait_output(serial, rb"NETSTACK DNS READY", qemu, timeout=180)
        (work / "CONTROLS-GO").touch()
        deadline = time.monotonic() + args.timeout
        while qemu.poll() is None:
            _oracle_require(time.monotonic() < deadline, lambda: "guest absolute deadline")
            _oracle_require(fixture.poll() is None, lambda: "Linux fixture ended during the run")
            for path, bound in ((work / "netstack.pcap", MAX_PCAP), (Path(serial), MAX_SERIAL)):
                _oracle_require(not path.exists() or path.stat().st_size <= bound, lambda: f"{path} bound")
            time.sleep(0.05)
        _, nic = n.finish_boot(qemu, serial, rb"NETSTACK DNS SERVICE DONE cases=6 endpoints=0")
        (work / "PEER-STOP").touch()
        _oracle_require(fixture.wait(timeout=5) == 0, lambda: "Linux fixture failed")
        observed = json.loads((work / "PEER-RESULT.json").read_text())
        _oracle_require(not observed["suite_errors"] and not observed["case_errors"], lambda: observed)
        _oracle_require(observed["suite_tcp_accepts"] == 0, lambda: "native client used TCP")
        _oracle_require(len(observed["injected"]) == len(hostile(b"x" * 12, 1)))
        output = n.stdout_of(serial).decode("utf-8")
        failures = verdict(output, observed["controls"])
        frames = read_pcap(work / "netstack.pcap")
        guest_frames = [parse_frame(frame) for frame in frames if frame[6:12] == GUEST_MAC]
        unreachable = sum(1 for kind, detail in guest_frames if kind == "icmp" and detail == (3, 3))
        replies = sum(1 for kind, detail in guest_frames if kind == "icmp" and detail == (0, 0))
        announcements = sum(1 for kind, detail in guest_frames if kind == "arp" and detail[2] == GUEST_IP == detail[3])
        if unreachable < 1 or replies < 4 or announcements < 1:
            failures.append(f"capture: port_unreachable={unreachable} echo_replies={replies} announcements={announcements}")
        result = {"case": "native-engine-Linux-direct-DNS", "disposition": "FAIL" if failures else "PASS",
                  "failures": failures, "nic": nic, "counters": counters(output), "peer": observed,
                  "capture": {"frames": len(frames), "guest_frames": len(guest_frames),
                              "guest_port_unreachable": unreachable, "guest_echo_replies": replies,
                              "guest_conflict_announcements": announcements, **identity(work / "netstack.pcap")}}
        _oracle_require(not failures, lambda: failures)
        return result
    finally:
        for process, label in ((qemu, "qemu"), (fixture, "peer")):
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
    parser.add_argument("--write-lab-frames", action="store_true", help="regenerate " + str(LAB_FRAMES))
    parser.add_argument("--kernel", type=Path, help="kernel source directory (durable-iso target)")
    parser.add_argument("--elf", type=Path, help="netstack-dns-service-probe.elf")
    parser.add_argument("--timeout", type=int, default=150)
    args = parser.parse_args()
    if args.write_lab_frames:
        LAB_FRAMES.write_text(lab_frames())
        return
    if args.self_test:
        print(json.dumps(self_test(), indent=2))
        print("NETSTACK DNS MATRIX SELF-TEST PASS")
        return
    if args.work is None:
        parser.error("WORK is required")
    if args.peer:
        peer(args.work.resolve())
        return
    work = args.work.resolve()
    if not args.dry_run and socket.gethostname().split(".")[0] == "crow":
        raise SystemExit("refused: QEMU never runs on crow")
    work.mkdir(mode=0o700, parents=True, exist_ok=False)
    if args.dry_run:
        tested = self_test()
        launch = plan(work, args.kernel or Path("KERNEL-SOURCE"), args.elf or Path("PROBE-ELF"),
                      "absd156-" + "0" * 12)
        (work / "PLAN.json").write_text(json.dumps({"self_test": tested, "launch": launch,
            "unrun_cases": UNRUN}, indent=2) + "\n")
        print("NETSTACK DNS MATRIX DRY-RUN PASS plan=" + str(work / "PLAN.json"))
        return
    if not args.kernel or not args.elf or not args.elf.is_file():
        parser.error("a guest run needs --kernel DIR and an existing --elf")
    if not 30 <= args.timeout <= 300:
        parser.error("timeout must be 30..300 seconds")

    def stop(_signum, _frame):
        raise KeyboardInterrupt("runner terminated")

    signal.signal(signal.SIGTERM, stop)
    results = []
    try:
        results.append({"case": "self-test", "result": self_test()})
        results.append(guest(args, work))
    except BaseException as error:
        (work / "RESULT.json").write_text(json.dumps({"schema": "absd-netstack-dns-wire/1", "disposition": "FAIL",
            "results": results, "error": repr(error), "unrun_cases": UNRUN}, indent=2) + "\n")
        raise
    (work / "RESULT.json").write_text(json.dumps({"schema": "absd-netstack-dns-wire/1", "disposition": "PASS",
        "results": results, "unrun_cases": UNRUN}, indent=2) + "\n")
    print("NETSTACK DNS WIRE LOOP PASS")


if __name__ == "__main__":
    main()
