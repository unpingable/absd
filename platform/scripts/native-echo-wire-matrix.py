#!/usr/bin/env python3
"""Native IPv4 Echo wire refusals and a fresh Linux-kernel calibration.

The opt-in owner-path fixture is separate from the child/pipe boundary proof.
All selected Ethernet bytes must match actual native receive records as well
as the full capture. The peer sends nine negatives; Linux answers the positive.
"""

import os as _oracle_os
import sys as _oracle_sys

if not __debug__ or (not _oracle_sys.flags.ignore_environment and _oracle_os.environ.get("PYTHONOPTIMIZE")):
    raise SystemExit("native-echo-wire-matrix: optimized Python is refused")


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
import shutil
import signal
import struct
import subprocess
import sys
import time
import uuid


SCRIPTS = Path(__file__).resolve().parent


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


base = module("echo_wire_base", SCRIPTS / "native-echo-matrix.py")
peer = module("echo_wire_peer", SCRIPTS / "native-echo-wire-peer.py")
from served_ram import served_qemu
UNRUN = ["wire replay or authenticated identity", "packet queue exhaustion or connected-data interruption",
         "absent peer, native expiry, boot-clock rewind or link/device failure",
         "full ICMP conformance, live SSH coexistence, full memory/DMA restoration or physical timing"]
LIMITS = ("Finite native owner-path wire cases only; no new child/IPC proof. Echo is unauthenticated, "
          "and matching wire bytes do not establish generation provenance. Observed boot clocks "
          "are distinct from capture clocks. No full memory, hardware transfer or physical RTT claim.")


def number(row, name):
    _oracle_require((re.fullmatch(r"0|[1-9][0-9]*", row[name])), lambda: ("canonical integer: " + name))
    value = int(row[name])
    _oracle_require((value < 2 ** 64), lambda: ("u64 bound: " + name))
    return value


def parsed_line(line):
    match = re.fullmatch(r"ECHO WIRE ([A-Z]+) (.*)", line)
    _oracle_require((match), lambda: ("unexpected native output row"))
    values = {}
    for part in match[2].split(" "):
        _oracle_require((part.count("=") == 1), lambda: ("native key/value layout"))
        key, value = part.split("=")
        _oracle_require((key and value and key not in values), lambda: ("duplicate or empty native field"))
        values[key] = value
    _oracle_require((values.get("v") == "1"), lambda: ("native wire schema version"))
    return match[1], values


def native_output(raw, exit_status):
    _oracle_require((exit_status == 3), lambda: ("natural QEMU debug-exit"))
    for marker in (b"\nNETWORK LINK OK ", b"DURABLE status=0 frames=0 processes=0 cells=0 pipes=0 ",
                   b"\nDURABLE WORKLOAD OK\n", b"\nABSD BOOT OK\n"):
        _oracle_require((marker in raw), lambda: ("missing native terminal marker"))
    for bad in (b"PANIC", b"KERNEL FAULT", b"init: FAILED", b"NIC DISABLED"):
        _oracle_require((bad not in raw), lambda: ("failed native execution"))
    output = bytearray()
    chunks = list(base.CHUNK.finditer(raw))
    _oracle_require((len(chunks) == raw.count(b"EXTERNAL OUTPUT CHUNK")), lambda: ("malformed native chunk"))
    for chunk in chunks:
        _oracle_require((int(chunk[1], 16) == len(output)), lambda: ("native chunk offset/order"))
        output.extend(bytes.fromhex(chunk[2].decode()))
        _oracle_require((len(output) <= 65536), lambda: ("decoded output bound"))
    digest = 0x811c9dc5
    for value in output:
        digest = ((digest ^ value) * 0x1000193) & 0xffffffff
    ends = re.findall(rb"(?m)^EXTERNAL OUTPUT END bytes=(\d+) digest=([0-9a-f]{8})\n", raw)
    _oracle_require((len(ends) == raw.count(b"EXTERNAL OUTPUT END ") == 1), lambda: ("one native END"))
    _oracle_require((ends[0] == (str(len(output)).encode(), f"{digest:08x}".encode())), lambda: ("complete native bytes/FNV"))
    _oracle_require((output.endswith(b"\n")), lambda: ("complete last native row"))
    records = [parsed_line(line) for line in output.decode("ascii").splitlines()]
    _oracle_require((records and records[0][0] == "BEGIN" and records[-1][0] == "DONE"), lambda: ("native record endpoints"))
    unique = {}
    frames, cases = [], []
    phase, last, ordinals = "negative", 0, {"tx": 0, "rx": 0}
    expected_keys = {
        "BEGIN": {"v", "start_ms", "until_ms", "negative_until_ms", "cases"},
        "FRAME": {"v", "direction", "ordinal", "phase", "at_ms", "bytes", "hex"},
        "CASE": {"v", "index", "case", "receive_ordinal", "at_ms", "code", "observations", "sockets", "requests"},
        "RETIRED": {"v", "at_ms", "stale_code", "sockets", "requests"},
        "POSITIVE": {"v", "start_ms", "until_ms", "fresh", "sockets"},
        "OBSERVED": {"v", "at_ms", "identifier", "sequence", "instance", "epoch", "nonce", "boot_rtt_ms", "auth", "requests", "sockets"},
        "DONE": {"v", "at_ms", "sockets", "negative_cases", "observations"},
    }
    for tag, row in records:
        _oracle_require((tag in expected_keys and set(row) == expected_keys[tag]), lambda: ("exact native field set: " + tag))
        at = number(row, "start_ms" if tag in ("BEGIN", "POSITIVE") else "at_ms")
        _oracle_require((at >= last), lambda: ("monotone native observations"))
        last = at
        if tag == "FRAME":
            direction = row["direction"]
            _oracle_require((direction in ordinals and row["phase"] == phase), lambda: ("native frame phase/direction"))
            _oracle_require(("RETIRED" not in unique or phase == "positive"), lambda: ("no negative frame after retirement"))
            ordinals[direction] += 1
            _oracle_require((number(row, "ordinal") == ordinals[direction]), lambda: ("native per-direction ordinal"))
            _oracle_require((ordinals[direction] <= (32 if direction == "rx" else 16)), lambda: ("native frame bound"))
            frame = bytes.fromhex(row["hex"])
            _oracle_require((row["hex"] == frame.hex() and len(frame) == number(row, "bytes") and 14 <= len(frame) <= 1514))
            frames.append(row)
        elif tag == "CASE":
            index = len(cases)
            _oracle_require((index < 9 and number(row, "index") == index and row["case"] == peer.CASES[index]), lambda: ("ordered native cases"))
            _oracle_require((phase == "negative" and "RETIRED" not in unique), lambda: ("negative before retirement"))
            _oracle_require(((row["code"], row["observations"], row["sockets"], row["requests"]) == ("5", "0", "1", "1")), lambda: ("actual Again/no observation"))
            witness = [f for f in frames if f["direction"] == "rx" and f["ordinal"] == row["receive_ordinal"]]
            _oracle_require((len(witness) == 1 and witness[0]["phase"] == "negative"), lambda: ("case actual ingress witness"))
            _oracle_require((number(witness[0], "at_ms") <= at), lambda: ("ingress before case result"))
            if cases:
                _oracle_require((number(row, "receive_ordinal") > number(cases[-1], "receive_ordinal")), lambda: ("distinct ordered case receives"))
            cases.append(row)
        else:
            _oracle_require((tag not in unique), lambda: ("duplicate native terminal/header row"))
            if tag == "RETIRED":
                _oracle_require((len(cases) == 9 and (row["stale_code"], row["sockets"], row["requests"]) == ("4", "0", "1")), lambda: ("negative authority retired"))
            elif tag == "POSITIVE":
                _oracle_require(("RETIRED" in unique and row["fresh"] == "1" and row["sockets"] == "1"), lambda: ("fresh positive authority"))
                phase = "positive"
            elif tag == "OBSERVED":
                _oracle_require((phase == "positive" and row["auth"] == "none" and row["requests"] == "1" and row["sockets"] == "0"), lambda: ("one positive observation"))
            elif tag == "DONE":
                _oracle_require(("OBSERVED" in unique and (row["sockets"], row["negative_cases"], row["observations"]) == ("0", "9", "1")), lambda: ("native final counts"))
            unique[tag] = row
    _oracle_require((set(unique) == {"BEGIN", "RETIRED", "POSITIVE", "OBSERVED", "DONE"} and len(cases) == 9))
    begin, retired, positive, observed, done = (unique[k] for k in ("BEGIN", "RETIRED", "POSITIVE", "OBSERVED", "DONE"))
    start, until, negative_until = (number(begin, k) for k in ("start_ms", "until_ms", "negative_until_ms"))
    _oracle_require((begin["cases"] == "9" and until - start == 20000 and negative_until - start == 8000), lambda: ("original whole/negative bounds"))
    pstart, puntil = number(positive, "start_ms"), number(positive, "until_ms")
    _oracle_require((start <= number(retired, "at_ms") < negative_until and pstart >= number(retired, "at_ms")))
    _oracle_require((puntil - pstart == 8000 and puntil <= until), lambda: ("original positive bounds"))
    for frame in frames:
        _oracle_require((number(frame, "at_ms") < (negative_until if frame["phase"] == "negative" else puntil)), lambda: ("actual frame within original grant"))
    _oracle_require((pstart <= number(observed, "at_ms") <= number(done, "at_ms") < min(puntil, until)))
    _oracle_require((0 <= number(observed, "boot_rtt_ms") < 8000))
    _oracle_require((number(observed, "boot_rtt_ms") <= number(observed, "at_ms") - pstart), lambda: ("local RTT fits positive history"))
    for key in ("identifier", "sequence", "instance", "epoch"):
        _oracle_require((number(observed, key) > 0))
    _oracle_require((number(observed, "identifier") <= 65535 and number(observed, "sequence") <= 65535))
    _oracle_require((re.fullmatch(r"[0-9a-f]{16}", observed["nonce"]) and int(observed["nonce"], 16) != 0))
    _oracle_require((raw.count(b"USER EXIT pid=2 status=0\n") == raw.count(b"DURABLE WORKER OUTCOME generation=1 pid=2 status=0\n") == 1))
    _oracle_require((raw.count(b"SPAWN OK pid=2 parent=1 program=external-workload\n") == 1))
    _oracle_require((re.findall(rb"(?m)^DURABLE WORKER GENERATION (.*)\n", raw) == [b"generation=1 pid=2"]))
    _oracle_require((raw.count(b"EXTERNAL OUTPUT BEGIN encoding=hex\n") == 1))
    _oracle_require((not re.search(rb"(?m)^SPAWN OK pid=\d+ parent=2 ", raw)), lambda: ("owner-only fixture has no child"))
    stats = re.findall(rb"(?m)^NIC STATS (.*)\n", raw)
    _oracle_require((len(stats) == 1))
    counters = peer.fields(stats[0].decode())
    _oracle_require((set(counters) == {"rx_frames", "rx_refused", "rx_missed", "tx_frames", "tx_refused", "tx_errors", "flags"}))
    _oracle_require((all(counters[k] == "0" for k in ("rx_refused", "rx_missed", "tx_refused", "tx_errors")) and counters["flags"] == "1"))
    _oracle_require((number(counters, "rx_frames") == ordinals["rx"] and number(counters, "tx_frames") == ordinals["tx"]), lambda: ("raw/native NIC census"))
    return {"output": output.decode(), "records": len(records), "frames": frames, "cases": cases,
            "begin": begin, "retired": retired, "positive": positive, "observed": observed,
            "done": done, "NIC_counters": counters, "output_bytes": len(output), "FNV32": f"{digest:08x}"}


def inspect_frames(rows, native, *, native_arp=False):
    outgoing, incoming, arp, census = [], [], [], []
    by_direction = {"tx": [], "rx": []}
    for index, timestamp, frame in rows:
        _oracle_require((frame[6:12] in (peer.GUEST_MAC, peer.PEER_MAC)), lambda: ("capture Ethernet source"))
        direction = "tx" if frame[6:12] == peer.GUEST_MAC else "rx"
        by_direction[direction].append(frame)
        census.append({"index": index, "timestamp": timestamp, "direction": direction,
                       "bytes": len(frame), "sha256": hashlib.sha256(frame).hexdigest()})
        if frame[12:14] == b"\x08\x06":
            _oracle_require((len(frame) in (42, 60) and not any(frame[42:])), lambda: ("ARP length/padding"))
            _oracle_require((frame[14:20] == bytes((0, 1, 8, 0, 6, 4)) and frame[22:28] == frame[6:12]))
            out = direction == "tx"
            _oracle_require(((frame[28:32], frame[38:42]) == ((peer.GUEST_IP, peer.PEER_IP) if out else (peer.PEER_IP, peer.GUEST_IP))))
            op = int.from_bytes(frame[20:22], "big")
            destination = peer.PEER_MAC if out else peer.GUEST_MAC
            if op == 1:
                if out:
                    _oracle_require((frame[:6] == bytes([255])*6 and frame[32:38] == (bytes(6) if native_arp else bytes([255])*6)), lambda: ("accepted directional guest ARP"))
                else:
                    _oracle_require((frame[:6] in (destination, b"\xff" * 6) and frame[32:38] == bytes(6)))
            else:
                _oracle_require((op == 2 and frame[:6] == frame[32:38] == destination))
            arp.append({"index": index, "direction": direction, "operation": op})
        else:
            _oracle_require((frame[12:14] == b"\x08\x00" and len(frame) == 74 and frame[14] == 0x45))
            _oracle_require((frame[:6] == (peer.PEER_MAC if direction == "tx" else peer.GUEST_MAC)))
            _oracle_require((frame[16:18] == b"\x00\x3c" and peer.checksum(frame[14:34]) == 0))
            _oracle_require((int.from_bytes(frame[20:22], "big") & 0x3fff == 0 and frame[22] > 0 and frame[23] == 1))
            (outgoing if direction == "tx" else incoming).append((index, frame))
    _oracle_require((len(outgoing) == 2 and len(incoming) == 10), lambda: ("exact two requests, nine negatives and one positive reply"))
    negative, positive = outgoing[0][1], outgoing[1][1]
    nbody, pbody = peer.checked_request(negative), peer.checked_request(positive)
    _oracle_require((nbody[16:24] == pbody[16:24] and nbody[24:32] != pbody[24:32]), lambda: ("same owner and distinct grant epoch"))
    _oracle_require((outgoing[0][0] < incoming[0][0] and incoming[8][0] < outgoing[1][0] < incoming[9][0]), lambda: ("wire phase order"))
    for i, case in enumerate(peer.CASES):
        expected = peer.negative_reply(negative, case)
        _oracle_require((incoming[i][1] == expected), lambda: ("exact independently reconstructed case: " + case))
        ordinal = native["cases"][i]["receive_ordinal"]
        actual = next(f for f in native["frames"] if f["direction"] == "rx" and f["ordinal"] == ordinal)
        _oracle_require((actual["hex"] == expected.hex()), lambda: ("selected case actually reached native ingress"))
    reply = incoming[9][1]
    _oracle_require((reply[26:34] == peer.PEER_IP + peer.GUEST_IP and reply[34:36] == b"\0\0" and peer.checksum(reply[34:]) == 0))
    _oracle_require((reply[38:] == positive[38:]), lambda: ("genuine positive reflected fields/body"))
    observed = native["observed"]
    for key, a, b in (("identifier", 4, 6), ("sequence", 6, 8), ("instance", 16, 24), ("epoch", 24, 32)):
        _oracle_require((int(observed[key]) == int.from_bytes(pbody[a:b], "big")), lambda: ("positive native/wire correlation: " + key))
    _oracle_require((observed["nonce"] == pbody[32:40].hex()))
    for direction in ("tx", "rx"):
        actual = [bytes.fromhex(f["hex"]) for f in native["frames"] if f["direction"] == direction]
        captured = by_direction[direction]
        _oracle_require((len(actual) == len(captured)), lambda: ("full capture/native per-direction frame census"))
        for submitted, wire in zip(actual, captured):
            if submitted == wire:
                continue
            # The Link submits an unpadded ARP frame; the NIC/capture may
            # expose Ethernet's 60-byte minimum (excluding FCS). This exact
            # relation is limited to TX ARP. Never strip arbitrary suffixes,
            # alter RX bytes, or relax the selected 74-byte ICMP cases.
            _oracle_require((direction == "tx" and len(submitted) == 42 and len(wire) == 60
                    and submitted[12:14] == b"\x08\x06"
                    and wire == submitted + bytes(18)), lambda: ("full capture/native per-direction byte correspondence"))
    _oracle_require((any(a["direction"] == "tx" and a["operation"] == 1 and any(b["direction"] == "rx" and b["operation"] == 2 and a["index"] < b["index"] < outgoing[0][0] for b in arp) for a in arp)), lambda: ("Linux ARP calibration"))
    return {"census": census, "ARP": arp, "negative_request": peer.identity(negative),
            "positive_request": peer.identity(positive), "positive_reply": peer.identity(reply)}


def inspect_peer(report, native, frames, namespace_inode, actor_pid):
    _oracle_require((report["schema"] == "absd-echo-wire-peer/1" and report["disposition"] == "PASS"))
    _oracle_require((report["network_namespace_inode"] == namespace_inode and report["pid"] == actor_pid))
    _oracle_require((report["initial_echo_ignore_all"] == "1" and report["final_echo_ignore_all"] == "0" and report["enable_before_case"] == 8))
    _oracle_require((len(report["cases"]) == 9))
    negative = next(frame for _, _, frame in frames if len(frame) == 74 and frame[6:12] == peer.GUEST_MAC)
    _oracle_require((report["negative_request"] == peer.identity(negative)))
    previous_ack = 0
    for i, row in enumerate(report["cases"]):
        _oracle_require((row["index"] == i and row["case"] == peer.CASES[i] and row["frame"] == peer.identity(peer.negative_reply(negative, peer.CASES[i]))))
        _oracle_require((row["native_acknowledgement"] == native["cases"][i]))
        _oracle_require((previous_ack <= row["send_monotonic_ns"] <= row["ack_read_monotonic_ns"]), lambda: ("independent peer sequential effects"))
        previous_ack = row["ack_read_monotonic_ns"]


identity, read_bound, write = base.identity, base.read_bound, base.write
group_live = base.group_live
MAX_ELF, MAX_CAPTURE, MAX_LOG = base.MAX_ELF, base.MAX_CAPTURE, base.MAX_LOG
HOST_MAC, GUEST_MAC = base.HOST_MAC, base.GUEST_MAC


def run(args, work):
    _oracle_require((os.geteuid() == 0), lambda: ("requires root inside the owned disposable VM"))
    deadline = time.monotonic() + args.timeout
    namespace, tap = "absdecho-" + uuid.uuid4().hex, "echo-tap0"
    processes, logs, errors, bounds = {}, [], [], {}
    creation_attempted, created, namespace_absent = False, False, False
    process_env = {key: value for key, value in os.environ.items()
                   if key not in ("LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES", "NOTIFY_SOCKET")}

    def check_bounds():
        for path, bound in bounds.items():
            _oracle_require((not path.exists() or path.stat().st_size <= bound), lambda: (f"output byte bound: {path.name}"))

    def left(maximum):
        check_bounds()
        remaining = deadline - time.monotonic()
        _oracle_require((remaining > 0), lambda: ("outer wall deadline"))
        return min(maximum, remaining)

    def checked(argv):
        result = subprocess.run(argv, check=True, text=True, capture_output=True,
                                timeout=left(5), env=process_env)
        _oracle_require((len(result.stdout) + len(result.stderr) <= 65536), lambda: ("control command output bound"))
        return result

    def start(name, argv, env=None):
        path = work / (name + ".log")
        bounds[path] = MAX_LOG
        log = path.open("xb")
        logs.append(log)
        processes[name] = subprocess.Popen(argv, stdout=log, stderr=subprocess.STDOUT,
                                           start_new_session=True, env=process_env if env is None else env)
        return processes[name]

    try:
        input_paths = [("kernel", args.kernel_elf), ("parent", args.elf)]
        buffers = {name: read_bound(path, MAX_ELF) for name, path in input_paths}
        _oracle_require((all(data.startswith(b"\x7fELF") and len(data) >= 64 for data in buffers.values())), lambda: ("ELF magic/size"))
        _oracle_require((buffers["kernel"].count(buffers["parent"]) == 1), lambda: ("exact unique owner ELF in kernel"))
        inputs = {name: identity(path, buffers[name]) for name, path in input_paths}
        tree = work / "iso-tree/boot/grub"
        tree.mkdir(parents=True)
        (tree.parent / "absd-kernel").write_bytes(buffers["kernel"])
        boot_config = b'insmod all_video\nset timeout=0\nmenuentry "ABSD Echo" {\n multiboot2 /boot/absd-kernel durable=1 net nvme-write=absd\n boot\n}\n'
        (tree / "grub.cfg").write_bytes(boot_config)
        iso, disk = work / "native-echo.iso", work / "native-echo.img"
        bounds[iso], bounds[disk] = 128 * 1024 * 1024, 2 * 1024 * 1024
        temporary = work / "iso-tmp"
        temporary.mkdir()
        builder = start("iso-build", ["grub-mkrescue", "-o", str(iso), str(tree.parent.parent)],
                        env=dict(process_env, TMPDIR=str(temporary)))
        build_deadline = time.monotonic() + left(60)
        while builder.poll() is None:
            left(60)
            _oracle_require((time.monotonic() < build_deadline), lambda: ("ISO construction deadline"))
            time.sleep(0.05)
        _oracle_require((builder.returncode == 0), lambda: ("ISO construction failed"))
        check_bounds()
        with disk.open("xb") as output:
            output.truncate(2 * 1024 * 1024)
        _oracle_require((not any(line.split()[0] == namespace for line in checked(["ip", "netns", "list"]).stdout.splitlines())))
        creation_attempted = True
        checked(["ip", "netns", "add", namespace])
        created = True
        for key in ("net.ipv6.conf.all.disable_ipv6=1", "net.ipv6.conf.default.disable_ipv6=1",
                    "net.ipv4.icmp_echo_ignore_all=1"):
            checked(["ip", "netns", "exec", namespace, "sysctl", "-qw", key])
        for command in (["link", "set", "lo", "up"], ["tuntap", "add", "dev", tap, "mode", "tap"],
                        ["link", "set", tap, "address", HOST_MAC.hex(":")],
                        ["addr", "add", "192.0.2.1/24", "dev", tap], ["link", "set", tap, "up"]):
            checked(["ip", "-n", namespace, *command])
        address = json.loads(checked(["ip", "-n", namespace, "-j", "address", "show", "dev", tap]).stdout)
        _oracle_require((len(address) == 1 and "UP" in address[0]["flags"] and address[0]["address"] == HOST_MAC.hex(":")), lambda: ("exact owned TAP"))
        assigned = address[0]["addr_info"]
        _oracle_require((len(assigned) == 1 and assigned[0]["family"] == "inet" and assigned[0]["local"] == "192.0.2.1" and assigned[0]["prefixlen"] == 24), lambda: ("exact IPv4-only peer address"))
        routes = json.loads(checked(["ip", "-n", namespace, "-j", "-4", "route", "show"]).stdout)
        _oracle_require((len(routes) == 1 and routes[0]["dst"] == "192.0.2.0/24" and routes[0]["dev"] == tap and routes[0]["scope"] == "link"), lambda: ("only namespace connected route"))
        sysctls = {}
        for key, expected in (("net.ipv4.icmp_echo_ignore_all", "1"), ("net.ipv6.conf.all.disable_ipv6", "1"),
                              ("net.ipv6.conf.default.disable_ipv6", "1")):
            value = checked(["ip", "netns", "exec", namespace, "sysctl", "-n", key]).stdout.strip()
            _oracle_require((value == expected), lambda: ("namespace peer setting " + key))
            sysctls[key] = value
        peer = {"scope": "LINUX_KERNEL_ARP_AND_FRESH_POSITIVE_ECHO; nine exact negative frames from disclosed actor; initial Echo suppressed",
                "kernel": list(os.uname()), "namespace": namespace,
                "network_namespace_inode": os.stat("/run/netns/" + namespace).st_ino,
                "address": address, "routes": routes, "sysctls": sysctls}
        write(work / "LINUX-PEER.json", peer)
        serial, capture = work / "native-echo.serial.log", work / "native-echo.pcap"
        bounds[serial], bounds[capture] = MAX_LOG, MAX_CAPTURE
        qemu_binary = shutil.which(os.environ.get("ABSD_QEMU", "qemu-system-x86_64"))
        _oracle_require((qemu_binary), lambda: ("QEMU unavailable"))
        command = served_qemu(["ip", "netns", "exec", namespace, str(Path(qemu_binary).resolve()),
                   "-accel", "tcg,thread=single", "-cpu", "max,vendor=GenuineIntel,+rdrand", "-smp", "1", "-m", "256M",
                   "-cdrom", str(iso), "-drive", f"file={disk},format=raw,if=ide,index=0", "-display", "none",
                   "-serial", f"file:{serial}", "-no-reboot", "-no-shutdown", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
                   "-device", f"e1000,netdev=n0,mac={GUEST_MAC.hex(':')}", "-netdev", f"tap,id=n0,ifname={tap},script=no,downscript=no,vnet_hdr=off",
                   "-object", f"filter-dump,id=cap0,netdev=n0,file={capture}"])
        iso_identity = identity(iso, read_bound(iso, bounds[iso]))
        peer_result = work / "NEGATIVE-PEER.json"
        peer_ready = peer_result.with_suffix(".ready.json")
        bounds[peer_result], bounds[peer_ready] = 65536, 4096
        actor = start("negative-peer", ["ip", "netns", "exec", namespace, sys.executable, "-I", "-B",
            str(SCRIPTS / "native-echo-wire-peer.py"), "--tap", tap, "--serial", str(serial),
            "--output", str(peer_result), "--timeout", str(min(90, int(left(90))))])
        ready_until = time.monotonic() + left(5)
        while not peer_ready.exists():
            _oracle_require((actor.poll() is None and time.monotonic() < ready_until), lambda: ("negative peer ready deadline"))
            left(5)
            time.sleep(0.005)
        ready = json.loads(read_bound(peer_ready, 4096))
        _oracle_require((ready["pid"] == actor.pid and ready["tap"] == tap and ready["echo_ignore_all"] == "1"))
        _oracle_require((ready["network_namespace_inode"] == peer["network_namespace_inode"]), lambda: ("peer exact namespace"))
        qemu = start("qemu", command)
        launch_schema = "absd-native-echo-wire-launch/1"
        write(work / "LAUNCH.json", {"schema": launch_schema, "namespace": namespace, "negative_peer_pid_and_pgid": actor.pid,
              "negative_peer_source": identity(SCRIPTS / "native-echo-wire-peer.py", read_bound(SCRIPTS / "native-echo-wire-peer.py", MAX_LOG)),
              "tap": tap, "qemu_pid_and_pgid": qemu.pid, "iso_builder_pid_and_pgid": builder.pid,
              "QEMU_command": command, "inputs": inputs, "ISO": iso_identity,
              "runner": identity(__file__, read_bound(__file__, MAX_LOG)), "Linux_peer": peer,
              "execution_host": list(os.uname()), "runner_pid": os.getpid(), "runner_uid": os.geteuid(),
              "environment_omitted": ["LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES", "NOTIFY_SOCKET"],
              "outer_timeout_seconds": args.timeout, "source_to_ELF_limit": "Exact input bytes and embedding only; compiler/source receipts are separately required."})
        while qemu.poll() is None:
            _oracle_require((actor.poll() in (None, 0)), lambda: ("negative peer failed"))
            left(args.timeout)
            time.sleep(0.05)
        left(args.timeout)
        raw_serial = read_bound(serial, MAX_LOG)
        actor.wait(timeout=left(3))
        _oracle_require((actor.returncode == 0), lambda: ("negative peer terminal status"))
        observation = native_output(raw_serial, qemu.returncode)
        capture_bytes, frames = base.packet_records(capture)
        captured = inspect_frames(frames, observation)
        actor_report = json.loads(read_bound(peer_result, 65536))
        inspect_peer(actor_report, observation, frames, peer["network_namespace_inode"], actor.pid)
        captured["capture"] = identity(capture, capture_bytes)
        result = {"schema": "absd-native-echo-wire-proof/1", "disposition": "PASS",
                  "scope": "nine actual native owner-path wire refusals then a fresh Linux-kernel Echo",
                  "observation": observation, "capture_result": captured, "negative_peer": actor_report,
                  "unrun": UNRUN, "limits": LIMITS,
                  "evaluated_artifacts": {"native-echo.iso": iso_identity,
                      "iso-tree/boot/absd-kernel": inputs["kernel"],
                      "iso-tree/boot/grub/grub.cfg": identity(tree / "grub.cfg", boot_config),
                      "native-echo.serial.log": identity(serial, raw_serial),
                      "native-echo.pcap": captured["capture"],
                      "NEGATIVE-PEER.json": identity(peer_result, read_bound(peer_result, 65536))}}
        left(args.timeout)
        return result
    finally:
        terminal, group_terminal = {}, {}
        for name in ("qemu", "negative-peer", "iso-build"):
            process = processes.get(name)
            try:
                if process is not None and group_live(process):
                    try:
                        os.killpg(process.pid, signal.SIGTERM)
                    except ProcessLookupError:
                        pass
                    stop_at = time.monotonic() + 3
                    while (process.poll() is None or group_live(process)) and time.monotonic() < stop_at:
                        time.sleep(0.05)
                    if process.poll() is None or group_live(process):
                        errors.append(name + " required SIGKILL after shutdown deadline")
                        try:
                            os.killpg(process.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        stop_at = time.monotonic() + 3
                        while (process.poll() is None or group_live(process)) and time.monotonic() < stop_at:
                            time.sleep(0.05)
                terminal[name] = None if process is None else process.poll()
                group_terminal[name] = process is None or not group_live(process)
                if process is not None and terminal[name] is None:
                    errors.append(name + " not terminal")
                if not group_terminal[name]:
                    errors.append(name + " session process group remains live")
            except BaseException as error:
                errors.append(name + ": " + repr(error))
        for log in logs:
            log.close()
        if creation_attempted:
            try:
                listing = subprocess.run(["ip", "netns", "list"], check=True, capture_output=True, text=True, timeout=5, env=process_env).stdout
                if any(line.split()[0] == namespace for line in listing.splitlines()):
                    pids = subprocess.run(["ip", "netns", "pids", namespace], check=True, capture_output=True, text=True, timeout=5, env=process_env).stdout
                    _oracle_require((not pids.strip()), lambda: ("namespace retains live processes; no unknown process is killed"))
                    subprocess.run(["ip", "netns", "del", namespace], check=True, capture_output=True, timeout=5, env=process_env)
                    listing = subprocess.run(["ip", "netns", "list"], check=True, capture_output=True, text=True, timeout=5, env=process_env).stdout
                namespace_absent = not any(line.split()[0] == namespace for line in listing.splitlines())
                _oracle_require((namespace_absent), lambda: ("namespace remains after deletion"))
            except BaseException as error:
                errors.append("namespace: " + repr(error))
        try:
            check_bounds()
        except BaseException as error:
            errors.append("final output bounds: " + repr(error))
        write(work / "LOCAL-CLEANUP.json", {"schema": "absd-native-echo-wire-cleanup/1", "namespace": namespace,
              "creation_attempted": creation_attempted, "created": created, "namespace_absent": namespace_absent,
              "process_exit_status": terminal, "owned_session_process_groups_terminal": group_terminal,
              "errors": errors, "disposition": "FAIL" if errors else "PASS",
              "custody": "Root retains exact source/ELF/ISO/raw evidence through independent acceptance, composition and rollback/replay. Review at dependency end or2026-10-19T00:00:00Z. Retire exact runtime substrate after custody; this runner creates no key/provider resource."})
        if errors:
            raise RuntimeError(errors)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path, help="fresh output path, must not exist")
    parser.add_argument("--kernel-elf", type=Path, required=True)
    parser.add_argument("--elf", type=Path, required=True, help="exact echo-wire-service-probe.elf embedded in kernel")
    parser.add_argument("--timeout", type=int, default=120)
    args = parser.parse_args()
    if not 10 <= args.timeout <= 180:
        parser.error("timeout must be10..180seconds")
    work = args.work.resolve()
    work.mkdir(mode=0o700, parents=True, exist_ok=False)

    def stopped(_signal, _frame):
        raise KeyboardInterrupt("wire runner terminated")

    signal.signal(signal.SIGTERM, stopped)
    signal.signal(signal.SIGINT, stopped)
    try:
        result = run(args, work)
        artifacts = {}
        for name, bound in (("iso-tree/boot/absd-kernel", MAX_ELF), ("iso-tree/boot/grub/grub.cfg", 4096),
                            ("native-echo.iso", 128 * 1024 * 1024), ("native-echo.img", 2 * 1024 * 1024),
                            ("native-echo.serial.log", MAX_LOG), ("native-echo.pcap", MAX_CAPTURE),
                            ("qemu.log", MAX_LOG), ("iso-build.log", MAX_LOG), ("negative-peer.log", MAX_LOG),
                            ("LINUX-PEER.json", 65536), ("NEGATIVE-PEER.json", 65536),
                            ("NEGATIVE-PEER.ready.json", 4096), ("LAUNCH.json", 65536), ("LOCAL-CLEANUP.json", 65536)):
            path = work / name
            artifacts[name] = identity(path, read_bound(path, bound))
            expected = result["evaluated_artifacts"].get(name)
            if expected:
                _oracle_require((all(artifacts[name][key] == expected[key] for key in ("bytes", "sha256"))), lambda: ("evaluated bytes changed before seal"))
        result["artifacts"] = artifacts
    except BaseException as error:
        write(work / "RESULT.json", {"schema": "absd-native-echo-wire-proof/1", "disposition": "FAIL",
              "error": repr(error), "unrun": UNRUN, "limits": LIMITS})
        raise
    write(work / "RESULT.json", result)
    print("NATIVE ECHO WIRE PROOF PASS")


if __name__ == "__main__":
    main()
