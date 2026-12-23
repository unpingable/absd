#!/usr/bin/env python3
"""Directional-ARP successor: native fixed ICMP Echo against the isolated Linux kernel.

Builds only an ISO from exact prebuilt ELF buffers. No userspace packet
responder, public peer, host route/service change or source compilation.
"""

import os as _oracle_os
import sys as _oracle_sys

if not __debug__ or (not _oracle_sys.flags.ignore_environment and _oracle_os.environ.get("PYTHONOPTIMIZE")):
    raise SystemExit("native-echo-matrix-arp: optimized Python is refused")


def _oracle_require(condition, message=None):
    """Keep verdict checks and lazy AssertionError diagnostics under optimization."""
    if not condition:
        if message is None:
            raise AssertionError("oracle check failed")
        raise AssertionError(message())

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import struct
import subprocess
import time
import uuid

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from served_ram import served_qemu

ROOT = Path(__file__).resolve().parent.parent
# Corrected core identity; source-to-ELF correspondence needs its own build receipt.
CORE_SOURCE = {
    "revision": "9dc11cb42bdc7008c5a3003b68d9ed95b597cbcd",
    "tree": "b9cab64ac77c7e6da735826f17be4502a6fccff1",
    "run": "00106fa6-5bfb-4c7a-8a3c-698b0c0247c7",
    "input_sha256": {
        "Cargo.toml": "2bec7f605cdec5d43f953d4c5978978c8346034a5781db9a5ae8f0d5b20fa40d",
        "Cargo.lock": "c2507edc9ad5190c7ca18cdb37632ad8cb3101bdd6498ee3b7ec659a68d20284",
        "net/Cargo.toml": "77fe5f9e6da8b23f31f7bf06d89a1f29a9b733a3a1056fe3df0fb6807123298f",
        "net/src/lib.rs": "6d591fc11796f9ec4510f1a8f336142838825ce5ac4a72a9c412b04d92ff5631",
        "net/src/echo.rs": "d2581283d31a863b6d7b53ee479e140b9d66b664f217ca006dbad412214987db",
        "net/src/echo/tests.rs": "0b19ef1903a5449714991936c69fa5bdfa3aa966e03873e325cf81fe24486e4c",
        "src/bin/ping_once.rs": "6f4fc9da54064b8a3cf0ea754a097eaf69bf1f25de84305aa3b3853697b188f4",
        "src/bin/echo_service_probe.rs": "e095c8021560cf1afdce2b728e38660f4982aa5d0b323b3e6ea07da64eaa0708",
        "scripts/build-native-echo.sh": "9fdc24a9ceba653b21e760e4485e3545a2cca765148234dbb09657df055c5092",
        "scripts/verify-inputs.sh": "386b7d9a8fc0ef68905252c92e7c4ec7931f995cbb5c3c60a240ae16b24b3f0d"
    },
    "limit": "Required source identity and exact source-input hashes; this record does not establish which source produced a supplied ELF. Resource-owner compiler/build receipt must establish that separately."
}
HOST, GUEST = bytes([192, 0, 2, 1]), bytes([192, 0, 2, 100])
HOST_MAC, GUEST_MAC = bytes.fromhex("525500000501"), bytes.fromhex("525400123456")
MAX_ELF, MAX_CAPTURE, MAX_LOG = 64 * 1024 * 1024, 2 * 1024 * 1024, 8 * 1024 * 1024
CHUNK = re.compile(rb"EXTERNAL OUTPUT CHUNK offset=([0-9a-f]{16}) data=([0-9a-f]*)\n")
UNRUN = ["native malformed/wrong-peer/type/code/id/sequence/body/epoch/nonce/checksum replies",
         "native queue/slot exhaustion, interruption, frame timeout and uncertain pipe effects",
         "native absent peer, deadline/boot rewind/link/device loss and queued retirement",
         "live SSH coexistence, hardware DMA, physical clock/wire RTT accuracy or authentication"]


def identity(label, data):
    return {"path": str(Path(label).resolve()), "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest()}


def read_bound(path, bound):
    with Path(path).open("rb") as source:
        data = source.read(bound + 1)
    _oracle_require((len(data) <= bound), lambda: (f"input byte bound: {path}"))
    return data


def write(path, value):
    with Path(path).open("x") as output:
        json.dump(value, output, indent=2)
        output.write("\n")


def peer_config(template, work):
    expected = (b"# Lane-owned isolated VM/network namespace only; invoke chronyd with -x -d.\n"
                b"# No upstream server/pool, RTC synchronization or system-clock adjustment.\n"
                b"bindaddress 192.0.2.1\nbinddevice sntp-tap0\nallow 192.0.2.100/32\n"
                b"local stratum 10\nport 123\ncmdport 0\nbindcmdaddress /\n"
                b"pidfile @PROOF_PIDFILE@\n")
    _oracle_require((template == expected), lambda: ("exact guest-only chrony fixture template"))
    pidfile = Path(work).resolve() / "chronyd.pid"
    path = str(pidfile).encode("ascii")
    _oracle_require((re.fullmatch(rb"/[A-Za-z0-9_./-]+", path)), lambda: ("PID pathname must be one safe configuration token"))
    return template.replace(b"@PROOF_PIDFILE@", path), pidfile


def group_live(process):
    # Every producer starts a fresh session, whose process-group ID is its PID.
    try:
        os.killpg(process.pid, 0)
        return True
    except ProcessLookupError:
        return False


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    value = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while value >> 16:
        value = (value & 65535) + (value >> 16)
    return (~value) & 65535


def packet_records(path):
    data = read_bound(path, MAX_CAPTURE)
    _oracle_require((len(data) >= 24), lambda: ("capture header missing"))
    endian = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">"}.get(data[:4])
    _oracle_require((endian is not None), lambda: ("PCAP magic"))
    major, minor, _, _, snaplen, link = struct.unpack(endian + "HHIIII", data[4:24])
    _oracle_require(((major, minor, link) == (2, 4, 1) and snaplen >= 1514))
    at, rows = 24, []
    while at < len(data):
        _oracle_require((at + 16 <= len(data)), lambda: ("short capture record"))
        sec, usec, size, original = struct.unpack(endian + "IIII", data[at:at + 16])
        at += 16
        _oracle_require((usec < 1_000_000 and 14 <= size <= 1514 and size == original and at + size <= len(data)), lambda: ("capture record length/timestamp/truncation"))
        rows.append((len(rows), [sec, usec], data[at:at + size]))
        _oracle_require((len(rows) <= 256), lambda: ("capture frame bound"))
        at += size
    return data, rows


# The kernel's e1000 exit stop (kernel src/e1000.rs `shutdown`, through the one
# stop authority, kernel 4acc5d10): a NIC still enabled at exit_qemu is stopped,
# and with no enforcement (dev-vm) the 82540's stop is never confirmed. The log
# then holds exactly this consecutive pair, after ABSD BOOT OK when the boot
# succeeded (a failed boot exits the same way). It is removed
# before the NIC DISABLED check, so every other NIC DISABLED still fails.
_EXIT_BDF = rb"[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]"
_EXIT_PAIR = re.compile(
    rb"(?m)^DMA STOP pci=(" + _EXIT_BDF + rb") path=e1000-exit outcome=stop-unconfirmed "
    rb"bme=clear r4=attempted-unconfirmed step=device-stop\n"
    rb"NIC DISABLED reason=exit latch=software-disabled rx-tx-stop=requested bme-readback=clear\n")
_EXIT_CONTROLLER = re.compile(rb"(?m)^NIC CONTROLLER pci=(" + _EXIT_BDF + rb") ")
# Output that belongs to the case, never to teardown after the pair.
_EXIT_CASE = re.compile(rb"(?m)^(NIC |NET |NETWORK |DURABLE |ABSD BOOT |init: |EXTERNAL |.*WORKLOAD )")


def _exit_stop_body(raw, require_boot):
    """`raw` without the one e1000 exit stop pair. The stop names the boot's
    one NIC CONTROLLER function, follows the case outcome (ABSD BOOT OK, or
    a failed workload when `require_boot` is false) and only non-case output,
    such as a later device's own exit stop, follows it."""
    found = list(_EXIT_PAIR.finditer(raw))
    if len(found) != 1 or raw.count(b"path=e1000-exit") != 1 or raw.count(b"NIC DISABLED reason=exit") != 1:
        return None, "e1000 exit stop pair, once and consecutive"
    pair = found[0]
    if _EXIT_CONTROLLER.findall(raw) != [pair.group(1)]:
        return None, "exit stop names the boot's one NIC CONTROLLER function"
    outcomes = [m.start() for m in re.finditer(rb"(?m)^ABSD BOOT OK$", raw)]
    if not outcomes and not require_boot:
        outcomes = [m.start() for m in re.finditer(rb"(?m)^\S+ WORKLOAD FAILED$", raw)]
    if not outcomes or outcomes[-1] > pair.start():
        return None, "exit stop after the case outcome"
    if _EXIT_CASE.search(raw, pair.end()):
        return None, "no case output after the exit stop"
    return raw[:pair.start()] + raw[pair.end():], None


def _without_exit_stop(raw):
    body, reason = _exit_stop_body(raw, False)
    _oracle_require((body is not None), lambda: (reason))
    return body

def native_output(raw, exit_status):
    _oracle_require((exit_status == 3), lambda: (f"QEMU exit {exit_status}"))
    for needed in (b"DURABLE status=0 frames=0 processes=0 cells=0 pipes=0 ",
                   b"\nDURABLE WORKLOAD OK\n", b"\nABSD BOOT OK\n", b"\nNETWORK LINK OK "):
        _oracle_require((needed in raw), lambda: (f"serial lacks {needed!r}"))
    body = _without_exit_stop(raw)
    for bad in (b"PANIC", b"KERNEL FAULT", b"init: FAILED", b"NIC DISABLED"):
        _oracle_require((bad not in body), lambda: (f"serial contains {bad!r}"))
    output = bytearray()
    chunks = list(CHUNK.finditer(raw))
    _oracle_require((len(chunks) == raw.count(b"EXTERNAL OUTPUT CHUNK")), lambda: ("malformed output frame"))
    for chunk in chunks:
        _oracle_require((int(chunk[1], 16) == len(output)), lambda: ("output frame offset/order"))
        output.extend(bytes.fromhex(chunk[2].decode("ascii")))
        _oracle_require((len(output) <= 16384), lambda: ("native output bound"))
    output = output.decode("utf-8")
    observations = re.findall(
        r"^PING peer=192\.0\.2\.1 identifier=(\d+) sequence=(\d+) instance=(\d+) "
        r"epoch=(\d+) nonce=([0-9a-f]{16}) boot_rtt_ms=(\d+) auth=none denied=1 nic=0 requests=1$", output, re.M)
    done = "PING DONE child=exited sockets=0 requests=1\n"
    _oracle_require((len(observations) == 1 and output.count(done) == 1 and output.endswith(done)), lambda: ("one exact observation and normal completion required"))
    _oracle_require((output.count("PING ") == 2), lambda: ("unexpected native PING records"))
    identifier, sequence, instance, epoch, nonce, rtt = observations[0]
    identifier, sequence, instance, epoch, rtt = map(int, (identifier, sequence, instance, epoch, rtt))
    nonce = int(nonce, 16)
    _oracle_require((1 <= identifier <= 65535 and 1 <= sequence <= 65535))
    _oracle_require((1 <= instance < 2 ** 64 and 1 <= epoch < 2 ** 64 and nonce != 0))
    _oracle_require((0 <= rtt < 8000), lambda: ("observed boot RTT outside grant profile"))
    stats = re.findall(rb"NIC STATS (.*)\n", raw)
    _oracle_require((len(stats) == 1), lambda: ("one final NIC accounting record required"))
    counters = dict(field.split("=", 1) for field in stats[0].decode("ascii").split())
    _oracle_require((int(counters["rx_frames"]) > 0 and int(counters["tx_frames"]) > 0))
    _oracle_require((all(int(counters[k]) == 0 for k in ("rx_refused", "rx_missed", "tx_refused", "tx_errors"))), lambda: (counters))
    return {"identifier": identifier, "sequence": sequence, "instance": instance, "epoch": epoch,
            "nonce": nonce, "boot_rtt_ms": rtt, "auth": "none", "wrong_peer_denied": True,
            "child_nic": False, "child_exit": 0, "sockets_after_retirement": 0,
            "output": output, "NIC_counters": counters}


def inspect(path, observation):
    capture, frames = packet_records(path)
    requests, replies, arp, census = [], [], [], []
    for index, timestamp, frame in frames:
        source_mac, target_mac = frame[6:12], frame[:6]
        _oracle_require((source_mac in (HOST_MAC, GUEST_MAC)), lambda: ("unexplained Ethernet source"))
        outgoing = source_mac == GUEST_MAC
        row = {"index": index, "timestamp": timestamp, "bytes": len(frame),
               "sha256": hashlib.sha256(frame).hexdigest(), "outgoing": outgoing}
        if frame[12:14] == b"\x08\x06":
            _oracle_require((len(frame) in (42, 60) and not any(frame[42:])), lambda: ("ARP frame length/padding"))
            _oracle_require((frame[14:20] == bytes([0, 1, 8, 0, 6, 4]) and frame[22:28] == source_mac))
            operation = int.from_bytes(frame[20:22], "big")
            sender, target, target_hw = frame[28:32], frame[38:42], frame[32:38]
            _oracle_require(((sender, target) == ((GUEST, HOST) if outgoing else (HOST, GUEST))), lambda: ("unrelated ARP tuple"))
            peer_mac = HOST_MAC if outgoing else GUEST_MAC
            if operation == 1:
                if outgoing:
                    # Locked smoltcp neighbor discovery emits both fields broadcast.
                    _oracle_require((target_mac == target_hw == b"\xff" * 6), lambda: ("guest ARP request destination/target hardware"))
                else:
                    # Linux may refresh the exact neighbor with directed Ethernet.
                    _oracle_require((target_mac in (b"\xff" * 6, peer_mac) and target_hw == b"\0" * 6), lambda: ("Linux ARP request destination/target hardware"))
            else:
                _oracle_require((operation == 2 and target_mac == target_hw == peer_mac), lambda: ("ARP reply destination"))
            row["kind"] = "arp-request" if operation == 1 else "arp-reply"
            arp.append({"index": index, "operation": operation, "outgoing": outgoing,
                        "sender": sender.hex(), "target": target.hex(),
                        "ethernet_destination": target_mac.hex(), "target_hardware": target_hw.hex()})
        else:
            _oracle_require((frame[12:14] == b"\x08\x00" and len(frame) >= 34 and frame[14] == 0x45), lambda: ("unexplained frame"))
            _oracle_require((target_mac == (HOST_MAC if outgoing else GUEST_MAC)), lambda: ("IPv4 MAC destination"))
            size = int.from_bytes(frame[16:18], "big")
            _oracle_require((size == 60 and len(frame) == 74 and checksum(frame[14:34]) == 0), lambda: ("IPv4 length/checksum"))
            _oracle_require((int.from_bytes(frame[20:22], "big") & 0x3fff == 0 and frame[22] > 0), lambda: ("IPv4 fragment/TTL"))
            _oracle_require((frame[23] == 1 and (frame[26:30], frame[30:34]) == ((GUEST, HOST) if outgoing else (HOST, GUEST))), lambda: ("ungranted IPv4 protocol/peer"))
            packet = frame[34:]
            _oracle_require((packet[:2] == (b"\x08\0" if outgoing else b"\0\0") and checksum(packet) == 0), lambda: ("Echo type/code/checksum"))
            _oracle_require((packet[8:16] == b"ABSDPING"), lambda: ("fixed body magic"))
            fields = {"identifier": int.from_bytes(packet[4:6], "big"), "sequence": int.from_bytes(packet[6:8], "big"),
                      "instance": int.from_bytes(packet[16:24], "big"), "epoch": int.from_bytes(packet[24:32], "big"),
                      "nonce": int.from_bytes(packet[32:40], "big")}
            _oracle_require((all(fields[key] == observation[key] for key in fields)), lambda: ("native/captured identifier/sequence/instance/epoch/nonce correlation"))
            record = {"index": index, "hex": packet.hex(), **fields}
            (requests if outgoing else replies).append(record)
            _oracle_require((len(requests) <= 1 and len(replies) <= 1), lambda: ("one request/reply only; no retry or duplicates"))
            row["kind"] = "echo-request" if outgoing else "echo-reply"
        census.append(row)
    _oracle_require((len(requests) == len(replies) == 1), lambda: ("one native request and Linux-kernel reply required"))
    _oracle_require((requests[0]["index"] < replies[0]["index"]), lambda: ("reply precedes request"))
    _oracle_require((bytes.fromhex(requests[0]["hex"])[4:] == bytes.fromhex(replies[0]["hex"])[4:]), lambda: ("exact reflected data"))
    _oracle_require((any(a["outgoing"] and a["operation"] == 1 and
               any(not b["outgoing"] and b["operation"] == 2 and
                   a["index"] < b["index"] < requests[0]["index"] for b in arp) for a in arp)), lambda: ("paired Linux ARP reply before Echo required"))
    return {"capture": identity(path, capture), "ARP": arp, "request": requests[0], "reply": replies[0], "census": census}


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
        buffers = {name: read_bound(path, MAX_ELF) for name, path in
                   (("kernel", args.kernel_elf), ("parent", args.elf), ("child", args.client_elf))}
        _oracle_require((all(data.startswith(b"\x7fELF") and len(data) >= 64 for data in buffers.values())), lambda: ("ELF input magic/size"))
        _oracle_require((buffers["parent"].count(buffers["child"]) == 1 and buffers["kernel"].count(buffers["parent"]) == 1 and buffers["kernel"].count(buffers["child"]) == 1), lambda: ("exact unique child/parent/kernel embedding"))
        inputs = {name: identity(path, buffers[name]) for name, path in
                  (("kernel", args.kernel_elf), ("parent", args.elf), ("child", args.client_elf))}
        tree = work / "iso-tree/boot/grub"
        tree.mkdir(parents=True)
        (tree.parent / "absd-kernel").write_bytes(buffers["kernel"])
        # dev-vm: since C7 the kernel's bind planner binds QEMU's e1000 and disk
        # only on a VM boot that names it (kernel GENERIC-X86.md, owner 12-04).
        boot_config = b'insmod all_video\nset timeout=0\nmenuentry "ABSD Echo" {\n multiboot2 /boot/absd-kernel durable=1 net nvme-write=absd dev-vm\n boot\n}\n'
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
                    "net.ipv4.icmp_echo_ignore_all=0"):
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
        for key, expected in (("net.ipv4.icmp_echo_ignore_all", "0"), ("net.ipv6.conf.all.disable_ipv6", "1"),
                              ("net.ipv6.conf.default.disable_ipv6", "1")):
            value = checked(["ip", "netns", "exec", namespace, "sysctl", "-n", key]).stdout.strip()
            _oracle_require((value == expected), lambda: ("namespace peer setting " + key))
            sysctls[key] = value
        peer = {"scope": "CONFIGURED_LINUX_KERNEL_ECHO; no control query or userspace responder",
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
        qemu = start("qemu", command)
        write(work / "LAUNCH.json", {"schema": "absd-native-echo-launch/1", "namespace": namespace,
              "tap": tap, "qemu_pid_and_pgid": qemu.pid, "iso_builder_pid_and_pgid": builder.pid,
              "QEMU_command": command, "inputs": inputs, "ISO": iso_identity,
              "runner": identity(__file__, read_bound(__file__, MAX_LOG)), "required_core_source": CORE_SOURCE, "Linux_peer": peer,
              "execution_host": list(os.uname()), "runner_pid": os.getpid(), "runner_uid": os.geteuid(),
              "environment_omitted": ["LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES", "NOTIFY_SOCKET"],
              "outer_timeout_seconds": args.timeout, "source_to_ELF_limit": "Exact input bytes and embedding only; compiler/source receipts are separately required."})
        while qemu.poll() is None:
            left(args.timeout)
            time.sleep(0.05)
        left(args.timeout)
        raw_serial = read_bound(serial, MAX_LOG)
        observation = native_output(raw_serial, qemu.returncode)
        captured = inspect(capture, observation)
        result = {"disposition": "PASS", "scope": "one fixed native ICMP Echo request and independent Linux-kernel reply",
                  "observation": observation, "capture_result": captured, "unrun": UNRUN,
                  "required_core_source": CORE_SOURCE,
                  "evaluated_artifacts": {"native-echo.iso": iso_identity,
                      "iso-tree/boot/absd-kernel": inputs["kernel"],
                      "iso-tree/boot/grub/grub.cfg": identity(tree / "grub.cfg", boot_config),
                      "native-echo.serial.log": identity(serial, raw_serial),
                      "native-echo.pcap": captured["capture"]},
                  "limits": "Scheduled boot-domain RTT/deadlines and captured order only; no physical accuracy, authenticated identity, future reachability, hardware transfer or native negative-case claim. Non-atomic I/O can retain an already-submitted first effect."}
        left(args.timeout)
        return result
    finally:
        terminal, group_terminal = {}, {}
        for name in ("qemu", "iso-build"):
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
        write(work / "LOCAL-CLEANUP.json", {"schema": "absd-native-echo-cleanup/1", "namespace": namespace,
              "creation_attempted": creation_attempted, "created": created, "namespace_absent": namespace_absent,
              "process_exit_status": terminal, "owned_session_process_groups_terminal": group_terminal,
              "errors": errors, "disposition": "FAIL" if errors else "PASS",
              "custody": "Root/resource owner retains exact ELFs, ISO, serial, raw PCAP and receipts until independent review/replay ends; then retires exact staging/scratch after dependency checks. Review 2026-10-17. No keys or provider resources created."})
        if errors:
            raise RuntimeError(errors)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path, help="fresh output path; must not exist")
    parser.add_argument("--kernel-elf", type=Path, required=True)
    parser.add_argument("--elf", type=Path, required=True, help="echo-service-probe.elf embedded in kernel")
    parser.add_argument("--client-elf", type=Path, required=True, help="ping-once.elf embedded in parent")
    parser.add_argument("--timeout", type=int, default=120, help="outer wall timeout, setup through evidence inspection")
    args = parser.parse_args()
    if not 10 <= args.timeout <= 180:
        parser.error("timeout must be 10..180 seconds")
    work = args.work.resolve()
    work.mkdir(mode=0o700, parents=True, exist_ok=False)

    def stopped(_signum, _frame):
        raise KeyboardInterrupt("runner terminated")

    signal.signal(signal.SIGTERM, stopped)
    signal.signal(signal.SIGINT, stopped)
    try:
        result = run(args, work)
        artifacts = {}
        for name, bound in (("iso-tree/boot/absd-kernel", MAX_ELF), ("iso-tree/boot/grub/grub.cfg", 4096),
                            ("native-echo.iso", 128 * 1024 * 1024), ("native-echo.img", 2 * 1024 * 1024),
                            ("native-echo.serial.log", MAX_LOG), ("native-echo.pcap", MAX_CAPTURE),
                            ("qemu.log", MAX_LOG), ("iso-build.log", MAX_LOG), ("LINUX-PEER.json", 65536),
                            ("LAUNCH.json", 65536), ("LOCAL-CLEANUP.json", 65536)):
            path = work / name
            artifacts[name] = identity(path, read_bound(path, bound))
            if name in result["evaluated_artifacts"]:
                expected = result["evaluated_artifacts"][name]
                _oracle_require((all(artifacts[name][key] == expected[key] for key in ("bytes", "sha256"))), lambda: ("boot/evaluated artifact changed before final seal: " + name))
        result["artifacts"] = artifacts
    except BaseException as error:
        write(work / "RESULT.json", {"schema": "absd-native-echo-proof/1", "disposition": "FAIL", "error": repr(error), "unrun": UNRUN})
        raise
    write(work / "RESULT.json", {"schema": "absd-native-echo-proof/1", **result})
    print("NATIVE ECHO PROOF PASS")


if __name__ == "__main__":
    main()
