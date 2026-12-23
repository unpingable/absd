#!/usr/bin/env python3
"""The read-only maintenance target under QEMU (#63 slice 1, evidence class Q10).

For iso and run specify the same free PCI slot with --slot (decimal).
Four subcommands, in the order a run uses them:

  target   boot an operator image once, write the sentinel, interrupt the
           machine, and wrap the now dirty image in a GPT disk with one
           ABSD-type partition: the fixture target. Needs the image's SSH
           key and any QEMU.
  iso      build one served RAM-module ISO carrying the inspector and the
           fixture containment feature, for a menu word that names the
           target. Needs the kernel and platform build trees.
  run      boot one case (A positive, B missing target, C ambiguous ports,
           D wrong partition) under QEMU 10.2 with AMD-Vi, drive the local
           console, judge the console and the session. Standard library
           only: any host with python3 and QEMU 10.2.
  compare  check the report a run fetched against the dirty image as the
           host reads it. Needs the platform scripts.

Under `dma-contain` the kernel admits DMA only from the functions the word
names (AHCI, RTL8125), so no QEMU NIC can serve SSH in these boots and the
session checks go over the local console, which is sshd's own shell and
mount machinery without a network. Nothing here claims anything for Igner:
the kernel carries `contain-qemu-fixture` and the IOMMU is QEMU's.
"""
import argparse
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import uuid

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from served_kernel import kernel_make
import operator_boot_binding as ob
import validated_artifact as va
from served_ram import served_qemu

SECTOR = 512
ABSD_TYPE = "7AF614A7-2C5B-4EBA-B8F6-217AEC90357A"   # kernel src/gpt.rs ABSD_TYPE
# Fixed fixture identities: the menu word names the partition, so the plan
# and the ISO can be written before the target exists.
DISK_GUID = "9b1c2d3e-4f50-4a61-8b72-93a4b5c6d7e8"
PARTITION_GUID = "5a8b3c2d-1e4f-4a6b-8c9d-0e1f2a3b4c5d"
WRONG_PARTITION_GUID = "11111111-2222-4333-8444-555555555555"
PARTITION_FIRST = 2048
TAIL_SECTORS = 2048
TARGET_SERIAL = "target1"
REPORT_PATH = "/var/maintenance/report.txt"
SENTINEL_PATH = "/home/operator/sentinel.txt"
PROMPT = b"absd$ "
CASES = ("A", "B", "C", "D")


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while chunk := handle.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def guid_raw_hex(text):
    """The 16 on-disk bytes of a GPT GUID, as the report prints them."""
    return uuid.UUID(text).bytes_le.hex()


def menu_word(partition, slot):
    return (f"net fsd served block-module dma-contain=ahci@00:{slot:02x}.0 "
            f"maintenance-target={TARGET_SERIAL} maintenance-partition={partition}")


def layout(image_sectors):
    """Partition and disk sizes for an image of `image_sectors`."""
    return {"first_lba": PARTITION_FIRST, "sectors": image_sectors,
            "last_lba": PARTITION_FIRST + image_sectors - 1,
            "disk_sectors": PARTITION_FIRST + image_sectors + TAIL_SECTORS}


def drives(case, target, slot):
    """The AHCI controller and its disks for one case."""
    if case == "B":
        return []
    out = ["-device", f"ich9-ahci,id=a7,addr={slot:#x}"]
    for port in range(2 if case == "C" else 1):
        out += ["-drive", f"if=none,id=s{port},file={target},format=raw,snapshot=on",
                "-device", f"ide-hd,bus=a7.{port},drive=s{port},serial={TARGET_SERIAL}"]
    return out


def qemu_argv(qemu, case, iso, target, run_dir, slot):
    run_dir = pathlib.Path(run_dir)
    return served_qemu([qemu, "-M", "q35", "-accel", "tcg", "-cpu", "max,vendor=GenuineIntel,+rdrand",
            "-m", "1024M", "-smp", "1", "-rtc", "base=utc", "-display", "none", "-no-reboot",
            # SeaBIOS would otherwise boot the target's protective MBR and hang.
            "-boot", "order=d", "-device", "amd-iommu,dma-remap=on", "-cdrom", str(iso),
            # No NIC: containment admits none, and sshd then serves the local console.
            "-nic", "none", *drives(case, target, slot),
            "-chardev", f"socket,id=con,path={run_dir / 'console.sock'},server=on,wait=on,"
                        f"logfile={run_dir / 'console.log'}",
            "-serial", "chardev:con", "-monitor", "none",
            "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04"])


# -- judging ------------------------------------------------------------------

COMMON_MUST = ["ABSD KERNEL BOOT", "BLOCK BACKEND ram access=read-write",
               "AMDVI OPERATOR unit=enabled", "FILE SERVER START pid=2 channels=21",
               "Console 1."]
# Scanned on the UART boot phase, the dmesg ring and the UART shutdown drain.
# The last two are the kernel's distress lines (main.rs `ABSD PANIC`, `KERNEL
# FAULT vector=`): a panic that prints and still halts in order is FAIL; the
# QEMU exit status alone never passes a boot.
COMMON_MUST_NOT = ["BOOT INFO REFUSED", "BLOCK MODULE REFUSED", "AMDVI ENFORCE REFUSED",
                   "DMA CONTAIN WORD REFUSED", "DMA CONTAIN TERMINAL", "BLOCK DEVICE FAILED",
                   "MAINTENANCE TARGET FAILED", "MAINTENANCE INSPECTOR REFUSED",
                   "ABSD_MAINTENANCE_EXPORT_FAILED", "RECOVERY WRITABLE REFUSED",
                   "ABSD PANIC", "KERNEL FAULT vector="]
NONE_PUBLISHED = ["MAINTENANCE TARGET published", "MAINTENANCE TARGET OK",
                  "ABSD_MAINTENANCE_REPORT", "MAINTENANCE INSPECTOR", "ABSD_MAINTENANCE_EXPORTED"]
# Case A's kernel, init and inspector lines in the producers' order, one
# total sequence judged on the boot phase of the raw console (everything
# before the first `operator token: ` prompt; the session that follows echoes
# the report back and is not kernel evidence). Each adjacency cites its source.
CASE_A_ORDERED = [
    "ABSD KERNEL BOOT",                                             # main.rs: the first line
    "AMDVI OPERATOR unit=enabled",                                  # amdvi_hw/contain.rs:485, DMA CONTAIN START before any probe
    "BLOCK BACKEND ram access=read-write",                          # main.rs:1425 block::probe, the ordinary device first
    "DMA CONTAIN TAKEN pci={controller} driver=ahci",                     # block.rs probe_maintenance -> probe_ahci_as takes the controller
    "AHCI CONTROLLER pci={controller} vendor=",                           # block.rs:631 identity after the take
    "BLOCK PARTITION guid=",                                        # block.rs publish_as: the range, then
    "MAINTENANCE TARGET published access=read-only",                # block.rs:836 publication
    "MAINTENANCE TARGET OK sectors=",                               # main.rs:1497 after probe_maintenance returns
    "MAINTENANCE TARGET HELD stage=self-tests",                     # main.rs checks target identity before init
    "USER INIT STARTED",                                            # init: first line
    "FILE SERVER START pid=2 channels=21",                          # init.rs:827 inspects after the file server starts
    "ABSD_MAINTENANCE_REPORT v1",                                   # maintenance_inspector.rs:58 print!(text); fsd render() order:
    "guard dirty",                                                  #   render: guard after device/identity/partition/selected/release
    f"file path={SENTINEL_PATH} size=",                             #   render: files after slot and ledger
    "target_writes=0 target_flushes=0",                             #   render: the tail, with
    "ABSD_MAINTENANCE_REPORT_END",                                  #   the end marker in the same push
    f"ABSD_MAINTENANCE_EXPORTED path={REPORT_PATH} bytes=",         # maintenance_inspector.rs:73 export after the print
    "MAINTENANCE INSPECTOR outcome=Exited(0)",                      # init.rs:1081 wait_timeout, :1094 the outcome line
]
# The retirement is kernel output after init's claim of the display
# (init.rs:760 local_console::claim, before the inspection): from then on a
# kernel line is retained in the kernel log ring and not written to the UART
# (serial.rs byte_out: MANAGED_PRESENTATION), so it is read back with `dmesg`
# in the session and judged by record sequence. In the producers' order:
CASE_A_RING = [
    "SPAWN OK pid={pid} parent=1 program=maintenance-inspector",    # sched.rs activate_spawn
    "USER EXIT pid={pid} status=0",                                 # the inspector's exit
    "AHCI PORT WITHDRAWN reason=retired stop=confirmed dma=off",    # block.rs released(): withdraw_retired_target, then
    "MAINTENANCE TARGET retired target_generation=1",               # block.rs:241, on init's close (init.rs after the outcome)
]
RING_INSPECTOR_SPAWN = re.compile(r"SPAWN OK pid=(\d+) parent=1 program=maintenance-inspector")  # the whole message
# After the login prompt: init's end of the boot, once, when the run asks for it.
CASE_A_AFTER_PROMPT = ["SERVED SHUTDOWN action=halt"]
# Present on the raw console, position and count not the kernel's: sshd paints
# its view banner at readiness and again on operator request.
CASE_A_UNORDERED = ["Console 1."]
PROMPT_MARKER = "operator token: "

CASE_MARKERS = {
    "A": {"must": [], "ordered": CASE_A_ORDERED, "unordered": CASE_A_UNORDERED,
          "after_prompt": CASE_A_AFTER_PROMPT, "ring": CASE_A_RING,
          "must_not": ["MAINTENANCE TARGET REFUSED", "BLOCK PARTITION REFUSED", "ABSD_MAINTENANCE_REFUSED",
                       "MAINTENANCE TARGET LOST", "AHCI PORT WITHDRAWN reason=first-read",
                       "reason=retired stop=failed", "reason=retired stop=confirmed dma=on"],
          # A retirement line on the UART is one printed before init's claim of
          # the display: before init ran (bob round 8), never the inspection's.
          # In the ring the same lines are the required evidence.
          "must_not_boot_only": ["MAINTENANCE TARGET retired", "AHCI PORT WITHDRAWN reason=retired"],
          "must_not_regex": []},
    "B": {"must": ["AHCI UNAVAILABLE", "maintenance target: none"], "must_not": NONE_PUBLISHED,
          "must_not_regex": [r"^FSD .*maintenance"], "ring": []},
    "C": {"must": ["MAINTENANCE TARGET REFUSED ambiguous-ports present=2", "maintenance target: none"],
          "must_not": NONE_PUBLISHED, "must_not_regex": [r"^FSD .*maintenance"], "ring": []},
    "D": {"must": ["BLOCK PARTITION REFUSED", "maintenance target: none"], "must_not": NONE_PUBLISHED,
          "must_not_regex": [r"^FSD .*maintenance"], "ring": []},
}
# Kernel ring records no case other than A may carry (B, C, D publish nothing).
RING_NONE_PUBLISHED = ["MAINTENANCE TARGET published", "MAINTENANCE TARGET retired", "program=maintenance-inspector"]
# `dmesg` prints `<sequence> ticks=<n|?> <level> <source>[ flag...]: <message>`
# (src/bin/dmesg.rs). A kernel serial line is closed by the log's `finish`
# (kernel_log.rs), which always sets the `inferred` flag and takes the line's
# first token as the source (`SPAWN`, `MAINTENANCE`, ...; `kernel` when the
# line starts with no token). Userspace reaches the ring only through the
# service append (syscalls.rs service_request), whose source is one of
# `service.sshd`, `service.fsd`, `service.logd` and whose flags never include
# `inferred`. So `inferred` is kernel provenance; `service.*` never is.
DMESG_RECORD = re.compile(
    r"^(\d+) ticks=(\S+) (emerg|alert|crit|err|warn|notice|info|debug) (\S+?)"
    r"((?: (?:truncated|partial|emergency|inferred|damaged))*): (.*)$")
KERNEL_FLAG = "inferred"
# The last kernel line the UART shows before init claims the display
# (sched.rs:1107, printed before USER INIT STARTED): when the ring still
# holds it, the UART (up to the claim) and the ring (from before the claim)
# together cover the whole boot, so a forbidden record cannot have been
# evicted unseen.
RING_ANCHOR = "KLOG userspace handoff retained early message"


DMESG_LOSS = re.compile(r"^# (lost \d+ overwritten records|producer contention drops=\d+)")


def ring_records(dmesg):
    """[(sequence, source, flags, message)] of a `dmesg` snapshot, in sequence order."""
    records = []
    for line in dmesg.replace("\r\n", "\n").split("\n"):
        match = DMESG_RECORD.match(line.strip())
        if match:
            records.append((int(match.group(1)), match.group(4), match.group(5).split(), match.group(6)))
    return sorted(records)


def ring_loss_notices(dmesg):
    """dmesg's own notices that records were overwritten or dropped while it read: over such
    an interval absence cannot be established."""
    return [line.strip() for line in dmesg.replace("\r\n", "\n").split("\n") if DMESG_LOSS.match(line.strip())]


def kernel_provenance(records):
    """Every kernel-originated record, damaged or not: `inferred` (a kernel serial line), never a
    `service.*` source. Negative evidence is read from all of them."""
    return [(seq, flags, message) for seq, source, flags, message in records
            if KERNEL_FLAG in flags and not source.startswith("service.")]


def kernel_records(records):
    """The complete kernel-originated records: positive evidence needs the whole message."""
    return [(seq, message) for seq, flags, message in kernel_provenance(records)
            if not {"truncated", "partial", "damaged"} & set(flags)]


def judge_ring(case, dmesg):
    """(passed, lines) for the kernel log ring of one case, read with `dmesg` in the session.

    Case A: the inspector's spawn and exit, the retirement's withdrawal and the
    retirement, each exactly one complete `kernel` record (the producer's whole
    message, not a substring), at strictly increasing sequences; the ring must
    still hold the pre-claim anchor so its coverage meets the UART's. Other
    cases: no kernel record of publication, retirement or the inspector at all.
    """
    records = ring_records(dmesg)
    provenance = kernel_provenance(records)
    kernel = kernel_records(records)
    lines = [f"{'ok     ' if records else 'MISSING'} dmesg records parsed: {len(records)} ({len(kernel)} complete kernel records)"]
    ok = bool(records)
    notices = ring_loss_notices(dmesg)
    ok &= not notices
    lines.append(f"{'FOUND  ' if notices else 'absent '} ring: loss notice (absence unestablished){': ' + '; '.join(notices) if notices else ''}")
    # The forbidden set of the UART boot phase, over every kernel record the
    # ring retained, complete or damaged: an observed forbidden phrase fails.
    forbidden = [*COMMON_MUST_NOT, *CASE_MARKERS[case]["must_not"]]
    if not CASE_MARKERS[case]["ring"]:
        forbidden = [*forbidden, *RING_NONE_PUBLISHED]
    for marker in forbidden:
        found = any(marker in m for _, _, m in provenance)
        ok &= not found
        lines.append(f"{'FOUND  ' if found else 'absent '} ring: {marker}")
    # Every case's absence claim rests on the ring still reaching back to the
    # pre-claim anchor: an evicted prefix reads as zero loss to a fresh cursor.
    anchored = any(m == RING_ANCHOR for _, m in kernel)
    ok &= anchored
    lines.append(f"{'ok     ' if anchored else 'MISSING'} ring: coverage anchor {RING_ANCHOR!r}")
    if not CASE_MARKERS[case]["ring"]:
        return ok, lines
    pids = sorted({m.group(1) for _, text in kernel for m in [RING_INSPECTOR_SPAWN.fullmatch(text)] if m})
    pid = pids[0] if len(pids) == 1 else None
    lines.append(f"{'ok     ' if pid else 'COUNT  '} ring: inspector spawned once pid={pid or pids}")
    ok &= pid is not None
    sequences = []
    for marker in CASE_MARKERS[case]["ring"]:
        marker = marker.format(pid=pid if pid else "?")
        hits = [seq for seq, m in kernel if m == marker]
        ok &= len(hits) == 1
        lines.append(f"{'once   ' if len(hits) == 1 else 'COUNT  '} ring: {marker} x{len(hits)}")
        sequences.append(hits[0] if len(hits) == 1 else None)
    for (first, a), (then, b) in zip(zip(CASE_MARKERS[case]["ring"], sequences), zip(CASE_MARKERS[case]["ring"][1:], sequences[1:])):
        ordered = a is not None and b is not None and a < b
        ok &= ordered
        lines.append(f"{'ok     ' if ordered else 'ORDER  '} ring: {first} < {then}")
    return ok, lines


CHUNK = re.compile(r"EXTERNAL OUTPUT CHUNK offset=([0-9a-f]+) data=([0-9a-f]+)")


def external_text(console):
    """The worker's output init relays on the console as hex chunks."""
    pieces = sorted((int(offset, 16), bytes.fromhex(data)) for offset, data in CHUNK.findall(console))
    return b"".join(data for _, data in pieces).decode("utf-8", "replace")


def judge(case, console, extra_must=(), after_prompt=False, dmesg=None, *, slot):
    """(passed, lines) for the raw console of one case; `extra_must` adds run-specific markers.

    Every marker is the kernel's, init's or the inspector's own console line and is
    judged on the raw serial stream only: the worker's output, which init relays as
    `EXTERNAL OUTPUT CHUNK` hex, is saved beside it but carries no lifecycle evidence.
    Case A is one total order (`CASE_A_ORDERED`) on the boot phase, each marker exactly
    once at a strictly increasing position; `after_prompt` also requires the end-of-boot
    lines once after the login prompt (a run that sent `shutdown`).
    """
    markers = CASE_MARKERS[case]
    if "ordered" in markers:
        markers = dict(markers, ordered=[m.replace("{controller}", f"00:{slot:02x}.0")
                                         for m in markers["ordered"]])
    lines = []
    ok = True
    prompt = console.find(PROMPT_MARKER)
    boot = console if prompt < 0 else console[:prompt]
    for marker in [*(COMMON_MUST if "ordered" not in markers else []), *markers["must"], *extra_must]:
        found = marker in console
        ok &= found
        lines.append(f"{'ok     ' if found else 'MISSING'} {marker}")
    if "ordered" in markers:
        positions = []
        for marker in markers["ordered"]:
            count = boot.count(marker)
            ok &= count == 1
            lines.append(f"{'once   ' if count == 1 else 'COUNT  '} {marker} x{count}")
            positions.append(boot.find(marker) if count == 1 else None)
        for (first, a), (then, b) in zip(zip(markers["ordered"], positions), zip(markers["ordered"][1:], positions[1:])):
            ordered = a is not None and b is not None and a < b
            ok &= ordered
            lines.append(f"{'ok     ' if ordered else 'ORDER  '} {first} < {then}")
        for marker in markers["unordered"]:
            found = marker in console
            ok &= found
            lines.append(f"{'ok     ' if found else 'MISSING'} {marker} (unordered)")
        if after_prompt:
            tail = "" if prompt < 0 else console[prompt:]
            for marker in markers["after_prompt"]:
                count = tail.count(marker)
                ok &= count == 1
                lines.append(f"{'once   ' if count == 1 else 'COUNT  '} {marker} after the prompt x{count}")
    # Forbidden lines are judged on the boot phase: after the prompt the
    # session's own `dmesg` echoes kernel lines back, and that phase is judged
    # through the ring snapshot instead.
    for marker in [*COMMON_MUST_NOT, *markers["must_not"], *markers.get("must_not_boot_only", [])]:
        found = marker in boot
        ok &= not found
        lines.append(f"{'FOUND  ' if found else 'absent '} {marker}")
    for pattern in markers["must_not_regex"]:
        found = re.search(pattern, boot, re.M) is not None
        ok &= not found
        lines.append(f"{'FOUND  ' if found else 'absent '} /{pattern}/")
    # Kernel lines printed during the shutdown drain reach the UART again
    # (init releases the display); scan them, after the last shell prompt.
    drain = console[console.rfind(PROMPT.decode()):] if prompt >= 0 and PROMPT.decode() in console else ""
    for marker in [*COMMON_MUST_NOT, *markers["must_not"]]:
        found = marker in drain
        ok &= not found
        lines.append(f"{'FOUND  ' if found else 'absent '} drain: {marker}")
    if dmesg is not None:
        ring_ok, ring_lines = judge_ring(case, dmesg)
        ok &= ring_ok
        lines.extend(ring_lines)
    lines.append("claim   forbidden kernel events absent from boot (UART) through the dmesg snapshot (ring) and in the UART "
                 "shutdown drain; the interval between the snapshot and the drain is not claimed")
    return ok, lines


def extract_report(text):
    """The report block of a `cat` of the report file, LF-terminated, or None."""
    lines = text.replace("\r\n", "\n").split("\n")
    try:
        start = next(i for i, line in enumerate(lines) if line.startswith("ABSD_MAINTENANCE_REPORT v"))
        end = next(i for i, line in enumerate(lines) if line == "ABSD_MAINTENANCE_REPORT_END")
    except StopIteration:
        return None
    if end < start:
        return None
    return "\n".join(lines[start:end + 1]) + "\n"


def parse_sha256sum(text):
    match = re.search(r"\b([0-9a-f]{64})\b", text)
    return match.group(1) if match else None


def parse_rc(text):
    match = re.search(r"^rc=(\d+)\s*$", text.replace("\r\n", "\n"), re.M)
    return int(match.group(1)) if match else None


# -- the local console --------------------------------------------------------

class Console:
    """One client of QEMU's serial socket; every byte read is kept in `transcript`."""

    def __init__(self, stream):
        self.stream, self.pending, self.transcript = stream, b"", bytearray()

    def send(self, data):
        self.stream.sendall(data)

    def expect(self, pattern, timeout):
        deadline = time.monotonic() + timeout
        while pattern not in self.pending:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"timed out awaiting {pattern!r}")
            ready, _, _ = select.select([self.stream], [], [], min(remaining, 5))
            if ready:
                data = self.stream.recv(65536)
                if not data:
                    raise ConnectionError("serial console closed")
                self.pending += data
                self.transcript += data
        at = self.pending.index(pattern) + len(pattern)
        result, self.pending = self.pending[:at], self.pending[at:]
        return result

    def command(self, text, timeout=60):
        """Runs one line in the authenticated shell; returns its output without the echo."""
        self.send(text.encode() + b"\r")
        raw = self.expect(PROMPT, timeout)[:-len(PROMPT)]
        echo_end = raw.find(b"\r\n")
        body = raw[echo_end + 2:] if echo_end >= 0 else raw
        return body.decode("utf-8", "replace").replace("\r\n", "\n")

    def login(self, token, timeout):
        self.expect(b"operator token: ", timeout)
        self.send(token + b"\r")
        self.expect(b"Signed in.", 60)
        self.expect(PROMPT, 60)


def connect(path, timeout=60):
    deadline = time.monotonic() + timeout
    while True:
        try:
            stream = socket.socket(socket.AF_UNIX)
            stream.connect(str(path))
            return stream
        except OSError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.2)


def read_token(path):
    token = pathlib.Path(path).read_bytes().strip()
    if len(token) != 32 or any(c not in b"0123456789abcdef" for c in token):
        sys.exit("token file must hold the enrolled 32-character token")
    return token


# The one QEMU the evidence class names: the AMD-Vi backend's registered
# IVRS quirk and `dma-remap=on` were observed on 10.2.1 and nothing else.
QEMU_REQUIRED = (10, 2, 1)
# `shutdown` ends the boot through the debug-exit device with the kernel's
# halt code 1, which QEMU returns as (1 << 1) | 1 = 3 (src/main.rs exit_qemu;
# boot_operator_supervisor.py reads 3 as "the machine halted"). Any other
# status, and any signal (negative), is not an orderly halt.
HALT_STATUS = 3


def qemu_version(qemu):
    return subprocess.run([qemu, "--version"], check=True, capture_output=True, text=True).stdout.splitlines()[0]


def qemu_version_ok(text, required=QEMU_REQUIRED):
    """True only for exactly the required release, parsed from `--version`'s first line."""
    match = re.search(r"QEMU emulator version (\d+)\.(\d+)\.(\d+)", text)
    return match is not None and tuple(int(part) for part in match.groups()) == required


def halt_check(returncode):
    """(ok, line) for how QEMU ended after `shutdown`."""
    if returncode is None:
        return False, "FAILED  shutdown: QEMU still running after 180 s"
    if returncode == HALT_STATUS:
        return True, f"ok      shutdown: QEMU exited with the halt status {returncode}"
    if returncode < 0:
        return False, f"FAILED  shutdown: QEMU killed by signal {-returncode}"
    return False, f"FAILED  shutdown: QEMU exited status={returncode}, not the halt status {HALT_STATUS}"


# -- subcommands --------------------------------------------------------------

def host_scripts():
    sys.path.insert(0, str(HERE))
    import absd_fs  # noqa: E402
    import storage_fence_host  # noqa: E402
    import storage_fence_state  # noqa: E402
    return absd_fs, storage_fence_host, storage_fence_state


def host_view(image, fs, fence_host, fence_state):
    """The report lines the host derives from a dirty operator image."""
    image = pathlib.Path(image)
    region = fs.fs_region(image, image.stat().st_size // SECTOR)
    selected = fs.select(region)
    raw = region.read(selected["seq"] % 2)
    digest = fs.superblock(raw, selected["seq"] % 2, selected["geometry"])["digest"].hex()
    tree = fs.tree(region, selected)
    record = tree.get(SENTINEL_PATH)
    if record is None:
        raise SystemExit(f"{image}: no {SENTINEL_PATH}")
    data = fs.content(region, selected, record)
    _, marker = fence_host.marker(image)
    return {"selected": f"selected fs={selected['fs_id']} seq={selected['seq']} image={digest}",
            "guard": f"guard {fence_state.parse(marker)}",
            "file": f"file path={SENTINEL_PATH} size={len(data)} sha256={hashlib.sha256(data).hexdigest()}",
            "sentinel": data.decode("utf-8", "replace")}


def ssh_command(key, port, command):
    return ["ssh", "-i", str(key), "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=10", "-p", str(port),
            "operator@127.0.0.1", command]


def cmd_target(args):
    fs, fence_host, fence_state = host_scripts()
    out, disk = pathlib.Path(args.out).resolve(), pathlib.Path(args.disk).resolve()
    disk.mkdir(parents=True, exist_ok=True)
    for name in ("dirty.img", "target.img", "target.json"):
        if (disk / name).exists():
            sys.exit(f"{disk / name}: fresh construction requires unused output paths")
    dirty = disk / "dirty.img"
    shutil.copyfile(out / "absd-operator.img", dirty)
    endpoint = subprocess.run([sys.executable, str(HERE / "operator_image.py"), "endpoint",
                               str(out / "absd-operator.img")], check=True, capture_output=True, text=True)
    guest, guest_port = endpoint.stdout.split()
    net = ".".join(guest.split(".")[:3]) + ".0/24"
    sentinel = f"slice1 sentinel {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}\n"
    argv = served_qemu([args.qemu, "-cpu", "max,vendor=GenuineIntel,+rdrand", "-rtc", "base=utc", "-m", "512M",
            "-cdrom", str(out / "absd-operator.iso"), "-drive", f"file={dirty},format=raw,if=ide,index=0",
            "-netdev", f"user,id=n0,net={net},hostfwd=tcp:127.0.0.1:{args.port}-{guest}:{guest_port}",
            "-device", "e1000,netdev=n0", "-display", "none",
            "-serial", f"file:{disk / 'target-boot.console.log'}",
            "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04"])
    (disk / "target-boot.cmd").write_text(" ".join(argv) + "\n")
    process = subprocess.Popen(argv)
    try:
        deadline = time.monotonic() + args.timeout
        while True:
            if process.poll() is not None:
                sys.exit(f"QEMU ended before SSH answered (status {process.returncode})")
            if subprocess.run(ssh_command(args.key, args.port, "echo ready"), capture_output=True).returncode == 0:
                break
            if time.monotonic() > deadline:
                sys.exit("SSH did not answer in time")
            time.sleep(5)
        write = f"printf '%s\\n' '{sentinel.strip()}' > {SENTINEL_PATH} && sync && cat {SENTINEL_PATH}"
        shown = subprocess.run(ssh_command(args.key, args.port, write), check=True, capture_output=True, text=True)
        if shown.stdout != sentinel:
            sys.exit(f"sentinel read back {shown.stdout!r}, wrote {sentinel!r}")
    finally:
        # The interruption: the machine is killed with its generation open,
        # by the PID of the child this process started, nothing else.
        if process.poll() is None:
            process.kill()
            process.wait()
    print(f"TARGET INTERRUPTED qemu_status={process.returncode}")
    view = host_view(dirty, fs, fence_host, fence_state)
    if view["guard"] != "guard dirty":
        sys.exit(f"the interrupted image is not dirty: {view['guard']}")
    if view["sentinel"] != sentinel:
        sys.exit("the host does not read the sentinel back")
    os.chmod(dirty, 0o444)
    sectors = dirty.stat().st_size // SECTOR
    geometry = layout(sectors)
    target = disk / "target.img"
    with open(target, "wb") as handle:
        handle.truncate(geometry["disk_sectors"] * SECTOR)
    subprocess.run(["sgdisk", "--clear", "--set-alignment=2048", f"--disk-guid={DISK_GUID}",
                    f"--new=1:{geometry['first_lba']}:{geometry['last_lba']}", f"--typecode=1:{ABSD_TYPE}",
                    f"--partition-guid=1:{PARTITION_GUID}", "--change-name=1:absd-state", str(target)],
                   check=True, capture_output=True, text=True)
    with open(target, "r+b") as handle, open(dirty, "rb") as source:
        handle.seek(geometry["first_lba"] * SECTOR)
        shutil.copyfileobj(source, handle)
        handle.seek(SECTOR)
        if handle.read(8) != b"EFI PART":
            sys.exit("sgdisk left no GPT header at LBA 1")
    os.chmod(target, 0o444)
    record = {"disk_guid": DISK_GUID, "partition_guid": PARTITION_GUID, "type_guid": ABSD_TYPE,
              "first_lba": geometry["first_lba"], "sectors": geometry["sectors"],
              "disk_sectors": geometry["disk_sectors"], "serial": TARGET_SERIAL,
              "dirty_sha256": sha256_file(dirty), "target_sha256": sha256_file(target),
              "sentinel": sentinel, "source": str(out / "absd-operator.img"),
              "host_view": {k: view[k] for k in ("selected", "guard", "file")}}
    (disk / "target.json").write_text(json.dumps(record, indent=1, sort_keys=True) + "\n")
    for key in ("partition_guid", "disk_guid", "first_lba", "sectors", "dirty_sha256", "target_sha256"):
        print(f"TARGET {key}={record[key]}")
    print(f"TARGET {view['selected']}")
    print(f"TARGET {view['file']}")


def cmd_iso(args):
    kernel, platform = pathlib.Path(args.kernel).resolve(), pathlib.Path(args.platform).resolve()
    ram = pathlib.Path(args.ram).resolve() / "absd-operator.img"
    elves = {name: platform / name for name in ("sshd.elf", "absd-fsd.elf", "absd-logd.elf", "maintenance-inspector.elf")}
    for path in [ram, *elves.values()]:
        if not path.is_file():
            sys.exit(f"{path}: missing")
    word = menu_word(args.partition, args.slot)
    with tempfile.TemporaryDirectory(prefix="maintenance-native-") as work:
        empty = pathlib.Path(work) / "input-empty.bin"
        empty.write_bytes(b"")
        # The shared policy adds this fixture's QEMU-only containment feature
        # while retaining the supported ABI, RAM module and no disk selection.
        command = [*kernel_make(), "--contain-qemu-fixture", "--no-print-directory", "-C", str(kernel), "durable-iso", "DURABLE_STEP=0",
                   "ABSD_FORMAT_IMPORT=", f"EXTERNAL_USER_ELF={elves['sshd.elf']}", f"EXTERNAL_INPUT={empty}",
                   "EXTERNAL_READER_ELF=", "EXTERNAL_READER_INPUT=", f"DURABLE_OPTIONS={word}",
                   f"FILE_SERVER_ELF={elves['absd-fsd.elf']}", f"LOGD_ELF={elves['absd-logd.elf']}", "LOGD_FAULT=0",
                   f"MAINTENANCE_INSPECTOR_ELF={elves['maintenance-inspector.elf']}", "ABSD_LOCAL_CONSOLE=1",
                   f"DURABLE_MODULE={ram}", "BLOCK_SELECT="]
        # The RAM module the ISO must carry: this source, selected before make.
        ram_sha256 = sha256_file(ram)
        # Freshness: clear make's fixed outputs first and keep inherited
        # dry-run/question/touch MAKEFLAGS out, so an ISO there afterwards
        # was written by this build. The build-tree lock keeps cooperating
        # builders out from the clear through the read (advisory: not a
        # defence against writers that do not take it).
        built = kernel / "build/durable/absd-durable-0.iso"
        env = {key: value for key, value in os.environ.items() if key not in ("MAKEFLAGS", "MFLAGS", "GNUMAKEFLAGS")}
        with va.build_tree_lock(kernel):
            for path in (built, pathlib.Path(str(built) + ".kernel.debug"), pathlib.Path(str(built) + ".kernel.json")):
                path.unlink(missing_ok=True)
            shutil.rmtree(kernel / "build/durable/iso-0", ignore_errors=True)
            subprocess.run(command, check=True, env=env)
            if built.is_symlink() or not built.is_file():
                sys.exit(f"{built}: make reported success but this build wrote no ISO")
            data = built.read_bytes()
        check_built_iso(built, word, data)
        check_ram_member(kernel, data, ram_sha256, pathlib.Path(work))
    out = pathlib.Path(args.out).resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    # Continuity: write exactly the validated bytes and report their digest.
    try:
        validated = va.admit(data, out, carry_record=False)
    except va.Refused as error:
        sys.exit(str(error))
    print(f"ISO {out} sha256={validated}")
    print(f"ISO word: {word}")
    print(f"ISO module: {ram} sha256={ram_sha256}")


def check_ram_member(kernel, data, ram_sha256, work):
    """The ISO's boot/absd-operator.img must be the selected RAM source as
    the kernel's ram_module.py stages it: its recovered source digest (or,
    for an unmarked legacy source copied unchanged, its own digest) is the
    source's."""
    try:
        (member,) = ob.iso_files(data, "boot/absd-operator.img")
    except ob.BindingError as error:
        sys.exit(f"maintenance ISO RAM module member: {error}")
    if member[:8] == b"ABSDLAY1":
        spec = importlib.util.spec_from_file_location("kernel_ram_module", kernel / "scripts" / "ram_module.py")
        ram_module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(ram_module)
        staged = work / "ram-member.img"
        staged.write_bytes(member)
        try:
            found = ram_module.source_digest(staged)
        except ValueError as error:
            sys.exit(f"maintenance ISO RAM module member: {error}")
    else:
        found = hashlib.sha256(member).hexdigest()
    if found != ram_sha256:
        sys.exit(f"maintenance ISO RAM module member carries {found}, not the selected source {ram_sha256}")
    return found


def check_built_iso(built, word, data=None):
    """This ISO's boot contract: its grub.cfg is exactly the recipe's commands
    for step 0, this menu word, no disk selection and the RAM module."""
    data = built.read_bytes() if data is None else data
    return ob.validate_durable_grub(ob.iso_payload(data)[1], 0, word,
                                    block_select="", operator_module=True)


def cmd_run(args):
    run_dir = pathlib.Path(args.run).resolve()
    if run_dir.exists() and any(run_dir.iterdir()):
        sys.exit(f"{run_dir}: not empty")
    run_dir.mkdir(parents=True, exist_ok=True)
    version = qemu_version(args.qemu)
    if not qemu_version_ok(version) and not args.any_qemu:
        sys.exit(f"needs QEMU {'.'.join(map(str, QEMU_REQUIRED))} exactly (amd-iommu dma-remap=on, the registered IVRS quirk): {version}")
    token = read_token(args.token)
    target = pathlib.Path(args.target).resolve() if args.case != "B" else None
    before = sha256_file(target) if target else None
    argv = qemu_argv(args.qemu, args.case, pathlib.Path(args.iso).resolve(), target, run_dir, args.slot)
    checks = []
    with open(run_dir / "cmd.txt", "w") as record:
        record.write(f"qemu {version}\ncase {args.case}\niso {sha256_file(args.iso)}  {args.iso}\n")
        if target:
            record.write(f"target-before {before}  {target}\n")
        record.write(" ".join(argv) + "\n")
    process = subprocess.Popen(argv, stderr=open(run_dir / "qemu.stderr", "wb"))
    console = None
    dmesg = None
    try:
        console = Console(connect(run_dir / "console.sock"))
        console.login(token, args.timeout)
        checks.append("ok      local console: authenticated operator")
        if args.case == "A":
            shown = console.command(f"cat {REPORT_PATH}")
            report = extract_report(shown)
            if report is None:
                checks.append("FAILED  report fetched: no ABSD_MAINTENANCE_REPORT block")
            else:
                (run_dir / "report.txt").write_text(report)
                checks.append(f"ok      report fetched: {len(report)} bytes")
                guest = parse_sha256sum(console.command(f"sha256sum {REPORT_PATH}"))
                host = hashlib.sha256(report.encode()).hexdigest()
                checks.append(f"{'ok     ' if guest == host else 'FAILED '} report digest guest={guest} host={host}")
                rc = parse_rc(console.command(f"echo forged > {REPORT_PATH}; echo rc=$?"))
                checks.append(f"{'ok     ' if rc not in (None, 0) else 'FAILED '} forged write refused rc={rc}")
                again = parse_sha256sum(console.command(f"sha256sum {REPORT_PATH}"))
                checks.append(f"{'ok     ' if again == guest else 'FAILED '} report unchanged after the refused write")
        else:
            listing = console.command("ls /var/maintenance; echo rc=$?")
            rc = parse_rc(listing)
            absent = rc not in (None, 0) and "report.txt" not in listing
            checks.append(f"{'ok     ' if absent else 'FAILED '} /var/maintenance absent from the session rc={rc}")
        alive = console.command("echo ram-service-alive > /home/operator/alive.txt; cat /home/operator/alive.txt")
        checks.append(f"{'ok     ' if alive.strip() == 'ram-service-alive' else 'FAILED '} RAM service writable: {alive.strip()!r}")
        # The kernel's own record of what it did after init claimed the display.
        dmesg = console.command("dmesg --trace", timeout=120)
        (run_dir / "dmesg.txt").write_text(dmesg)
        checks.append(f"{'ok     ' if ring_records(dmesg) else 'FAILED '} dmesg: {len(ring_records(dmesg))} records")
        console.send(b"shutdown\r")
        deadline = time.monotonic() + 180
        while process.poll() is None and time.monotonic() < deadline:
            try:
                console.expect(b"\n", 5)
            except (TimeoutError, ConnectionError):
                pass
        checks.append(halt_check(process.poll())[1])
    except (TimeoutError, ConnectionError, OSError) as error:
        checks.append(f"FAILED  session: {error}")
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
        if console is not None:
            (run_dir / "session.txt").write_bytes(console.transcript)
    time.sleep(0.5)
    text = (run_dir / "console.log").read_text("utf-8", "replace")
    (run_dir / "external.txt").write_text(external_text(text))
    extra = [] if args.case == "A" else ["SERVED SHUTDOWN action=halt"]
    if args.case == "A" and args.partition:
        extra.append(f"BLOCK PARTITION guid={args.partition.lower()}")
    passed, lines = judge(args.case, text, extra, slot=args.slot, after_prompt=args.case == "A", dmesg=dmesg if dmesg is not None else "")
    if target:
        after = sha256_file(target)
        same = after == before
        passed &= same
        checks.append(f"{'ok     ' if same else 'FAILED '} target image unchanged sha256={after}")
    passed &= all(line.startswith("ok") for line in checks)
    verdict = ["PASS" if passed else "FAIL", f"case {args.case}", "", "console:", *lines, "", "session:", *checks, ""]
    (run_dir / "verdict.txt").write_text("\n".join(verdict))
    print("\n".join(verdict))
    sys.exit(0 if passed else 1)


def cmd_compare(args):
    fs, fence_host, fence_state = host_scripts()
    view = host_view(args.dirty, fs, fence_host, fence_state)
    report = pathlib.Path(args.report).read_text()
    expected = [view["selected"], view["guard"], view["file"], "target_writes=0 target_flushes=0"]
    if args.target_json:
        record = json.loads(pathlib.Path(args.target_json).read_text())
        expected.insert(0, f"partition first_lba={record['first_lba']} sectors={record['sectors']} "
                           f"disk_guid={record['disk_guid'].lower()} "
                           f"partition_guid={record['partition_guid'].lower()}")
    lines = report.split("\n")
    ok = True
    for line in expected:
        found = line in lines
        ok &= found
        print(f"{'ok     ' if found else 'MISSING'} {line}")
    framed = lines[0].startswith("ABSD_MAINTENANCE_REPORT v") and "ABSD_MAINTENANCE_REPORT_END" in lines
    ok &= framed
    print(f"{'ok     ' if framed else 'FAILED '} report framed")
    print("PASS" if ok else "FAIL")
    sys.exit(0 if ok else 1)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    t = sub.add_parser("target", help="make the dirty GPT fixture target from an operator image")
    t.add_argument("--out", required=True, help="operator_image.py output (absd-operator.iso and .img)")
    t.add_argument("--key", required=True, help="SSH private key the image's authorized_keys admits")
    t.add_argument("--disk", required=True, help="output directory: dirty.img, target.img, target.json")
    t.add_argument("--qemu", default="qemu-system-x86_64")
    t.add_argument("--port", type=int, default=2222)
    t.add_argument("--timeout", type=int, default=600)
    t.set_defaults(func=cmd_target)
    i = sub.add_parser("iso", help="build one fixture ISO for a maintenance-partition GUID")
    i.add_argument("--kernel", required=True)
    i.add_argument("--platform", required=True)
    i.add_argument("--ram", required=True, help="operator_image.py output built with --maintenance-inspector")
    i.add_argument("--partition", default=PARTITION_GUID, help=f"default {PARTITION_GUID}; D uses {WRONG_PARTITION_GUID}")
    i.add_argument("--out", required=True)
    i.set_defaults(func=cmd_iso)
    r = sub.add_parser("run", help="boot one case and judge it")
    r.add_argument("--case", required=True, choices=CASES)
    r.add_argument("--iso", required=True)
    r.add_argument("--target", help="disk/target.img (cases A, C, D)")
    r.add_argument("--token", required=True, help="the RAM image's local console token file")
    r.add_argument("--run", required=True, help="empty output directory")
    r.add_argument("--partition", default=PARTITION_GUID, help="the GUID case A must publish")
    r.add_argument("--qemu", default="qemu-system-x86_64")
    r.add_argument("--timeout", type=int, default=900, help="seconds until the login prompt")
    r.add_argument("--any-qemu", action="store_true", help="skip the exact 10.2.1 check (evidence is then not Q10)")
    r.set_defaults(func=cmd_run)
    for command in (i, r):
        command.add_argument("--slot", required=True, type=int, choices=range(1, 32),
                             help="free q35 PCI slot in decimal, identical for iso and run")
    c = sub.add_parser("compare", help="check a fetched report against the dirty image")
    c.add_argument("--dirty", required=True)
    c.add_argument("--report", required=True)
    c.add_argument("--target-json", help="disk/target.json, to check the partition line too")
    c.set_defaults(func=cmd_compare)
    args = parser.parse_args(argv)
    if args.command == "run" and args.case != "B" and not args.target:
        parser.error(f"case {args.case} needs --target")
    args.func(args)


if __name__ == "__main__":
    main()
