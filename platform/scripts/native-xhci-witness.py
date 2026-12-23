#!/usr/bin/env python3
"""Drive and observe the C8 USB audio, mouse and keyboard recovery fixture."""
import json
import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

JOURNAL = ("/var/log/journal/current.0", "/var/log/journal/current")
ACTIVE = rb"USB PCM ACTIVE generation=(\d+) slot=(\d+)"
FENCE = rb"USB PCM FENCED generation=(\d+) slot=(\d+) reason=(\S+) submitted_frames=(\d+) discarded_frames=(\d+)"
SETTLED = rb"USB PCM DEVICE-REPORTED assumption=DEVICE-TRUST boundary=set-tr-dequeue slot=(\d+) completed_packets=(\d+) missed_packets=(\d+) underruns=(\d+) pending_packets=(\d+)"
IDLE = rb"USB PCM IDLE slot=(\d+) dci=(\d+)"
BANNER = b"\r\nConsole 1. Press Ctrl-] then ? for console options.\r\n"
PROMPT = re.escape(BANNER + b"absd$ ")
RESTORED = b"LOCAL GRAPHICAL INTERRUPT RESTORED\r\n"
HISTORY_START = (b"absd$ why sound\r\nsound: foreground graphical lease required; device ready\r\n"
                 b"absd$ echo seat-before-tone\r\nseat-before-tone\r\n")
EXPECTED_ERRORS = (
    b"R4 TONE SUBMIT FAILED error=-116\r\n",
    b"R4 TONE FAILED status=130\r\n",
)
TONE_DISTRESS = rb"R4 TONE (SUBMIT FAILED|FAILED)"
BOUND = rb"XHCI SLOT BOUND slot=(\d+) port=(\d+) address=\d+ class="
SHUTDOWN = rb"SERVED SHUTDOWN action=halt worker_status=0 file_server_status=0 orphans_reaped=\d+ drained=true"


def boot_id(serial):
    ids = set(re.findall(rb"(?m)^LOGD READY boot=([0-9a-f]{32}) ", serial))
    if len(ids) != 1:
        raise ValueError("expected one current journal boot identity")
    return ids.pop()


def console_view(data, revoke_start, *, final=False):
    """Hide proven redraw history and the first expected revoke response.

    Keep byte offsets usable across live reads. A redraw re-emits the stored
    shell bytes, then the console banner. Presentation markers are outside
    that history. A partial copy is held back until its banner arrives.
    """
    view = bytearray(data)

    def hide(start, end):
        view[start:end] = bytes(end - start)

    start = data.find(HISTORY_START)
    if start >= 0:
        cursor = start + len(HISTORY_START)
        live_start = start
        history = b""
        while (copy := data.find(HISTORY_START, cursor)) >= 0:
            prior = history + data[live_start:copy]
            end = data.find(BANNER, copy)
            if end < 0:
                if not final and (prior + BANNER).startswith(data[copy:]):
                    hide(copy, len(data))
                break
            cursor = end + len(BANNER)
            if data[copy:end] != prior:
                # An unknown redraw cannot establish a fresh response.
                raise ValueError(f"console history disagrees at byte {copy}")
            hide(copy, end)
            history = prior
            live_start = cursor
            if data.startswith(RESTORED, live_start):
                live_start += len(RESTORED)

    if revoke_start is not None:
        restored = data.find(RESTORED, revoke_start)
        if restored >= 0 or not final:
            end = len(data) if restored < 0 else restored
            cursor = revoke_start
            for response in EXPECTED_ERRORS:
                at = view.find(response, cursor, end)
                if at >= 0:
                    hide(at, at + len(response))
                    cursor = at + len(response)
    return bytes(view)


def distress(data, patterns, revoke_start=None, *, final=False):
    for pattern in patterns:
        # Only the exact fixture failures qualify for a presentation exception.
        if pattern == TONE_DISTRESS and revoke_start is not None:
            view = console_view(data, revoke_start, final=final)
            scanned = view if final else view[:view.rfind(b"\n") + 1]
        else:
            scanned = data
        if re.search(pattern, scanned):
            return pattern
    return None


def records(data, boot):
    """Use full kernel J1 records from this boot and their persisted sequence."""
    result = {}
    for line in data.split(b"\n")[:-1]:
        parts = line.split(b" ", 8)
        if len(parts) != 9 or parts[:2] != [b"J1", boot] or parts[5] != b"kernel":
            continue
        sequence = int(parts[2])
        if sequence in result and result[sequence][1] != line:
            raise ValueError(f"conflicting journal sequence {sequence}")
        result[sequence] = parts[8], line
    return [(sequence, *result[sequence]) for sequence in sorted(result)]


def newer(entries, after, pattern):
    for sequence, text, _ in entries:
        match = re.fullmatch(pattern, text)
        if sequence > after and match:
            return (sequence, *map(int, match.groups()))
    return None


def mouse_retirement(entries, after, slot, port):
    receipt = (rb"XHCI SLOT DMA slot=%d set=(\d+) evidence=DEVICE-REPORTED "
               rb"assumption=DEVICE-TRUST boundary=disable reuse=controller-pool") % slot
    dma = newer(entries, after, receipt)
    if dma is None:
        return None
    retired = newer(entries, dma[0], rb"XHCI SLOT RETIRED slot=%d port=%d class=mouse" % (slot, port))
    if retired is not None:
        return retired[0], dma[1]


def keyboard_dma(entries, after, rebound, old_set):
    sequence, generation, _ = rebound
    reclaim = (rb"USB KEYBOARD RECLAIM generation=%d stop=enforced r3=confirmed set=%d "
               rb"reset=1 halted=1 bme-readback=clear") % (generation, old_set)
    fresh = (rb"USB KEYBOARD DMA generation=%d stop=device-reported old=retained old-set=%d "
             rb"pool=fresh set=(\d+) remaining=\d+ reset=1 halted=1 bme-readback=clear") % (generation, old_set)
    prior = [entry for entry in entries if entry[0] < sequence]
    kept = newer(prior, after, fresh)
    return newer(prior, after, reclaim) is not None or (kept is not None and kept[1] != old_set)


def active(entries, after, slot):
    for sequence, text, _ in entries:
        match = re.fullmatch(ACTIVE, text)
        if sequence > after and match and int(match[2]) == slot and int(match[1]) > 0:
            return sequence, int(match[1])
    return None


def retirement(entries, after, generation, slot, reason):
    fence = None
    settled = None
    for sequence, text, _ in entries:
        if sequence <= after:
            continue
        match = re.fullmatch(FENCE, text)
        if match and (int(match[1]), int(match[2])) == (generation, slot):
            actual = match[3].decode()
            if actual != reason:
                raise ValueError(f"generation {generation} closed {actual}, expected {reason}")
            fence = int(match[4]), int(match[5])
        match = re.fullmatch(SETTLED, text)
        if fence and match and int(match[1]) == slot:
            settled = tuple(int(value) for value in match.groups()[1:])
        match = re.fullmatch(IDLE, text)
        if settled and match and int(match[1]) == slot:
            return sequence, (*fence, *settled, int(match[2]))
    return None


def pcm_extent(size):
    if size == 0:
        return 0  # QEMU buffers the header until its first write.
    if size < 44 or (size - 44) % 4:
        raise ValueError(f"incomplete WAV extent {size}")
    return size - 44


class Journal:
    """Read only journal blocks from an unchanged committed FSD generation."""

    def __init__(self, disk):
        sys.path.insert(0, str(disk.parent / "support"))
        import absd_fs
        import absd_image

        layout = absd_image.parse_layout(disk, disk.stat().st_size // 512)
        region = absd_image.region_of_kind(layout, absd_image.KIND_FS)
        self.sectors = region.sectors
        self.first = region.first
        self.disk = disk
        self.fs = absd_fs
        self.fd = None
        self.last_refusal = None

    def read(self, lba, count=1):
        if not 0 <= lba <= self.sectors - count:
            raise self.fs.Refused("read outside filesystem region")
        data = os.pread(self.fd, count * 512, (self.first + lba) * 512)
        if len(data) != count * 512:
            raise self.fs.Refused("short journal snapshot read")
        return data

    def snapshot(self, paths=JOURNAL):
        with self.disk.open("rb") as disk:
            self.fd = disk.fileno()
            try:
                before = self.read(0, 2)
                image = self.fs.select(self)
                if image is None:
                    return b""
                files = self.fs.tree(self, image)
                data = b"".join(
                    self.fs.content(self, image, files[path]) for path in paths if path in files
                )
                if self.read(0, 2) != before:
                    raise self.fs.Refused("filesystem committed during journal read")
                self.last_refusal = None
                return data
            except self.fs.Refused as error:
                self.last_refusal = error
                return b""
            finally:
                self.fd = None


class Observer:
    def __init__(self, stage):
        self.stage = stage
        self.serial = stage / "serial.log"
        self.wave = stage / "output.wav"
        self.control = stage / "control.log"
        self.patterns = (stage / "native-distress.pattern").read_bytes().splitlines()
        self.journal = None
        self.revoke_start = None

    def note(self, detail):
        with self.control.open("a") as log:
            print(time.monotonic_ns(), detail, file=log, flush=True)

    def console(self, *args):
        self.note(f"console {args!r}")
        subprocess.run(
            [sys.executable, "-B", "-I", str(self.stage / "native-control.py"), str(self.stage), *args],
            check=True, timeout=50,
        )

    def wait(self, label, witness, duration=20):
        deadline = time.monotonic() + duration
        while True:
            self.check_serial()
            result = witness()
            if result is not None:
                self.note(f"{label} witnessed")
                return result
            if time.monotonic() >= deadline or (self.stage / "qemu.status").exists():
                snapshot = self.journal.last_refusal if self.journal else None
                raise RuntimeError(f"missing {label}, last journal snapshot refusal={snapshot}")
            time.sleep(0.05)

    def check_serial(self):
        raw = self.serial.read_bytes()
        refuse = distress(raw, self.patterns, self.revoke_start)
        if refuse:
            raise RuntimeError(f"serial distress: {refuse!r}")
        return console_view(raw, self.revoke_start)

    def serial_wait(self, label, pattern, start=0, duration=20):
        return self.wait(label, lambda: re.search(pattern, self.check_serial()[start:]), duration)

    def journal_wait(self, label, witness, duration=20, after=0):
        def current():
            entries = records(self.journal.snapshot(), self.boot)
            result = witness(entries)
            if result is not None:
                for sequence, _, raw in entries:
                    if after < sequence <= result[0]:
                        self.note(f"{label} {raw.decode('ascii')}")
            return result
        return self.wait(label, current, duration)

    def journal_cursor(self):
        return self.journal_wait("journal cursor",
                                 lambda entries: (entries[-1][0],) if entries else None,
                                 after=sys.maxsize)[0]

    def command(self, command, expected, *, wait_for_prompt=False):
        start = self.serial.stat().st_size
        self.console("serial", command, "--expect", expected)
        response = self.serial_wait(command, re.escape(expected.encode()), start)
        if wait_for_prompt:
            self.serial_wait(f"{command} prompt", rb"absd\$ ", start + response.end())

    def seat(self, label):
        start = self.serial.stat().st_size
        self.console("type", f"echo {label}")
        self.serial_wait(label, rb"\n" + label.encode() + rb"\r\nabsd\$ ", start)

    def extent(self):
        return pcm_extent(self.wave.stat().st_size) if self.wave.exists() else 0

    def mark(self, label):
        extent = self.extent()
        self.note(f"{label} pcm_bytes={extent}")
        return extent

    def wav_progress(self, label, baseline, frames):
        def enough():
            extent = self.extent()
            return extent if extent >= baseline + 4 * frames else None
        self.wait(label, enough, 10)

    def check_kvm(self):
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(5)
            sock.connect(str(self.stage / "qmp.sock"))
            with sock.makefile("rb") as replies:
                if "QMP" not in json.loads(replies.readline()):
                    raise RuntimeError("missing QMP greeting")
                for command in ("qmp_capabilities", "query-kvm"):
                    sock.sendall(json.dumps({"execute": command}).encode() + b"\r\n")
                    for line in replies:
                        reply = json.loads(line)
                        if "error" in reply:
                            raise RuntimeError(reply["error"])
                        if "return" in reply:
                            break
                    else:
                        raise RuntimeError(f"QMP closed during {command}")
        if reply["return"] != {"enabled": True, "present": True}:
            raise RuntimeError(f"KVM inactive: {reply}")
        self.note("KVM ACTIVE")

    def setup(self):
        self.check_kvm()
        self.serial_wait("PCM readiness", rb"PCM DEVICE READY s16 stereo 48000", duration=120)
        self.serial_wait("operator prompt", rb"operator token: ", duration=120)
        raw = self.check_serial()
        self.boot = boot_id(raw)
        bindings = [re.findall(rb"(?m)^" + BOUND + kind + rb"$", raw)
                    for kind in (b"iso-out", b"mouse", b"keyboard")]
        if not all(len(matches) == 1 for matches in bindings):
            raise RuntimeError(f"missing or ambiguous initial xHCI bindings: {bindings!r}")
        (self.slot, _), (self.mouse_slot, self.mouse_port), (_, self.keyboard_port) = (
            tuple(map(int, matches[0])) for matches in bindings)
        if len({int(matches[0][0]) for matches in bindings}) != 3:
            raise RuntimeError("audio, mouse and keyboard share a slot")
        if not (b"AMDVI OPERATOR unit=enabled" in raw and b"USB MOUSE READY" in raw
                and b"USB KEYBOARD READY" in raw
                and re.search(rb"(?m)^DMA CONTAIN pci=00:08.0 driver=xhci domain=\d+ "
                              rb"scope=ok pages=\d+ interrupts=vector-d0-only$", raw)):
            raise RuntimeError("missing contained xHCI and input readiness receipts")
        self.journal = Journal(self.stage / "served.img")
        self.console("login")
        self.command("why sound", "\nsound: foreground graphical lease required; device ready\r\n")
        self.seat("seat-before-tone")

    def tones(self):
        before_a = self.mark("before-a")
        before_lease = self.journal_cursor()
        start = self.serial.stat().st_size
        self.command("graphical fg-demo a", "R4 TONE ACTIVE hz=480 planned_frames=960000")
        act_a, gen_a = self.journal_wait("a-active", lambda entries: active(entries, before_lease, self.slot), after=before_lease)
        self.wav_progress("A backend PCM", before_a, 12000)
        self.mark("a-before-revoke")
        if b"R4 TONE FINISHED hz=480" in self.check_serial()[start:]:
            raise RuntimeError("A finished before revoke")
        self.revoke_start = self.serial.stat().st_size
        self.note(f"a-revoke-request serial_offset={self.revoke_start}")
        self.console("interrupt")
        idle_a, receipt_a = self.journal_wait("a-idle", lambda entries: retirement(
            entries, act_a, gen_a, self.slot, "revoked"), after=act_a)
        self.mark("quiet-begin")
        self.command("echo tone-a-status=$?", "\ntone-a-status=130\r\nabsd$ ")
        self.command("why graphical", "\nfg-demo: display authority revoked (forced end) (status 130)\r\n",
                     wait_for_prompt=True)
        time.sleep(2)
        self.mark("quiet-end")
        self.seat("seat-before-b")
        self.mark("before-b")

        start = self.serial.stat().st_size
        self.command("graphical fg-demo b", "R4 TONE ACTIVE hz=800 planned_frames=96000")
        act_b, gen_b = self.journal_wait("b-active", lambda entries: active(entries, idle_a, self.slot), after=idle_a)
        if gen_b <= gen_a:
            raise ValueError(f"generation did not increase: {gen_a} to {gen_b}")
        finish = self.serial_wait("B finish", rb"R4 TONE FINISHED hz=800 submitted_frames=96000", start)
        self.serial_wait("B console restored", PROMPT, start + finish.end())
        _, receipt_b = self.journal_wait("b-idle", lambda entries: retirement(
            entries, act_b, gen_b, self.slot, "lease-ended"), after=act_b)
        if not (receipt_a[0] < 960000 and receipt_b[0] == 96000 and receipt_a[-1] == receipt_b[-1]):
            raise ValueError(f"inconsistent A/B retirement receipts: {receipt_a!r}, {receipt_b!r}")
        for frames, discarded, completed, missed, _, pending, _ in (receipt_a, receipt_b):
            if not (completed > 0 and 0 <= discarded < 48
                    and frames - discarded == 48 * (completed + missed + pending)):
                raise ValueError("inconsistent PCM packet accounting")
        self.mark("after-b")
        self.command("echo tone-b-status=$?", "\ntone-b-status=0\r\nabsd$ ")

    def hotplug(self, name, arguments):
        self.note(f"QMP {name} {arguments!r}")
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(5)
            sock.connect(str(self.stage / "qmp.sock"))
            with sock.makefile("rwb") as replies:
                if "QMP" not in json.loads(replies.readline()):
                    raise RuntimeError("missing QMP greeting")
                for command, args in (("qmp_capabilities", {}), (name, arguments)):
                    replies.write(json.dumps({"execute": command, "arguments": args}).encode() + b"\n")
                    replies.flush()
                    for line in replies:
                        reply = json.loads(line)
                        if "error" in reply:
                            raise RuntimeError(reply["error"])
                        if "return" in reply:
                            break
                    else:
                        raise RuntimeError(f"no QMP reply to {command}")

    def recover_input(self):
        before = self.journal_cursor()
        self.hotplug("device_del", {"id": "mouse"})
        _, old_set = self.journal_wait("mouse retirement", lambda entries: mouse_retirement(
            entries, before, self.mouse_slot, self.mouse_port), duration=45, after=before)
        self.seat("keyboard-after-mouse-retirement")

        before = self.journal_cursor()
        self.hotplug("device_del", {"id": "kbd"})
        disconnected, = self.journal_wait("keyboard disconnect", lambda entries: newer(
            entries, before, rb"USB KEYBOARD FENCED reason=disconnected"), duration=45, after=before)
        before = self.journal_cursor()
        self.hotplug("device_add", {"driver": "usb-kbd", "id": "kbd-recovered", "bus": "xhci.0", "port": "1"})
        def rebound(entries):
            bound = newer(entries, before, rb"USB KEYBOARD REBOUND generation=(\d+) port=%d slot=([1-9]\d*)"
                          % self.keyboard_port)
            if bound is not None:
                if bound[1] <= 1 or not keyboard_dma(entries, disconnected, bound, old_set):
                    raise ValueError("keyboard rebound without matching DMA disposition")
                return bound

        self.journal_wait("keyboard rebound", rebound, duration=60, after=disconnected)
        self.seat("keyboard-after-rebind")

    def run(self):
        self.setup()
        self.tones()
        self.seat("keyboard-after-audio")
        self.recover_input()
        start = self.serial.stat().st_size
        self.note(f"shutdown request serial_offset={start}")
        self.console("serial", "shutdown -p now",
                     "--expect", "SERVED SHUTDOWN action=halt worker_status=0 file_server_status=0 ")
        self.serial_wait("ordered shutdown", SHUTDOWN, start)
        self.serial_wait("same-boot FS finalizer", rb"FSD FINALIZED boot=" + self.boot, start)
        self.serial_wait("served finalizer status", rb"SERVED SHUTDOWN FINALIZED status=0", start)
        self.serial_wait("ACPI S5", rb"ACPI S5 POWEROFF pm1a=", start)


def verify_terminal(stage):
    """Read the stopped guest's guard and scan the full retained occurrence."""
    serial = (stage / "serial.log").read_bytes()
    control = (stage / "control.log").read_bytes()
    revoke = re.search(rb"(?m)^\d+ a-revoke-request serial_offset=(\d+)$", control)
    if revoke is None:
        raise ValueError("missing revoke offset")
    patterns = (stage / "native-distress.pattern").read_bytes().splitlines()
    logs = ("serial", "fsd.worker", "sshd.worker", "journal.worker", "qemu",
            "observer", "lease", "wrapper", "worker-extract", "xhci-trace")
    for label in logs:
        offset = int(revoke[1]) if label == "serial" else None
        log = (stage / f"{label}.log").read_bytes()
        if (refusal := distress(log, patterns, offset, final=True)) is not None:
            raise ValueError(f"{label}: distress {refusal!r}")
    for label in ("observer", "observer-wrapper", "launch", "wrapper", "qemu", "qemu-journal"):
        if (stage / f"{label}.status").read_text().strip() != "0":
            raise ValueError(f"{label} returned nonzero")
    boot = boot_id(serial)
    journal = records((stage / "journal.worker.log").read_bytes(), boot)
    persisted = {raw for _, _, raw in journal}
    for line in control.splitlines():
        if b" J1 " in line:
            seen = line[line.index(b" J1 ") + 1:]
            if seen not in persisted:
                raise ValueError(f"live receipt missing from terminal journal: {seen!r}")

    if b"slot vm0: free" not in (stage / "terminal-admission.log").read_bytes():
        raise ValueError("VM slot was not free at retirement")
    leases = [json.loads(line) for line in (stage / "lease.log").read_bytes().splitlines()
              if line.startswith(b"{")]
    if len(leases) != 1 or leases[0]["event"] != "retired" or "cgroup empty" not in leases[0]["reason"]:
        raise ValueError("missing empty-cgroup lease retirement")
    disk = Journal(stage / "served.img")
    from storage_fence_state import PATH, parse

    guard = disk.snapshot((PATH,))
    if parse(guard) != "clean":
        raise ValueError("stopped guest's FS write guard did not read back clean")
    (stage / "fs-guard.bin").write_bytes(guard)
    print(f"PASS boot={boot.decode()} lease={leases[0]['lease']} fs-write-guard=clean")


if __name__ == "__main__":
    if sys.argv[1:] == ["tone"]:
        Observer(Path.cwd()).run()
    elif sys.argv[1:] == ["verify-terminal"]:
        verify_terminal(Path.cwd())
    else:
        sys.exit("usage: native-xhci-witness.py {tone,verify-terminal}")
