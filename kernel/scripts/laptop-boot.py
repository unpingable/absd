#!/usr/bin/env python3
"""Boots an ISO on a synthetic laptop-shaped QEMU machine and reads the
console back from the screen alone.

The machine has no serial port, no debug-exit device, and no legacy disk
(profile `thinkpad`: q35, OVMF, the ISO as a USB stick on xHCI, NVMe
namespaces, VGA). Evidence comes only from the display. The host polls
QEMU screendumps (from the kernel's first line on, the guest is paused
for each one and resumed for a bounded slice between them; it is never
otherwise touched) and decodes every row, cell by cell, against glyphs
read straight from the X11 PCF font (scripts/font-8x13.py): a cell whose
pixels are not exactly one glyph in one of the two console colour pairs
makes the screen "not a console" and it is skipped. Successive screens are merged by row
overlap into a transcript, written where a serial log would go. A screen
that does not overlap the transcript so far is a gap: rows scrolled past
between two polls. Gaps are counted and reported, never papered over.
Once the screen shows `ABSD HALT code=N` and stops changing, capture
returns with the VM confirmed paused. The exact accepted PPM and its hash
are retained beside LOG in LOG.capture; no resume or new dump replaces it.
The accepted screen is checked pixel for pixel against the transcript by the oracle
framebuffer-check.py uses.

    laptop-boot.py --iso ISO --log TRANSCRIPT [--screen OUT.ppm]
        [--profile NAME] [--nvme IMAGE[:SERIAL]]... [--machine-extra OPTS]
        [--cpu MODEL] [--memory SIZE] [--timeout S] [--reset-boots N]

Prints `LAPTOP BOOT <label> status=S halt=N lines=L gaps=G profile=P` per
boot; S is what QEMU's debug-exit device would have returned (4 * code +
3), or 124 when no halt appeared, so harnesses written against debug-exit
can use it. `--reset-boots N` issues N warm resets (HMP system_reset)
after each halt, writing each later boot's transcript to LOG.resetK.
"""

import argparse
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True

here = pathlib.Path(__file__).resolve().parent
def load(name, file):
    spec = importlib.util.spec_from_file_location(name, here / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


fbcheck = load("fbcheck", "framebuffer-check.py")
font = fbcheck.font

OVMF_CODE = ["/usr/share/OVMF/OVMF_CODE_4M.fd"]
OVMF_VARS = ["/usr/share/OVMF/OVMF_VARS_4M.fd"]
OVMF_FLAT = ["/usr/share/ovmf/OVMF.fd", "/usr/share/qemu/OVMF.fd"]


def fail(message):
    print(f"LAPTOP BOOT FAILED: {message}", file=sys.stderr)
    sys.exit(1)


def first(paths):
    return next((p for p in paths if os.path.exists(p)), None)


def profile_args(args, work):
    """QEMU arguments for a named machine shape (no display, monitor, gdb)."""
    machine = "q35"
    if args.machine_extra:
        machine += "," + args.machine_extra
    base = ["-nodefaults", "-machine", machine, "-cpu", args.cpu, "-m", args.memory,
            "-serial", "none", "-parallel", "none", "-device", args.vga]
    stick = ["-drive", f"if=none,id=stick,file={args.iso},format=raw,readonly=on",
             "-device", "qemu-xhci,id=xhci",
             "-device", "usb-storage,bus=xhci.0,drive=stick,bootindex=1"]
    if args.profile in ("thinkpad", "thinkpad-cdrom"):
        code, vars_ = first(OVMF_CODE), first(OVMF_VARS)
        if code and vars_:
            copy = work / "OVMF_VARS.fd"
            shutil.copyfile(vars_, copy)
            firmware = ["-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={code}",
                        "-drive", f"if=pflash,format=raw,unit=1,file={copy}"]
        elif first(OVMF_FLAT):
            firmware = ["-bios", first(OVMF_FLAT)]
        else:
            fail("no OVMF firmware found")
    elif args.profile in ("thinkpad-bios", "thinkpad-bios-cdrom"):
        firmware = []
    else:
        fail(f"unknown profile {args.profile}")
    if args.profile.endswith("-cdrom"):
        # The ISO as an optical disc on q35's built-in AHCI controller.
        stick = ["-drive", f"if=none,id=cd,file={args.iso},format=raw,media=cdrom,readonly=on",
                 "-device", "ide-cd,drive=cd,bus=ide.0,bootindex=1"]
    nvme = []
    for index, spec in enumerate(args.nvme):
        image, _, serial = spec.partition(":")
        nvme += ["-drive", f"if=none,id=nvm{index},file={image},format=raw",
                 "-device", f"nvme,serial={serial or 'absd'},drive=nvm{index}"]
    return base + firmware + stick + nvme + args.qemu_extra


class Monitor:
    def __init__(self, path):
        self.path = path

    def command(self, text):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(60)
            client.connect(self.path)
            buffer = b""
            while b"(qemu) " not in buffer:
                chunk = client.recv(65536)
                if not chunk:
                    raise RuntimeError("monitor closed before prompt")
                buffer += chunk
            client.sendall(text.encode() + b"\n")
            buffer = b""
            while b"(qemu) " not in buffer:
                chunk = client.recv(65536)
                if not chunk:
                    if text == "quit":
                        return buffer.decode(errors="replace")
                    raise RuntimeError(f"monitor closed during {text!r}")
                buffer += chunk
            reply = buffer.decode(errors="replace")
            if re.search(r"(?im)^(?:Error:|unknown command:|invalid parameter|Could not |failed to )", reply):
                raise RuntimeError(f"monitor command {text!r} failed: {reply}")
            return reply


def stop_and_confirm(monitor):
    monitor.command("stop")
    status = monitor.command("info status")
    if not re.search(r"VM status: paused(?:\s|$)", status):
        raise RuntimeError(f"monitor did not confirm stopped VM: {status!r}")


def run_slice(monitor, paused, pace):
    """Explicit scheduling between observations, never exception cleanup."""
    if paused:
        monitor.command("cont")
    time.sleep(pace)


def judge_capture(path, serial, code):
    """Judge exactly the accepted bytes; the monitor cannot replace them."""
    digest = hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()
    pathlib.Path(str(path) + ".sha256").write_text(digest + "\n")
    return fbcheck.check(fbcheck.read_ppm(path), serial, code)


class NotConsole(Exception):
    pass


class Screen:
    """Decodes a screendump into console rows, exactly or not at all."""

    def __init__(self):
        self.glyphs = font.glyphs()
        self.size = None
        self.cache = {}

    def decode(self, path):
        width, height, pixels = fbcheck.read_ppm(path)
        if (width, height) != self.size:
            self.size = (width, height)
            self.scale = 2 if width >= 1600 else 1
            self.columns = width // (8 * self.scale)
            self.rows = min(height // (13 * self.scale), 256)
            self.table = {}
            cw, ch = 8 * self.scale, 13 * self.scale
            for colors in (fbcheck.NORMAL, fbcheck.FAULT):
                fg, bg = fbcheck.rgb(colors[0]), fbcheck.rgb(colors[1])
                for code, bits in self.glyphs.items():
                    cell = b"".join(
                        fg if bits[y // self.scale] & (0x80 >> (x // self.scale)) else bg
                        for y in range(ch) for x in range(cw))
                    self.table[cell] = chr(code)
            self.cache = {}
        cell_w, cell_h = 8 * self.scale, 13 * self.scale
        stride = width * 3
        band = stride * cell_h
        rows = []
        for index in range(self.rows):
            block = pixels[index * band : (index + 1) * band]
            key = hashlib.blake2b(block, digest_size=16).digest()
            text = self.cache.get(key)
            if text is None:
                chars = []
                for column in range(self.columns):
                    cell = b"".join(
                        block[y * stride + column * cell_w * 3 : y * stride + (column + 1) * cell_w * 3]
                        for y in range(cell_h))
                    found = self.table.get(cell)
                    if found is None:
                        raise NotConsole(f"row {index} column {column}")
                    chars.append(found)
                text = "".join(chars).rstrip(" ")
                self.cache[key] = text
            rows.append(text)
        return rows


def orderings(rows):
    """Candidate oldest-to-newest orders: start after each blank row."""
    blanks = [i for i, row in enumerate(rows) if not row.strip()]
    if not blanks:
        return [rows]
    out = []
    for b in blanks:
        order = rows[b + 1 :] + rows[: b + 1]
        while order and not order[-1].strip():
            order.pop()
        # Before the ring wraps the leading rows are the never-used blank tail.
        while order and not order[0].strip():
            order.pop(0)
        out.append(order)
    return out


def overlap(transcript, shot):
    """Largest k with transcript[-k:] == shot[:k]."""
    for k in range(min(len(transcript), len(shot)), 0, -1):
        if transcript[-k:] == shot[:k]:
            return k
    return 0


# Bounds, in seconds, of how long the guest runs between two screens.
SLICE_MIN = 0.002
SLICE_MAX = 0.02


# The burst rate assumed before a faster one is observed, in rows per second of guest run. merge73 deck r4
# showed more than 59 rows in one 0.02 s slice, so bursts exceed 2950 rows/s; this allows twice that.
PEAK_FLOOR = 6000.0


def next_slice(peak, rows):
    """The next run slice: half a screen at the fastest scroll rate seen so far (never assumed below
    PEAK_FLOOR), within the bounds. The peak never decays, so a quiet stretch does not grow the slice back:
    a burst after it would otherwise scroll a whole screen past in one slice (merge73 deck r4: 0.02 s slices
    against ~2700 boot rows lost rows). Rows are lost only by a burst more than twice that rate, and that is
    detected as a gap."""
    return min(max(max(rows // 2, 1) / max(peak, PEAK_FLOOR), SLICE_MIN), SLICE_MAX)


def capture_failure(label, gaps):
    """A gap means rows scrolled past between two screens: the transcript is incomplete. That is a failure of
    the capture, never a guest verdict either way."""
    return (f"LAPTOP CAPTURE FAILED {label}: {gaps} gap(s), rows scrolled past between screens; "
            f"the transcript is incomplete, so this is no guest verdict")


def retain_capture(work, label, transcript, code, gaps):
    """Checkpoint the last accepted screen and its transcript before release."""
    accepted = work / f"{label}.accepted.ppm"
    digest = hashlib.sha256(accepted.read_bytes()).hexdigest() if accepted.exists() else None
    if digest is not None:
        pathlib.Path(str(accepted) + ".sha256").write_text(digest + "\n")
    (work / f"{label}.json").write_text(json.dumps(
        dict(label=label, code=code, gaps=gaps, transcript_rows=transcript,
             accepted=str(accepted), sha256=digest), sort_keys=True))


def capture(monitor, screen, work, deadline, label, stale=None):
    """Polls screens until a halt notice holds still; returns rows, code, gaps.

    Once the kernel's first line is on screen the guest runs in slices: it
    is paused (HMP `stop`, which also stops its virtual clock and timers)
    while a screen is dumped and decoded, then resumed for a slice sized from
    the fastest scroll rate seen so far (next_slice), so that about half a
    screen scrolls by in one, and every screen must overlap the last. Left running, a
    burst of console output outpaces the host's polling however fast it
    decodes, and the rows scrolled past are gaps.
    """
    shot = work / f"{label}.ppm"
    transcript = []
    gaps = 0
    last = None
    still = 0
    halted = re.compile(r"^ABSD HALT code=(\d+)$")
    started = False
    run = SLICE_MIN  # sized from the screen once one has been decoded
    peak = 0.0  # fastest observed scroll, rows per second of guest run
    while time.monotonic() < deadline:
        paused = started
        if paused:
            stop_and_confirm(monitor)
        pace = run if started else 0.02
        monitor.command(f"screendump {shot}")
        try:
            rows = screen.decode(shot)
        except (NotConsole, ValueError, FileNotFoundError):
            stale = None
            run_slice(monitor, paused, pace)
            continue
        if stale is not None:
            # The previous boot's screen survives a warm reset until the
            # firmware draws, and a deterministic boot can end on the very
            # same pixels: only screens after a non-console one count.
            pace = 0.05
            run_slice(monitor, paused, pace)
            continue
        shutil.copyfile(shot, work / f"{label}.accepted.ppm")
        candidates = orderings(rows)
        if not started:
            order = candidates[0]
            if not order or order[0] != "ABSD KERNEL BOOT":
                run_slice(monitor, paused, pace)
                continue
            started = True
            # The banner row is complete (the kernel ends it with a newline before anything else). It seeds
            # the transcript so the very next screen is checked for overlap: an empty transcript would let a
            # first slice that scrolls a whole screen go uncounted.
            transcript = [order[0]]
            best, k = order, 1
            run = next_slice(peak, screen.rows)
            pace = run  # the guest runs in sized slices from its first line on
        else:
            best, k = max(((c, overlap(transcript, c)) for c in candidates), key=lambda p: p[1])
            # Rows that appeared during the last slice (`pace` seconds of guest run) set its rate.
            scrolled = len(best) - k
            if k == 0 and best and transcript:
                gaps += 1
                scrolled = max(scrolled, screen.rows + 1)  # at least a screen went past unseen
            peak = max(peak, scrolled / pace)
            run = next_slice(peak, screen.rows)
            pace = run
        # The newest row may still be growing; it is taken again next time
        # unless the console has halted.
        final = bool(best) and halted.match(best[-1])
        new = best[k:] if final else best[k:-1] if len(best) > k else []
        transcript += new
        retain_capture(work, label, transcript, int(final.group(1)) if final else None, gaps)
        if final:
            if rows == last:
                still += 1
                if still >= 3:
                    stop_and_confirm(monitor)
                    return transcript, int(final.group(1)), gaps, rows
            else:
                still = 0
        last = rows
        run_slice(monitor, paused, pace)
    stop_and_confirm(monitor)
    retain_capture(work, label, transcript, None, gaps)
    return transcript, None, gaps, last


def lines_of(rows, columns):
    """Joins wrapped rows (a full row continues on the next) into lines."""
    lines, current = [], ""
    for row in rows:
        current += row
        if len(row.rstrip()) < columns:
            lines.append(current.rstrip(" "))
            current = ""
    if current:
        lines.append(current.rstrip(" "))
    return lines


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--iso", required=True)
    parser.add_argument("--log", required=True, help="transcript output (one line per console line)")
    parser.add_argument("--screen")
    parser.add_argument("--profile", default="thinkpad")
    parser.add_argument("--nvme", action="append", default=[], help="IMAGE[:SERIAL]; repeatable")
    parser.add_argument("--machine-extra", default="")
    parser.add_argument("--cpu", default="qemu64")
    parser.add_argument("--memory", default="512M")
    parser.add_argument("--vga", default="VGA")
    parser.add_argument("--timeout", type=float, default=600)
    parser.add_argument("--reset-boots", type=int, default=0)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--qemu-extra", action="append", default=[])
    parser.add_argument("--describe", help="write the command, HMP 'info qtree' and 'info chardev' here")
    args = parser.parse_args()
    args.qemu_extra = [word for extra in args.qemu_extra for word in extra.split()]

    # The system temporary directory ($TMPDIR honoured): the monitor socket
    # path must fit a sockaddr_un (108 bytes), which deep log paths do not.
    work = pathlib.Path(tempfile.mkdtemp(prefix="laptop-boot."))
    results = []
    captures = pathlib.Path(str(args.log) + ".capture")
    captures.mkdir(parents=True, exist_ok=False)
    try:
        monitor_path = str(work / "monitor")
        command = [args.qemu] + profile_args(args, work) + [
            "-display", "none", "-no-shutdown",
        ] + ([] if args.reset_boots else [
            # -no-reboot turns HMP system_reset into a shutdown as well, so
            # only boots without planned warm resets use it.
            "-no-reboot",
        ]) + [
            "-monitor", f"unix:{monitor_path},server=on,wait=off",
        ]
        qemu = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        monitor = Monitor(monitor_path)
        try:
            for _ in range(400):
                if os.path.exists(monitor_path):
                    break
                if qemu.poll() is not None:
                    fail(f"QEMU exited: {qemu.stderr.read().decode(errors='replace').strip()}")
                time.sleep(0.05)
            if qemu.poll() is not None:
                fail(f"QEMU exited: {qemu.stderr.read().decode(errors='replace').strip()}")
            if args.describe:
                def clean(text):
                    # HMP echoes the command with cursor escapes first.
                    body = text.replace("\r", "").split("\n", 1)[-1]
                    return body.replace("(qemu) ", "")
                pathlib.Path(args.describe).write_text(
                    "$ " + " ".join(command) + "\n\n# info qtree\n" + clean(monitor.command("info qtree"))
                    + "\n# info chardev\n" + clean(monitor.command("info chardev")) + "\n")
            screen = Screen()
            deadline = time.monotonic() + args.timeout
            stale = None
            for boot in range(args.reset_boots + 1):
                label = "boot" if boot == 0 else f"reset{boot}"
                rows, code, gaps, final = capture(monitor, screen, captures, deadline, label, stale)
                if code is not None and args.screen:
                    target = args.screen if boot == 0 else f"{args.screen}.{label}.ppm"
                    accepted = captures / f"{label}.accepted.ppm"
                    shutil.copyfile(accepted, target)
                    pathlib.Path(str(target) + ".sha256").write_text(
                        hashlib.sha256(accepted.read_bytes()).hexdigest() + "\n")
                results.append((label, rows, code, gaps))
                if code is None:
                    if args.screen:
                        # Kept for diagnosis: what the screen showed at the end.
                        accepted = captures / f"{label}.accepted.ppm"
                        if accepted.exists():
                            shutil.copyfile(accepted, f"{args.screen}.{label}-timeout.ppm")
                    break
                stale = final
                if boot < args.reset_boots:
                    monitor.command("system_reset")
                    monitor.command("cont")
        finally:
            if qemu.poll() is None:
                try:
                    monitor.command("quit")
                except OSError:
                    qemu.kill()
                try:
                    qemu.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    qemu.kill()
                    qemu.wait()
    finally:
        shutil.rmtree(work, ignore_errors=True)

    ok = True
    for label, rows, code, gaps in results:
        path = pathlib.Path(args.log if label == "boot" else f"{args.log}.{label}")
        lines = lines_of(rows, screen.columns) if rows else []
        # The halt notice is screen-only; keep it out of the serial-shaped
        # transcript and report it through the status.
        if code is not None and lines and lines[-1] == f"ABSD HALT code={code}":
            lines = lines[:-1]
        path.write_text("".join(line + "\n" for line in lines))
        status = 124 if code is None else 4 * code + 3
        print(f"LAPTOP BOOT {label} status={status} halt={'none' if code is None else code} "
              f"lines={len(lines)} gaps={gaps} profile={args.profile}")
        if gaps:
            print(capture_failure(label, gaps), file=sys.stderr)
        if code is None or gaps:
            ok = False
            continue
        if args.screen:
            target = args.screen if label == "boot" else f"{args.screen}.{label}.ppm"
            good, reason = judge_capture(target, path.read_bytes(), code)
            if not good:
                print(f"LAPTOP SCREEN FAILED {label}: {reason}", file=sys.stderr)
                ok = False
            else:
                print(f"LAPTOP SCREEN OK {label} {reason}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
