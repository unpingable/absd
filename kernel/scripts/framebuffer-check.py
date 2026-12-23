#!/usr/bin/env python3
"""Host oracle for the framebuffer console.

Boots an ISO under QEMU with an HMP monitor socket, waits for a serial
marker, waits for the single vCPU to be halted with interrupts disabled,
pauses/confirms the VM, captures one preserved frame, and requires it to be exactly
what the serial stream implies: the host replays the serial bytes through
its own model of the console (8x13 cells, deferred horizontal wrap, rows
scrolling upward, failure colours from the first
`ABSD PANIC:` or `KERNEL FAULT vector=` line, and serial-only `RECORD `
lines left out), renders every cell with
glyphs read straight from the X11 PCF font, and compares every pixel. The
kernel's own rasterizer is not used.

    # The ISO must select console-diag.
    framebuffer-check.py --iso ISO --serial LOG --screen OUT.ppm \
        --until MARKER [--halt-code N] [--firmware OVMF.fd] [--timeout S]
"""

import argparse
from collections import deque
import hashlib
import json
import importlib.util
import os
import pathlib
import re
import socket
import subprocess
import sys
import time

sys.dont_write_bytecode = True

here = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("font8x13", here / "font-8x13.py")
font = importlib.util.module_from_spec(spec)
spec.loader.exec_module(font)

NORMAL = (0xE0E0E0, 0x102040)
FAULT = (0xFFFFFF, 0xA00000)
MAX_COLUMNS = 512
MAX_ROWS = 256
FAULT_LINES = (b"ABSD PANIC: ", b"KERNEL FAULT vector=")
# Lines the kernel writes to serial only (serial::record_only).
RECORD_LINE = b"RECORD "
CONSOLE = re.compile(
    rb"FRAMEBUFFER CONSOLE OK width=(\d+) height=(\d+) pitch=\d+ bpp=\d+ rgb=\S+ "
    rb"columns=(\d+) rows=(\d+) scale=(\d+) "
)


def fail(message):
    print(f"FRAMEBUFFER CHECK FAILED: {message}", file=sys.stderr)
    sys.exit(1)


def rgb(value):
    return bytes(((value >> 16) & 0xFF, (value >> 8) & 0xFF, value & 0xFF))


def read_ppm(path):
    data = pathlib.Path(path).read_bytes()
    fields, offset = [], 0
    while len(fields) < 4:
        while offset < len(data) and data[offset : offset + 1].isspace():
            offset += 1
        if offset == len(data):
            raise ValueError("truncated PPM header")
        if data[offset : offset + 1] == b"#":
            newline = data.find(b"\n", offset)
            if newline < 0:
                raise ValueError("unterminated PPM comment")
            offset = newline + 1
            continue
        end = offset
        while end < len(data) and not data[end : end + 1].isspace():
            end += 1
        if end == len(data):
            raise ValueError("truncated PPM header")
        fields.append(data[offset:end])
        offset = end
    offset += 1
    if fields[0] != b"P6" or fields[3] != b"255":
        raise ValueError(f"unexpected PPM header {fields}")
    width, height = int(fields[1]), int(fields[2])
    if width <= 0 or height <= 0:
        raise ValueError("invalid PPM dimensions")
    pixels = data[offset : offset + width * height * 3]
    if len(pixels) != width * height * 3:
        raise ValueError("truncated PPM")
    return width, height, pixels


def model(stream, columns, rows, halt_code):
    """Final text grid: {(column, row): (byte or None, (fg, bg))}."""
    grid = deque(({} for _ in range(rows)), maxlen=rows)
    column = row = 0
    colors = NORMAL

    def newline():
        nonlocal column, row
        column = 0
        if row + 1 < rows:
            row += 1
        else:
            grid.append(dict.fromkeys(range(columns), (None, colors)))

    def draw(byte):
        nonlocal column
        if column == columns:
            newline()
        grid[row][column] = (byte if 0x20 <= byte <= 0x7E else ord("?"), colors)
        column += 1

    if halt_code is not None:
        stream = stream + b"\0HALT"
    at_line_start = True
    index = 0
    while index < len(stream):
        if stream[index:] == b"\0HALT":
            if halt_code != 0:
                colors = FAULT
            terminal = f"ABSD HALT code={halt_code}\n".encode()
            if halt_code != 0:
                terminal += b"The system stopped after an error. Restart the computer.\n"
            for byte in terminal:
                if byte == 0x0A:
                    newline()
                else:
                    draw(byte)
            break
        byte = stream[index]
        if at_line_start and stream.startswith(RECORD_LINE, index):
            # Serial-only record (the survey boot's verbose lines).
            end = stream.find(b"\n", index)
            index = len(stream) if end < 0 else end + 1
            continue
        if at_line_start and stream.startswith(FAULT_LINES, index):
            colors = FAULT
        at_line_start = byte == 0x0A
        if byte == 0x0A:
            newline()
        elif byte == 0x0D:
            column = 0
        elif byte == 0x09:
            stop = min((column // 8 + 1) * 8, columns)
            while column < stop:
                draw(0x20)
        else:
            draw(byte)
        index += 1
    return {(col, row): cell for row, line in enumerate(grid) for col, cell in line.items()}


def check(screen, serial, halt_code):
    width, height, pixels = screen
    start = serial.find(b"ABSD KERNEL BOOT\n")
    found = CONSOLE.search(serial)
    if start < 0 or not found:
        return False, "serial log lacks the boot or console line"
    fb_width, fb_height, columns, rows, scale = (int(v) for v in found.groups())
    if (width, height) != (fb_width, fb_height):
        return False, f"screendump {width}x{height} but console {fb_width}x{fb_height}"
    # The grid comes from the screen size alone, never from the kernel's
    # report, so a console claiming a smaller grid cannot shrink the check.
    expected_scale = 2 if width >= 1600 else 1
    expected = (
        min(width // (8 * expected_scale), MAX_COLUMNS),
        min(height // (13 * expected_scale), MAX_ROWS),
        expected_scale,
    )
    if (columns, rows, scale) != expected:
        return False, f"console reports columns={columns} rows={rows} scale={scale}, screen implies {expected}"
    glyphs = font.glyphs()
    grid = model(serial[start:], columns, rows, halt_code)
    cell_w, cell_h = 8 * scale, 13 * scale
    stride = width * 3
    drawn = fault_cells = 0
    for cell_row in range(rows):
        for cell_column in range(columns):
            byte, (fg, bg) = grid.get((cell_column, cell_row), (None, NORMAL))
            bits = glyphs[byte] if byte is not None else [0] * 13
            drawn += byte is not None
            fault_cells += byte is not None and (fg, bg) == FAULT
            fg_px, bg_px = rgb(fg), rgb(bg)
            for y in range(cell_h):
                line = bits[y // scale]
                base = (cell_row * cell_h + y) * stride + cell_column * cell_w * 3
                expected = b"".join(
                    fg_px if line & (0x80 >> (x // scale)) else bg_px for x in range(cell_w)
                )
                if pixels[base : base + cell_w * 3] != expected:
                    shown = chr(byte) if byte is not None else "blank"
                    return False, f"cell column={cell_column} row={cell_row} ({shown!r}) differs at y={y}"
    if drawn == 0:
        return False, "no drawn cells: the comparison would be vacuous"
    # Outside the text grid only the initial clear ever drew.
    background = rgb(NORMAL[1])
    for y in range(height):
        first = columns * cell_w if y < rows * cell_h else 0
        row_bytes = pixels[y * stride + first * 3 : (y + 1) * stride]
        if row_bytes != background * (width - first):
            return False, f"margin pixel row {y} is not background"
    return True, f"cells={columns * rows} drawn={drawn} fault_cells={fault_cells} columns={columns} rows={rows}"


def monitor(path, command):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(30)
        client.connect(path)
        buffer = b""
        while b"(qemu) " not in buffer:
            chunk = client.recv(4096)
            if not chunk:
                raise RuntimeError("monitor closed before prompt")
            buffer += chunk
        client.sendall(command.encode() + b"\n")
        buffer = b""
        while b"(qemu) " not in buffer:
            chunk = client.recv(4096)
            if not chunk:
                if command == "quit":
                    return buffer
                raise RuntimeError(f"monitor closed during {command!r}")
            buffer += chunk
        if re.search(rb"(?im)^(?:Error:|unknown command:|invalid parameter|Could not |failed to )", buffer):
            raise RuntimeError(f"monitor command {command!r} failed: {buffer!r}")
        return buffer


def terminal_cpu(registers):
    """x86 exit_qemu ends with cli/hlt after the final synchronous draw.

    The serial marker alone precedes that draw. HLT with IF clear is the
    producer boundary on these single-vCPU, halt-on-exit gates; a timer
    wait (HLT with IF set) cannot satisfy it. No new guest protocol.
    """
    flags = re.findall(rb"\b(?:RFL|RFLAGS|EFL|EFLAGS)=([0-9a-fA-F]+)\b", registers)
    halted = re.findall(rb"\bHLT=([0-9]+)\b", registers)
    return len(flags) == 1 and not int(flags[0], 16) & 0x200 and halted == [b"1"]


def capture_final(sock, screen, serial_path, halt_code, qemu, deadline):
    """Exact-final-frame contract: one pixel verdict, no convergence retry."""
    sequence = 0
    while time.monotonic() < deadline:
        if qemu.poll() is not None:
            fail(f"INDETERMINATE: QEMU ended before terminal CPU observation: {qemu.returncode}")
        registers = monitor(sock, "info registers")
        record = pathlib.Path(str(screen) + f".registers-{sequence:04d}")
        record.write_bytes(registers)
        sequence += 1
        if terminal_cpu(registers):
            break
        time.sleep(min(0.01, max(0, deadline - time.monotonic())))
    else:
        fail("INDETERMINATE: terminal cli/hlt boundary not observed")
    monitor(sock, "stop")
    status = monitor(sock, "info status")
    pathlib.Path(str(screen) + ".status").write_bytes(status)
    if not re.search(rb"VM status: paused(?:\s|$)", status):
        fail(f"INDETERMINATE: VM not confirmed stopped: {status!r}")
    registers = monitor(sock, "info registers")
    pathlib.Path(str(screen) + ".stopped-registers").write_bytes(registers)
    if not terminal_cpu(registers):
        fail("INDETERMINATE: terminal CPU boundary changed before capture")
    # No pixel check runs before the producer boundary; a stable bad frame
    # fails exactly once and stays on disk even if later pixels improve.
    # Read the paired serial transcript only after the same producer
    # boundary. The initial --until marker can precede a fault-line suffix.
    serial = pathlib.Path(serial_path).read_bytes()
    pathlib.Path(str(screen) + ".serial").write_bytes(serial)
    serial_digest = hashlib.sha256(serial).hexdigest()
    pathlib.Path(str(screen) + ".serial.sha256").write_text(serial_digest + "\n")
    monitor(sock, f"screendump {screen}")
    if not pathlib.Path(screen).exists():
        fail("INDETERMINATE: no current screendump")
    digest = hashlib.sha256(pathlib.Path(screen).read_bytes()).hexdigest()
    pathlib.Path(str(screen) + ".sha256").write_text(digest + "\n")
    if time.monotonic() >= deadline:
        fail("INDETERMINATE: capture exceeded absolute deadline")
    ok, reason = check(read_ppm(screen), serial, halt_code)
    pathlib.Path(str(screen) + ".verdict.json").write_text(json.dumps(
        dict(contract="exact-final-frame", sha256=digest, serial_sha256=serial_digest, ok=ok, reason=reason), sort_keys=True))
    if not ok:
        fail(reason)
    print(f"FRAMEBUFFER SCREEN OK {reason} screen={screen} sha256={digest}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--iso", required=True)
    parser.add_argument("--serial", required=True)
    parser.add_argument("--screen", required=True)
    parser.add_argument("--until", required=True, help="serial line that precedes the halt")
    parser.add_argument("--halt-code", type=int)
    parser.add_argument("--firmware")
    parser.add_argument("--timeout", type=float, default=180)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    args = parser.parse_args()

    log = pathlib.Path(args.serial)
    sock = str(log) + ".monitor"
    for stale in (log, pathlib.Path(sock), pathlib.Path(args.screen)):
        if stale.exists():
            stale.unlink()
    qemu_words = args.qemu.split()
    if any(word == "-smp" or word.startswith("-smp=") for word in qemu_words):
        fail("single-vCPU framebuffer contract refuses a supplied -smp option")
    command = qemu_words + ["-smp", "1",
        "-cdrom", args.iso, "-display", "none", "-serial", f"file:{log}",
        "-monitor", f"unix:{sock},server=on,wait=off",
        "-no-reboot", "-no-shutdown", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
    ]
    if args.firmware:
        command += ["-bios", args.firmware]
    qemu = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + args.timeout
        marker = args.until.encode()
        while True:
            if qemu.poll() is not None:
                fail(f"QEMU exited with status {qemu.returncode} before {args.until!r}")
            if time.monotonic() > deadline:
                fail(f"timed out waiting for {args.until!r}")
            if log.exists() and marker in log.read_bytes():
                break
            time.sleep(0.2)
        capture_final(sock, args.screen, log, args.halt_code, qemu, deadline)
    finally:
        if qemu.poll() is None:
            try:
                monitor(sock, "quit")
            except OSError:
                qemu.kill()
            try:
                qemu.wait(timeout=30)
            except subprocess.TimeoutExpired:
                qemu.kill()
                qemu.wait()
        if os.path.exists(sock):
            os.unlink(sock)


if __name__ == "__main__":
    main()
