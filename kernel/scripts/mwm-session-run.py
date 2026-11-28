#!/usr/bin/env python3
"""Boot and independently observe the native graphical session."""

import argparse
import dataclasses
import importlib.util
import pathlib
import re
import socket
import struct
import subprocess
import sys
import time

sys.dont_write_bytecode = True

ROOT = pathlib.Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("mwm_session_font", ROOT / "scripts/font-8x13.py")
font = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(font)

WIDTH = 1024
HEIGHT = 768
CLIENT_X = (32, 400)
TITLE_Y = 32
SURFACE_Y = 48
SURFACE_WIDTH = 320
SURFACE_HEIGHT = 200
BACKGROUND = bytes((0x10, 0x20, 0x40))
HELLO_OUTPUT = b"user-B: hello from ELF userspace"


class OracleError(Exception):
    pass


@dataclasses.dataclass(frozen=True)
class FrameMarker:
    session: int
    sequence: int
    hash: int


def rgb332(color):
    return bytes((color & 0xE0, color & 0x1C, (color & 3) << 6))


def fnv(data):
    value = 0xCBF29CE484222325
    for byte in data:
        value = ((value ^ byte) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return value


def ppm(width, height, pixels):
    if width <= 0 or height <= 0 or len(pixels) != width * height * 3:
        raise OracleError("invalid PPM fixture")
    return f"P6\n{width} {height}\n255\n".encode() + pixels


def parse_ppm(data):
    fields, offset = [], 0
    while len(fields) < 4:
        while offset < len(data) and data[offset:offset + 1].isspace():
            offset += 1
        if offset == len(data):
            raise OracleError("truncated PPM header")
        if data[offset:offset + 1] == b"#":
            newline = data.find(b"\n", offset)
            if newline < 0:
                raise OracleError("unterminated PPM comment")
            offset = newline + 1
            continue
        end = offset
        while end < len(data) and not data[end:end + 1].isspace():
            end += 1
        fields.append(data[offset:end])
        offset = end
    offset += 1
    if fields[0] != b"P6" or fields[3] != b"255":
        raise OracleError("unexpected PPM header")
    width, height = int(fields[1]), int(fields[2])
    pixels = data[offset:offset + width * height * 3]
    if width <= 0 or height <= 0 or len(pixels) != width * height * 3:
        raise OracleError("truncated PPM pixels")
    return width, height, pixels


def surface_bytes(image, x, y, width=SURFACE_WIDTH, height=SURFACE_HEIGHT):
    screen_width, screen_height, pixels = parse_ppm(image)
    if x < 0 or y < 0 or x + width > screen_width or y + height > screen_height:
        raise OracleError("surface outside PPM")
    return b"".join(
        pixels[(row * screen_width + x) * 3:(row * screen_width + x + width) * 3]
        for row in range(y, y + height)
    )


def surface_hash(image, x, y, width, height):
    raw = surface_bytes(image, x, y, width, height)
    converted = bytearray()
    for index in range(0, len(raw), 3):
        red, green, blue = raw[index:index + 3]
        if red & 0x1F or green & 0xE3 or blue & 0x3F:
            raise OracleError("non-RGB332 pixel in client surface")
        converted.append(red | green | (blue >> 6))
    return fnv(converted)


def assert_cell(image, left, top, byte, foreground, background):
    width, height, pixels = parse_ppm(image)
    glyphs = font.glyphs()
    if byte not in glyphs:
        raise OracleError(f"unsupported glyph {byte}")
    foreground = rgb332(foreground)
    background = rgb332(background)
    for y, bits in enumerate(glyphs[byte]):
        for x in range(8):
            expected = foreground if bits & (0x80 >> x) else background
            at = ((top + y) * width + left + x) * 3
            if top + y >= height or left + x >= width or pixels[at:at + 3] != expected:
                raise OracleError(f"glyph mismatch at ({left + x}, {top + y})")


def assert_text(image, x, y, text, foreground=0xE0, background=0x10):
    for offset, byte in enumerate(text):
        assert_cell(image, x + offset * 8, y, byte, foreground, background)


def assert_any_text(image, x, y, text, foreground=0xE0, background=0x10):
    for row in range(15):
        for column in range(40 - len(text) + 1):
            try:
                assert_text(image, x + column * 8, y + row * 13, text, foreground, background)
                return
            except OracleError:
                pass
    raise OracleError(f"missing text {text!r}")


def assert_surface_background(image, client):
    expected = BACKGROUND * (SURFACE_WIDTH * SURFACE_HEIGHT)
    if surface_bytes(image, CLIENT_X[client], SURFACE_Y) != expected:
        raise OracleError(f"stale pixels in client {client}")


def assert_title_background(image, client):
    expected = BACKGROUND * (SURFACE_WIDTH * 16)
    if surface_bytes(image, CLIENT_X[client], TITLE_Y, SURFACE_WIDTH, 16) != expected:
        raise OracleError(f"stale title in client {client}")


def assert_outside_background(image):
    width, height, pixels = parse_ppm(image)
    regions = [
        (CLIENT_X[client], TITLE_Y, SURFACE_WIDTH, 16)
        for client in (0, 1)
    ] + [
        (CLIENT_X[client], SURFACE_Y, SURFACE_WIDTH, SURFACE_HEIGHT)
        for client in (0, 1)
    ]
    for y in range(height):
        for x in range(width):
            if any(left <= x < left + w and top <= y < top + h for left, top, w, h in regions):
                continue
            at = (y * width + x) * 3
            if pixels[at:at + 3] != BACKGROUND:
                raise OracleError(f"unexpected background pixel at ({x}, {y})")


# Terminal command lines the scenario types, in order; run_session types
# exactly these, through typed_command, so the catalog pre-check below is
# derived from what the scenario actually sends.
SCENARIO_COMMANDS = ("hello-b", "fault", "crash-window")
# Terminal commands that spawn a catalog program (mwm_terminal::parse_command),
# as command -> (absd_abi::program slot, catalog name).
TERMINAL_SPAWNS = {
    "hello-b": (2, b"hello-b"),
    "exit7": (3, b"exit7"),
    "fault": (4, b"fault"),
    "sleeper": (16, b"sleeper"),
}
# Init spawns both session clients from the external-workload slot.
SESSION_PROGRAMS = {30: b"external-workload"}


def scenario_programs(commands=SCENARIO_COMMANDS):
    """Catalog slots a scenario typing `commands` needs, keyed by slot."""
    programs = dict(SESSION_PROGRAMS)
    for command in commands:
        words = command.split()
        if words and words[0] in TERMINAL_SPAWNS:
            slot, name = TERMINAL_SPAWNS[words[0]]
            programs[slot] = name
    return programs


def typed_command(command):
    if command not in SCENARIO_COMMANDS:
        raise OracleError(f"terminal command {command!r} is not in SCENARIO_COMMANDS")
    return command + "\n"


SCENARIO_PROGRAMS = scenario_programs()
CATALOG_SLOTS = 46
CATALOG_NAME = re.compile(rb"[a-z0-9-]{1,32}")


def elf_segments(data, base):
    """PT_LOAD (vaddr, file offset, file size) of an x86-64 ET_EXEC at base."""
    if data[base:base + 7] != b"\x7fELF\x02\x01\x01" or len(data) < base + 64:
        return None
    e_type, e_machine = struct.unpack_from("<HH", data, base + 16)
    phoff, = struct.unpack_from("<Q", data, base + 32)
    phentsize, phnum = struct.unpack_from("<HH", data, base + 54)
    if e_type != 2 or e_machine != 0x3E or phentsize != 56 or phnum == 0:
        return None
    segments = []
    for index in range(phnum):
        at = base + phoff + index * 56
        if at + 56 > len(data):
            return None
        p_type, _flags, offset, vaddr, _paddr, filesz = struct.unpack_from("<IIQQQQ", data, at)
        if p_type == 1:
            if base + offset + filesz > len(data):
                return None
            segments.append((vaddr, base + offset, filesz))
    return segments or None


def kernel_catalogs(data, base, segments):
    """Every 46-slot program catalog in this ELF, as [(name, image bytes)]."""
    def read(vaddr, length):
        for start, offset, size in segments:
            if start <= vaddr and vaddr + length <= start + size:
                return data[offset + vaddr - start:offset + vaddr - start + length]
        return None

    catalogs = {}
    for start, offset, size in segments:
        found = data.find(b"init", offset, offset + size)
        while found >= 0:
            needle = struct.pack("<QQ", start + found - offset, 4)
            for _, table, table_size in segments:
                spot = data.find(needle, table, table + table_size)
                while spot >= 0:
                    for name_at in (0, 16):
                        first = spot - name_at
                        entries = []
                        for slot in range(CATALOG_SLOTS):
                            record = first + slot * 32
                            if record < table or record + 32 > table + table_size:
                                break
                            name_ptr, name_len = struct.unpack_from("<QQ", data, record + name_at)
                            image_ptr, image_len = struct.unpack_from("<QQ", data, record + 16 - name_at)
                            name = read(name_ptr, name_len) if name_len <= 32 else None
                            if name is None or not CATALOG_NAME.fullmatch(name):
                                break
                            image = b"" if image_len == 0 else read(image_ptr, image_len)
                            if image is None or (image and not image.startswith(b"\x7fELF\x02")):
                                break
                            entries.append((name, image))
                        # init is always embedded; this also rejects reading the
                        # array one field out of phase (images shifted by a slot).
                        if (len(entries) == CATALOG_SLOTS and entries[0][0] == b"init"
                                and entries[0][1]):
                            catalogs[first] = entries
                    spot = data.find(needle, spot + 1, table + table_size)
            found = data.find(b"init", found + 1, offset + size)
    return list(catalogs.values())


def boot_catalog(iso_bytes):
    """The single program catalog of the kernel stored in a boot ISO."""
    catalogs = []
    for base in range(0, len(iso_bytes) - 64, 2048):
        if iso_bytes[base:base + 4] != b"\x7fELF":
            continue
        segments = elf_segments(iso_bytes, base)
        if segments:
            catalogs.extend(kernel_catalogs(iso_bytes, base, segments))
    if len(catalogs) != 1:
        raise OracleError(f"catalog: expected one kernel catalog in the ISO, found {len(catalogs)}")
    return catalogs[0]


def check_catalog(iso_bytes):
    """Refuse before boot unless every scenario program is embedded."""
    catalog = boot_catalog(iso_bytes)
    for slot, name in SCENARIO_PROGRAMS.items():
        found, image = catalog[slot]
        if found != name or not image:
            raise OracleError(
                f"catalog: slot {slot} is {found.decode()!r} with {len(image)} image bytes; "
                f"the scenario spawns {name.decode()!r}"
            )
    return catalog


def check_serial(serial):
    for marker in (
        b"ABSD PANIC",
        b"KERNEL FAULT vector=",
        b"MWM SESSION CLIENT FAILED",
        b"MWM SESSION RETIRE FAILED",
        b"MWM FAILED",
        b"MWM INPUT REFUSED",
        b"balanced=false",
        b"event=start_failed",
    ):
        if marker in serial:
            raise OracleError(f"distress marker {marker!r}")


def check_run_output(output, serial):
    check_serial(serial)
    check_serial((output / "qemu.log").read_bytes())


def is_presented(frame, serial):
    client = {17: 0, 29: 1}.get(frame.session)
    if client is None:
        return False
    submitted = re.search(
        rb"MWM SESSION FRAME session=" + str(frame.session).encode() + rb" sequence="
        + str(frame.sequence).encode() + rb" hash=" + str(frame.hash).encode() + rb" tick=\d+\n",
        serial,
    )
    presented = re.search(
        rb"MWM SESSION LEDGER client=" + str(client).encode() + rb"[^\n]* last=Some\("
        + str(frame.sequence).encode() + rb"\)\n",
        serial,
    )
    return submitted is not None and presented is not None


def presented_marker(serial, session, start=0):
    client = {17: 0, 29: 1}[session]
    ledgers = list(re.finditer(
        rb"MWM SESSION LEDGER client=" + str(client).encode() + rb"[^\n]* last=Some\((\d+)\)\n",
        serial[start:],
    ))
    if not ledgers:
        return None
    sequence = int(ledgers[-1].group(1))
    frames = list(re.finditer(
        rb"MWM SESSION FRAME session=" + str(session).encode() + rb" sequence="
        + str(sequence).encode() + rb" hash=(\d+) tick=\d+\n",
        serial[start:],
    ))
    if not frames:
        return None
    marker = FrameMarker(session, sequence, int(frames[-1].group(1)))
    return marker if is_presented(marker, serial) else None


def validate_presented(image, serial, session):
    marker = presented_marker(serial, session)
    if marker is None:
        raise OracleError(f"no presented frame for session {session}")
    client = {17: 0, 29: 1}[session]
    actual = surface_hash(image, CLIENT_X[client], SURFACE_Y, SURFACE_WIDTH, SURFACE_HEIGHT)
    if actual != marker.hash:
        raise OracleError(f"session {session} surface hash {actual} != presented {marker.hash}")


def capture(monitor, path, drain=None):
    path = pathlib.Path(path)
    if path.exists():
        raise OracleError(f"capture would reuse {path}")
    stopped = False
    try:
        monitor.command("stop")
        stopped = True
        if drain is not None:
            drain()
        monitor.command(f"screendump {path}")
        if not path.is_file():
            raise OracleError("screendump did not create a file")
        image = path.read_bytes()
        parse_ppm(image)
        monitor.command("cont")
        stopped = False
        return image
    finally:
        if stopped:
            monitor.command("cont")


class Monitor:
    def __init__(self, path):
        self.socket = unix_connection(path)
        self.commands = self.socket.makefile("rwb", buffering=0)
        self.response()

    def response(self):
        response = bytearray()
        while not response.endswith(b"(qemu) "):
            chunk = self.commands.read(1)
            if not chunk:
                raise OracleError("monitor ended before prompt")
            response.extend(chunk)
            if len(response) > 65536:
                raise OracleError("unbounded monitor response")
        return bytes(response)

    def command(self, command):
        self.commands.write(command.encode() + b"\n")
        response = self.response()
        if any(line.startswith(b"Error:") for line in response.splitlines()):
            raise OracleError(f"monitor command {command!r} failed: {response!r}")

    def close(self):
        self.commands.close()
        self.socket.close()


def unix_connection(path):
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    connection.settimeout(10)
    connection.connect(str(path))
    return connection


KEYS = {
    "-": "minus",
    " ": "spc",
    "\n": "ret",
}


def send_text(monitor, text):
    for char in text:
        key = KEYS.get(char, char)
        if not re.fullmatch(r"[a-z0-9]|minus|spc|ret", key):
            raise OracleError(f"unsupported injected key {char!r}")
        monitor.command(f"sendkey {key}")


START_FAILED = re.compile(rb"MWM SESSION JOB session=(\d+) job=(\d+) event=start_failed errno=(-?\d+)\n")


class Session:
    def __init__(self, serial, monitor, deadline):
        self.serial = serial
        self.monitor = monitor
        self.deadline = deadline
        self.log = bytearray()
        self.ended = False
        self.serial.settimeout(0.2)

    def read(self):
        if self.ended:
            return False
        if time.monotonic() >= self.deadline:
            raise OracleError("session deadline")
        try:
            chunk = self.serial.recv(4096)
        except socket.timeout:
            return False
        if not chunk:
            self.ended = True
            return False
        scan = max(0, len(self.log) - 128)
        self.log.extend(chunk)
        failed = START_FAILED.search(self.log, scan)
        if failed:
            raise OracleError(
                f"product: session {failed.group(1).decode()} job {failed.group(2).decode()} "
                f"start failed errno={failed.group(3).decode()}"
            )
        return True

    def drain(self, final=False):
        if final:
            self.deadline = float("inf")
        while True:
            progressed = self.read()
            if self.ended:
                if final:
                    return
                raise OracleError("serial ended during live observation")
            if not progressed:
                return

    def wait(self, marker, start=0):
        while True:
            found = self.log.find(marker, start)
            if found >= 0:
                return found + len(marker)
            self.read()
            if self.ended:
                raise OracleError("serial ended before required marker")

    def wait_advance(self, session, minimum, start=0):
        while True:
            marker = presented_marker(self.log, session, start)
            if marker is not None and marker.sequence >= minimum:
                return marker
            self.read()
            if self.ended:
                raise OracleError("serial ended before presented frame")

    def wait_outcome_frame(self, session, minimum, start=0):
        required = None
        while True:
            marker = presented_marker(self.log, session, start)
            if marker is not None and marker.sequence >= minimum:
                if required is None:
                    required = marker.sequence + 1
                if marker.sequence >= required:
                    return marker
            self.read()
            if self.ended:
                raise OracleError("serial ended before outcome frame")

    def wait_operator(self, minimum, start=0):
        pattern = re.compile(rb"MWM SESSION OPERATOR sequence=(\d+) redraw=(\d+) epoch=(\d+)\n")
        while True:
            matches = [match for match in pattern.finditer(self.log, start) if int(match.group(2)) >= minimum]
            if matches:
                return int(matches[-1].group(1))
            self.read()
            if self.ended:
                raise OracleError("serial ended before operator progress")

    def wait_operator_frame(self, minimum, start=0):
        sequence = self.wait_operator(minimum, start)
        return self.wait_advance(29, sequence, start)

    def wait_next_frame(self, session, start):
        previous = presented_marker(self.log[:start], session)
        minimum = 1 if previous is None else previous.sequence + 1
        return self.wait_advance(session, minimum, start)


def stop_qemu(process):
    if process.poll() is not None:
        raise OracleError(f"QEMU exited before teardown: {process.returncode}")
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)


def capture_phase(run, number, name):
    path = run["output"] / f"{number:02}-{name}.ppm"
    image = capture(run["monitor"], path, run["session"].drain)
    if parse_ppm(image)[:2] != (WIDTH, HEIGHT):
        raise OracleError("wrong screendump geometry")
    assert_outside_background(image)
    return image


def qemu_command(iso, output, qemu, accel="kvm"):
    if accel not in ("kvm", "tcg"):
        raise OracleError(f"unsupported QEMU acceleration {accel!r}")
    serial_path = output / "serial.sock"
    monitor_path = output / "monitor.sock"
    return [
        qemu,
        "-accel", accel,
        "-m", "512",
        "-smp", "1",
        "-cdrom", str(iso),
        "-display", "none",
        "-vga", "std",
        "-serial", f"unix:{serial_path},server=on,wait=on",
        "-monitor", f"unix:{monitor_path},server=on,wait=off",
        "-device", "qemu-xhci,id=xhci",
        "-device", "usb-kbd,id=kbd,bus=xhci.0,port=1",
        "-no-reboot",
        "-no-shutdown",
        "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
    ]


def run_session(iso, output, qemu, timeout, accel="kvm"):
    output.mkdir(parents=True, exist_ok=False)
    serial_path = output / "serial.sock"
    monitor_path = output / "monitor.sock"
    command = qemu_command(iso, output, qemu, accel)
    (output / "command.txt").write_text(repr(command) + "\n")
    process = None
    serial = monitor = None
    log = bytearray()
    succeeded = False
    teardown_error = None
    try:
        check_catalog(iso.read_bytes())
        with (output / "qemu.log").open("wb") as qemu_log:
            process = subprocess.Popen(command, stdout=qemu_log, stderr=subprocess.STDOUT)
            (output / "qemu.pid").write_text(str(process.pid) + "\n")
            deadline = time.monotonic() + timeout
            while True:
                if process.poll() is not None:
                    raise OracleError(f"QEMU ended before sockets: {process.returncode}")
                try:
                    serial = unix_connection(serial_path)
                    monitor = Monitor(monitor_path)
                    break
                except (FileNotFoundError, ConnectionRefusedError):
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.05)
            session = Session(serial, monitor, deadline)
            session.wait(b"MWM SESSION BOOT")
            monitor.command("sendkey shift")
            session.wait(b"MWM SESSION READY")
            session.wait(b"outcome=claimed")
            run = {"output": output, "monitor": monitor, "session": session}
            initial = capture_phase(run, 1, "initial")
            validate_presented(initial, session.log, 17)
            validate_presented(initial, session.log, 29)
            assert_any_text(initial, CLIENT_X[0], SURFACE_Y, b"ABSD native terminal")
            assert_any_text(initial, CLIENT_X[1], SURFACE_Y, b"ABSD operator")

            mark = len(session.log)
            send_text(monitor, typed_command("hello-b"))
            outcome = session.wait(b"MWM SESSION JOB session=17 job=1 event=outcome outcome=Exited(0)", mark)
            session.wait_outcome_frame(17, 2, outcome)
            hello = capture_phase(run, 2, "hello")
            validate_presented(hello, session.log, 17)
            assert_any_text(hello, CLIENT_X[0], SURFACE_Y, HELLO_OUTPUT)
            assert_any_text(hello, CLIENT_X[0], SURFACE_Y, b"Exited(0)")

            mark = len(session.log)
            monitor.command("sendkey f6")
            send_text(monitor, "x")
            session.wait_operator_frame(1, mark)
            focused = capture_phase(run, 3, "operator")
            validate_presented(focused, session.log, 29)
            assert_any_text(focused, CLIENT_X[1], SURFACE_Y, b"local redraws: 1")
            if surface_bytes(focused, CLIENT_X[0], SURFACE_Y) != surface_bytes(hello, CLIENT_X[0], SURFACE_Y):
                raise OracleError("operator input changed terminal pixels")

            mark = len(session.log)
            monitor.command("sendkey f6")
            send_text(monitor, typed_command("fault"))
            outcome = session.wait(b"MWM SESSION JOB session=17 job=2 event=outcome outcome=Faulted", mark)
            session.wait_outcome_frame(17, 3, outcome)
            child_fault = capture_phase(run, 4, "child-fault")
            validate_presented(child_fault, session.log, 17)
            assert_any_text(child_fault, CLIENT_X[0], SURFACE_Y, b"Faulted")

            mark = len(session.log)
            send_text(monitor, typed_command("crash-window"))
            session.wait(b"MWM SESSION COMMAND session=17 name=crash-window", mark)
            retire = session.wait(b"MWM SESSION RETIRE session=17 closed=true killed=false outcome=Ok(Faulted { vector: 6,", mark)
            session.wait_next_frame(29, retire)
            crashed = capture_phase(run, 5, "window-fault")
            assert_surface_background(crashed, 0)
            assert_title_background(crashed, 0)
            validate_presented(crashed, session.log, 29)

            mark = len(session.log)
            send_text(monitor, "x")
            session.wait_operator_frame(2, mark)
            survivor = capture_phase(run, 6, "survivor")
            assert_surface_background(survivor, 0)
            assert_title_background(survivor, 0)
            validate_presented(survivor, session.log, 29)
            assert_any_text(survivor, CLIENT_X[1], SURFACE_Y, b"local redraws: 2")
            log = session.log
            succeeded = True
    except BaseException as error:
        (output / "RESULT.txt").write_text(f"FAIL: {type(error).__name__}: {error}\nNo retry.\n")
        raise
    finally:
        if process is not None:
            try:
                stop_qemu(process)
            except BaseException as error:
                teardown_error = error
                (output / "RESULT.txt").write_text(f"FAIL: {type(error).__name__}: {error}\nNo retry.\n")
            (output / "qemu-status.txt").write_text(str(process.returncode) + "\n")
        if "session" in locals():
            try:
                session.drain(final=True)
                log = session.log
                if log:
                    (output / "serial.log").write_bytes(log)
                check_run_output(output, log)
            except BaseException as error:
                (output / "RESULT.txt").write_text(f"FAIL: {type(error).__name__}: {error}\nNo retry.\n")
                raise
        if log:
            (output / "serial.log").write_bytes(log)
        for stream in (serial,):
            if stream is not None:
                stream.close()
        if monitor is not None:
            monitor.close()
        if teardown_error is not None:
            raise teardown_error
        if succeeded:
            (output / "RESULT.txt").write_text(
                "PASS: real xHCI keyboard input; terminal and operator presented; hello-b output; focused operator-only redraw; child fault survived; terminal process fault masked; later operator progress; presented RGB332 hashes and independent glyphs; no stale terminal pixels.\n"
                "Runner terminated its own QEMU after observation. No orderly shutdown, compositor replacement, physical hardware, full performance matrix or full platform-shell claim.\n"
            )
            print("MWM SESSION GUEST PASS", flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--iso", type=pathlib.Path, required=True)
    parser.add_argument("--output", type=pathlib.Path)
    parser.add_argument("--check-catalog", action="store_true",
                        help="only verify the ISO kernel catalog; no QEMU")
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--timeout", type=float, default=180)
    parser.add_argument("--accel", choices=("kvm", "tcg"), default="kvm")
    args = parser.parse_args()
    if args.check_catalog:
        try:
            check_catalog(args.iso.read_bytes())
        except (OracleError, OSError) as error:
            parser.exit(1, f"MWM SESSION CATALOG FAILED: {error}\n")
        print("MWM SESSION CATALOG OK", flush=True)
        return
    if args.output is None:
        parser.error("--output is required")
    try:
        run_session(args.iso.resolve(), args.output.resolve(), args.qemu, args.timeout, args.accel)
    except (OracleError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, f"MWM SESSION RUN FAILED: {error}\n")


if __name__ == "__main__":
    main()
