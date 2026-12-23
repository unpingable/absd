#!/usr/bin/env python3
"""Drive MWM from the ordinary console and independently observe its pixels."""

import argparse
import hashlib
from functools import lru_cache
import json
import pathlib
import re
import select
import socket
import struct
import subprocess
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from served_ram import served_qemu

REQUIRED = ("terminal-file", "operator-tick", "focus-isolation", "move", "shell-exit", "quit",
            "console-ready", "relaunched", "held-key", "revoked")
MANAGER_RECOVERY = ("manager-stalled", "manager-restarted", "editor-buffer-preserved",
                    "shell-state-preserved", "saved-file-preserved")
DISTRESS = re.compile(rb"ABSD PANIC|KERNEL FAULT vector=")
GLYPHS = None


def complete(events, recovery=False, recovery_exit=False):
    if "panic" in events or events.count("quit") != 1 or events.count("console-ready") != 2:
        return False
    if events[-1:] != ["console-ready"]:
        return False
    required = REQUIRED
    if recovery or recovery_exit or any(name in events for name in MANAGER_RECOVERY):
        required = REQUIRED[:4] + MANAGER_RECOVERY + REQUIRED[4:]
    if recovery_exit:
        required = ("recovery-exit",) + required
    positions = [events.index(name) if name in events else -1 for name in required]
    return positions == sorted(positions) and all(position >= 0 for position in positions)


def glyphs():
    global GLYPHS
    if GLYPHS is not None:
        return GLYPHS
    source = pathlib.Path(__file__).resolve().parent.parent / "src/mwm/font8x13.rs"
    found = []
    for match in re.finditer(r"\[((?:\s*0x[0-9a-fA-F]{2},?)+)\s*\]\s*,?\s*//", source.read_text()):
        values = [int(value, 16) for value in re.findall(r"0x([0-9a-fA-F]{2})", match.group(1))]
        if len(values) == 13:
            found.append(values)
    if len(found) != 95:
        raise RuntimeError(f"expected 95 font glyphs, found {len(found)}")
    GLYPHS = found
    return GLYPHS


@lru_cache(maxsize=2)
def parse_ppm(data):
    fields, offset = [], 0
    while len(fields) < 4:
        while offset < len(data) and data[offset:offset + 1].isspace():
            offset += 1
        if data[offset:offset + 1] == b"#":
            offset = data.index(b"\n", offset) + 1
            continue
        if offset == len(data):
            raise RuntimeError("incomplete PPM header")
        end = offset
        while end < len(data) and not data[end:end + 1].isspace():
            end += 1
        fields.append(data[offset:end])
        offset = end
    offset += 1
    if fields[0] != b"P6" or fields[3] != b"255":
        raise RuntimeError("invalid PPM header")
    width, height = int(fields[1]), int(fields[2])
    pixels = data[offset:offset + width * height * 3]
    if len(pixels) != width * height * 3:
        raise RuntimeError("truncated PPM pixels")
    return width, height, pixels


def rgb332(color):
    return bytes((color & 0xE0, color & 0x1C, (color & 3) << 6))


def assert_cell(image, left, top, byte, foreground=0xE0, background=0x10):
    width, height, pixels = parse_ppm(image)
    glyph = glyphs()[byte - 0x20]
    for y, bits in enumerate(glyph):
        for x in range(8):
            expected = rgb332(foreground if bits & (0x80 >> x) else background)
            at = ((top + y) * width + left + x) * 3
            if pixels[at:at + 3] != expected:
                raise RuntimeError(f"glyph mismatch at {left + x},{top + y}")


def assert_text(image, x, y, text, background=0x10):
    for offset, byte in enumerate(text):
        assert_cell(image, x + offset * 8, y, byte, background=background)


def assert_any_text(image, x, y, text, columns=80, rows=30):
    for row in range(rows):
        for column in range(columns - len(text) + 1):
            try:
                assert_text(image, x + column * 8, y + row * 13, text)
                return
            except RuntimeError:
                pass
    raise RuntimeError(f"missing text {text!r}")


def assert_no_text(image, x, y, text, columns=80, rows=30):
    width, height, _ = parse_ppm(image)
    if x < 0 or y < 0 or x + 8 * columns > width or y + 13 * rows > height:
        raise RuntimeError("terminal region missing")
    try:
        assert_any_text(image, x, y, text, columns, rows)
    except RuntimeError:
        return
    raise RuntimeError(f"unexpected text {text!r}")


def tick(image, x, y):
    assert_text(image, x, y, b"ticks: ")
    value = ""
    for offset in range(7, 28):
        for char in "0123456789 ":
            try:
                assert_cell(image, x + offset * 8, y, ord(char))
            except RuntimeError:
                continue
            if char == " " and value:
                return int(value)
            if char != " ":
                value += char
                break
        else:
            raise RuntimeError("unreadable operator tick")
    raise RuntimeError("unterminated operator tick")


def wait_screen(qmp, output, name, check, timeout=30):
    deadline = time.monotonic() + timeout
    while True:
        frame = capture(qmp, output, name)
        try:
            check(frame)
            return frame
        except RuntimeError:
            if time.monotonic() >= deadline:
                raise
        time.sleep(0.2)


def start_desktop(console, qmp, output, name, recovery=False):
    def ready(frame):
        assert_any_text(frame, 32, 64, b"absd$ ")
        assert_text(frame, operator_x(frame), 64, b"ABSD operator")
        tick(frame, operator_x(frame), 77)

    console.send(b"graphical mwm --check-recovery\r" if recovery else b"graphical mwm\r")
    return wait_screen(qmp, output, name, ready)


def operator_x(frame):
    return parse_ppm(frame)[0] - 320 - 16


def key(qmp, code, down):
    qmp.call("input-send-event", {"events": [{"type": "key", "data": {
        "key": {"type": "qcode", "data": code}, "down": down}}]})


class Qmp:
    def __init__(self, path):
        self.socket = socket.socket(socket.AF_UNIX)
        self.socket.settimeout(10)
        deadline = time.monotonic() + 20
        while True:
            try:
                self.socket.connect(str(path))
                break
            except (FileNotFoundError, ConnectionRefusedError):
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.05)
        self.replies = self.socket.makefile("rwb")
        if "QMP" not in json.loads(self.replies.readline()):
            raise RuntimeError("missing QMP greeting")
        self.call("qmp_capabilities")

    def call(self, command, arguments=None):
        request = {"execute": command}
        if arguments is not None:
            request["arguments"] = arguments
        self.replies.write(json.dumps(request).encode() + b"\r\n")
        self.replies.flush()
        for line in self.replies:
            reply = json.loads(line)
            if "error" in reply:
                raise RuntimeError(reply["error"])
            if "return" in reply:
                return reply["return"]
        raise RuntimeError(f"QMP closed during {command}")

    def close(self):
        self.replies.close()
        self.socket.close()


class Console:
    def __init__(self, path, log):
        self.socket = socket.socket(socket.AF_UNIX)
        self.socket.connect(str(path))
        self.log = log
        self.pending = b""

    def send(self, data):
        self.socket.sendall(data)

    def expect(self, pattern, timeout=60):
        deadline = time.monotonic() + timeout
        while pattern not in self.pending:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeError(f"missing console text {pattern!r}; tail={self.pending[-2000:]!r}")
            ready, _, _ = select.select([self.socket], [], [], remaining)
            if ready:
                data = self.socket.recv(4096)
                if not data:
                    raise RuntimeError("serial console closed")
                self.log.write(data)
                self.log.flush()
                self.pending += data
                if len(self.pending) > 4 * 1024 * 1024:
                    raise RuntimeError("console output flooded the acceptance reader")
        at = self.pending.index(pattern) + len(pattern)
        result, self.pending = self.pending[:at], self.pending[at:]
        return result

    def command(self, text, expected=None, timeout=60):
        self.send(text + b"\r")
        if expected:
            self.expect(b"\r\n" + expected, timeout)
        self.expect(b"absd$ ", timeout)

    def restored_prompt(self):
        # The presenter replays scrollback, including old prompts, before
        # announcing the current console. Leave every new input byte intact.
        self.expect(b"\r\nConsole 1. Press Ctrl-] then ? for console options.\r\n", 30)
        self.expect(b"absd$ ", 30)

    def check_return(self, expected, status):
        # Require the first command echoed after the prompt to be ours.
        # A stale key must not become a prefix of that command.
        self.send(expected + b"\r")
        echo = self.expect(b"\r\n", 30)
        if echo != expected + b"\r\n":
            raise RuntimeError("unexpected input at restored shell prompt")
        self.expect(status + b"\r\nabsd$ ", 30)

    def close(self):
        self.socket.close()
        self.log.close()


def capture(qmp, output, name):
    path = output / name
    qmp.call("human-monitor-command", {"command-line": f"screendump {path}"})
    return path.read_bytes()


def launch(args, output):
    command = served_qemu(args.qemu, operator=True) + [
        "-M", "q35", "-cdrom", str(args.image),
        "-device", "nvme,drive=hd0,serial=absd", "-drive", f"file={args.image.with_suffix('.img')},format=raw,if=none,id=hd0",
        "-display", "none", "-serial", f"unix:{output / 'serial.sock'},server,nowait",
        "-qmp", f"unix:{output / 'qmp.sock'},server,nowait",
        "-device", "qemu-xhci,id=xhci", "-device", "usb-kbd,bus=xhci.0,id=kbd",
        "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-no-reboot", "-nic", "none",
    ]
    if args.ovmf:
        command += ["-bios", args.ovmf]
    return subprocess.Popen(command, stdout=output.joinpath("qemu.log").open("w"), stderr=subprocess.STDOUT)


def type_text(qmp, text):
    keys = {"-": "minus", " ": "spc", "\n": "ret", "/": "slash", ".": "dot", ",": "comma",
            ">": "shift-dot", "<": "shift-comma", "=": "equal", "_": "shift-minus",
            "|": "shift-backslash", "?": "shift-slash", "$": "shift-4"}
    for byte in text:
        name = keys.get(chr(byte), chr(byte))
        if not re.fullmatch(r"[a-z0-9]|minus|spc|ret|slash|dot|comma|equal|shift-[a-z0-9]+", name):
            raise RuntimeError(f"unsupported injected key {name!r}")
        qmp.call("send-key", {"keys": [{"type": "qcode", "data": k} for k in name.split("-")],
                              "hold-time": 35})
        time.sleep(0.08)


def run(args):
    recovery = args.recovery or args.recovery_exit
    output = args.output.resolve()
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    events = []
    passed = False
    process = None
    qmp = None
    console = None
    try:
        process = launch(args, output)
        deadline = time.monotonic() + 20
        while not (output / "qmp.sock").exists() or not (output / "serial.sock").exists():
            if process.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError("QEMU did not create its control sockets")
            time.sleep(0.05)
        qmp = Qmp(output / "qmp.sock")
        console = Console(output / "serial.sock", output.joinpath("serial.log").open("wb"))
        token = args.token_file.read_bytes().strip()
        console.expect(b"operator token: ", 120)
        console.send(token + b"\r")
        console.expect(b"Signed in.", 30)
        console.expect(b"absd$ ", 30)
        if args.idle_retry:
            console.send(b"graphical mwm\r")
            console.expect(b"absd-sh: mwm: exit status 2\r\nabsd$ ", 12)
            console.command(b"echo still-here", b"still-here\r\n", 8)
            events.append("idle-refusal-shell-usable")
        if args.prime_keyboard or args.idle_retry:
            qmp.call("send-key", {"keys": [{"type": "qcode", "data": "shift"}]})
            time.sleep(0.2)
        initial = start_desktop(console, qmp, output, "01-initial.ppm", recovery=recovery)
        ox = operator_x(initial)
        first_tick = tick(initial, ox, 77)
        events.append("initial")

        if args.recovery_exit:
            qmp.call("human-monitor-command", {"command-line": "sendkey f10"})
            wait_screen(qmp, output, "01a-recovery-exit.ppm",
                        lambda f: assert_any_text(f, ox, 64, b"Window manager stopped.",
                                                  columns=40, rows=30))
            qmp.call("human-monitor-command", {"command-line": "sendkey f12"})
            console.restored_prompt()
            console.check_return(b"echo recovery-exit-status=$?", b"recovery-exit-status=70")
            console.send(b"ps\r")
            processes = console.expect(b"absd$ ")
            if b"mwm" in processes:
                raise RuntimeError(f"scene worker survived whole-session exit: {processes!r}")
            initial = start_desktop(console, qmp, output, "01b-after-exit.ppm", recovery=True)
            ox = operator_x(initial)
            first_tick = tick(initial, ox, 77)
            events.append("recovery-exit")

        type_text(qmp, b"echo mwm-note > /home/operator/mwm-note")
        type_text(qmp, b"\n")
        time.sleep(0.5)
        type_text(qmp, b"cat /home/operator/mwm-note")
        type_text(qmp, b"\n")
        file_image = wait_screen(qmp, output, "02-file.ppm",
                                 lambda f: assert_any_text(f, 32, 64, b"mwm-note"))
        assert_any_text(file_image, 32, 64, b"mwm-note")
        events.append("terminal-file")

        def advanced(frame):
            if tick(frame, ox, 77) <= first_tick:
                raise RuntimeError("operator tick did not advance")
        wait_screen(qmp, output, "03-operator.ppm", advanced)
        events.append("operator-tick")
        qmp.call("human-monitor-command", {"command-line": "sendkey f6"})
        operator_focus = wait_screen(qmp, output, "04-operator-focus.ppm",
                                     lambda f: assert_text(f, ox, 90, b"focus: 1"))
        assert_text(operator_focus, ox, 90, b"focus: 1")
        assert_any_text(operator_focus, 32, 64, b"mwm-note")
        type_text(qmp, b"echo focus-isolation\n")
        time.sleep(0.5)
        isolated = capture(qmp, output, "05-focus-isolated.ppm")
        assert_any_text(isolated, 32, 64, b"mwm-note")
        assert_no_text(isolated, 32, 64, b"focus-isolation")
        qmp.call("human-monitor-command", {"command-line": "sendkey f6"})
        restored = wait_screen(qmp, output, "05-restored.ppm",
                               lambda f: assert_text(f, ox, 90, b"focus: 0"))
        assert_no_text(restored, 32, 64, b"focus-isolation")
        type_text(qmp, b"echo focus-isolation\n")
        delivered = wait_screen(qmp, output, "06-focus-delivered.ppm",
                                lambda f: assert_any_text(f, 32, 64, b"focus-isolation"))
        assert_any_text(delivered, 32, 64, b"mwm-note")
        events.append("focus-isolation")

        qmp.call("human-monitor-command", {"command-line": "sendkey ctrl-alt-right"})
        time.sleep(0.5)
        moved = capture(qmp, output, "07-moved.ppm")
        assert_text(moved, 56, 48, b"terminal", background=0x18)
        assert_any_text(moved, 48, 64, b"mwm-note")
        events.append("move")

        if recovery:
            qmp.call("human-monitor-command", {"command-line": "sendkey f2"})
            type_text(qmp, b"a\nmwm-unsaved-sentinel\n.\n1,$p\n")
            editor_before = wait_screen(qmp, output, "07a-unsaved-editor.ppm",
                                        lambda f: assert_any_text(f, 528, 492, b"mwm-unsaved-sentinel",
                                                                  columns=60, rows=20))
            assert_no_text(editor_before, 528, 492, b"1 mwm-unsaved-sentinel",
                           columns=60, rows=20)
            qmp.call("human-monitor-command", {"command-line": "sendkey f3"})
            type_text(qmp, b"cd /tmp\n")
            shell_before = capture(qmp, output, "07b-shell-state.ppm")
            assert_no_text(shell_before, 48, 64,
                           b"1785cbdfcace2004c0d21cbc262071adf07ca0cd61f14fe5c66e737103025f3f")

            qmp.call("human-monitor-command", {"command-line": "sendkey f10"})
            wait_screen(qmp, output, "07c-manager-stalled.ppm",
                        lambda f: assert_any_text(f, ox, 64, b"Window manager stopped.",
                                                  columns=40, rows=30))
            events.append("manager-stalled")
            qmp.call("human-monitor-command", {"command-line": "sendkey f9"})
            wait_screen(qmp, output, "07d-manager-restarted.ppm",
                        lambda f: assert_any_text(f, ox, 64, b"Manager replaced.",
                                                  columns=40, rows=30))
            events.append("manager-restarted")

            qmp.call("human-monitor-command", {"command-line": "sendkey f2"})
            type_text(qmp, b"1,$n\n")
            preserved = wait_screen(qmp, output, "07e-editor-buffer-preserved.ppm",
                                    lambda f: assert_any_text(f, 528, 492, b"1 mwm-unsaved-sentinel",
                                                              columns=60, rows=20))
            assert_text(preserved, ox, 90, b"focus: 2")
            events.append("editor-buffer-preserved")

            qmp.call("human-monitor-command", {"command-line": "sendkey f3"})
            type_text(qmp, b"pwd | sha256sum\n")
            wait_screen(qmp, output, "07f-shell-state-preserved.ppm",
                        lambda f: assert_any_text(
                            f, 48, 64,
                            b"1785cbdfcace2004c0d21cbc262071adf07ca0cd61f14fe5c66e737103025f3f"))
            events.append("shell-state-preserved")
            type_text(qmp, b"sha256sum /home/operator/mwm-note\n")
            wait_screen(qmp, output, "07g-saved-file-preserved.ppm",
                        lambda f: assert_any_text(
                            f, 48, 64,
                            b"b45260ec39b2e3ca31515a6671a734bf225064d2a5661e05093af33f1f2843a3"))
            events.append("saved-file-preserved")

        type_text(qmp, b"exit")
        type_text(qmp, b"\n")
        shell_exit = wait_screen(qmp, output, "08-shell-exit.ppm",
                                 lambda f: assert_text(f, ox, 90, b"focus: 1"))
        assert_text(shell_exit, ox, 90, b"focus: 1")
        assert_any_text(shell_exit, 48, 64, b"mwm-note")
        events.append("shell-exit")
        if recovery:
            qmp.call("human-monitor-command", {"command-line": "sendkey f2"})
            wait_screen(qmp, output, "08a-close-editor.ppm",
                        lambda f: assert_text(f, ox, 90, b"focus: 2"))
            type_text(qmp, b"q\nq\n")
            wait_screen(qmp, output, "08b-editor-closed.ppm",
                        lambda f: assert_text(f, ox, 90, b"focus: 1"))
        type_text(qmp, b"q")
        console.restored_prompt()
        events.append("quit")
        console.command(b"echo mwm-status=$?", b"mwm-status=0\r\n")
        console.command(b"why graphical", b"mwm: the child quit (status 0)\r\n")
        events.append("console-ready")

        console.command(b"cat /home/operator/mwm-note", b"mwm-note\r\n")
        start_desktop(console, qmp, output, "09-relaunch.ppm")
        events.append("relaunched")
        key(qmp, "a", True)
        time.sleep(0.2)
        events.append("held-key")
        console.send(b"\x03")
        console.restored_prompt()
        key(qmp, "a", False)
        events.append("revoked")
        console.check_return(b"echo revoke-status=$?", b"revoke-status=130")
        console.command(b"why graphical", b"mwm: display authority revoked (forced end) (status 130)\r\n")
        events.append("console-ready")
        console.send(b"shutdown -p now\r")
        # Drain through EOF so shutdown failures retain their native cause.
        end = time.monotonic() + 60
        while True:
            console.socket.settimeout(max(0.05, end - time.monotonic()))
            data = console.socket.recv(4096)
            if not data:
                break
            console.log.write(data)
            if time.monotonic() >= end:
                raise RuntimeError("shutdown exceeded 60 seconds")
        console.log.flush()
        process.wait(timeout=max(0.1, end - time.monotonic()))
        if process.returncode != 0:
            raise RuntimeError(f"QEMU returned {process.returncode}")
        serial = output.joinpath("serial.log").read_bytes()
        if DISTRESS.search(serial):
            raise RuntimeError("kernel distress in serial log")
        if not complete(events, recovery=recovery, recovery_exit=args.recovery_exit):
            raise RuntimeError(f"incomplete MWM event sequence: {events}")
        passed = True
        return events
    finally:
        if console is not None:
            console.close()
        if qmp is not None:
            qmp.close()
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=10)
        result = {
            "image": str(args.image),
            "image_sha256": hashlib.sha256(args.image.read_bytes()).hexdigest(),
            "events": events,
            "complete": passed,
            "primed_keyboard": args.prime_keyboard,
            "shift_before_retry": args.idle_retry,
            "manager_recovery": recovery,
            "recovery_exit": args.recovery_exit,
        }
        (output / "RESULT.json").write_text(json.dumps(result, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, type=pathlib.Path)
    parser.add_argument("--output", required=True, type=pathlib.Path)
    parser.add_argument("--token-file", required=True, type=pathlib.Path)
    parser.add_argument("--qemu", default="qemu-system-x86_64 -accel kvm -cpu max,vendor=GenuineIntel,+rdrand")
    parser.add_argument("--ovmf")
    keyboard = parser.add_mutually_exclusive_group()
    keyboard.add_argument("--idle-retry", action="store_true",
                          help="require idle refusal and a live shell, then send Shift and retry")
    keyboard.add_argument("--prime-keyboard", action="store_true",
                        help="diagnostic only, send Shift before the first launch")
    parser.add_argument("--recovery", action="store_true",
                        help="stall and replace the scene manager, then require application continuity")
    parser.add_argument("--recovery-exit", action="store_true",
                        help="also require F12 to leave the recovery view and a fresh session to start")
    args = parser.parse_args()
    events = run(args)
    print("MWM CONSOLE SESSION PASS " + " ".join(events))


if __name__ == "__main__":
    main()
