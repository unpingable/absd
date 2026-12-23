#!/usr/bin/env python3
"""Bounded QMP USB input -> native Console cases, one guest at a time."""
import io
import json
import os
from pathlib import Path
import re
import runpy
import shlex
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent
# A serial prompt can precede a complete QEMU trace record on the same line.
DELIVERY = re.compile(rb"apic_deliver_irq dest 0 dest_mode 0 delivery_mode 0 vector 208 trigger_mode 0$", re.M)
VECTOR = re.compile(rb"apic_deliver_irq [^\n]* vector 208 trigger_mode [0-9]+$", re.M)
PROGRESS = re.compile(rb"USB KEYBOARD PROGRESS tick=(\d+) events=(\d+) acknowledged=(\d+)$", re.M)
ENDPOINT = re.compile(rb"^USB KEYBOARD ENDPOINT slot=(\d+) port=(\d+) dci=(\d+) packet=(\d+) interval=(\d+) ring=0x([0-9a-f]+) context=0x([0-9a-f]+) report=0x([0-9a-f]+)$", re.M)
# The shell prompt has no terminating newline while it waits for input.
IDLE = rb"^(?:> )?USB KEYBOARD IDLE ticks=(\d+) outstanding=1 acknowledged=(\d+)$"
CONSOLE_BLOCKED = rb"^SHELL CONSOLE BLOCKED$"
# Only these complete observation records may interrupt the fixed fixture's
# shell writes. The ordinary diagnostic view and its checks retain them.
SHELL_DIAGNOSTIC = re.compile(
    rb"USB KEYBOARD (?:PROGRESS tick=\d+ events=\d+ acknowledged=\d+|"
    rb"ENQUEUED bytes=\d+ total=\d+ dropped=\d+|"
    rb"IRQ (?:running|quiet|final) generation=\d+ delivered=\d+ late=\d+|"
    rb"IDLE ticks=\d+ outstanding=1 acknowledged=\d+)\n|"
    rb"XHCI EVENT UNCREDITED final-rescan streak=\d+ generation=\d+\n")
TRACES = ["apic_deliver_irq", "usb_xhci_xfer_start", "usb_xhci_xfer_success",
          "usb_xhci_xfer_nak", "usb_xhci_oper_write", "usb_xhci_runtime_write",
          "usb_xhci_port_write", "usb_xhci_doorbell_write", "msix_write_config"]
TRACE_RECORD = re.compile(rb"(?:" + b"|".join(name.encode() for name in TRACES + ["pci_cfg_read", "pci_cfg_write"]) + rb") [^\n]*\n")
CASES = ["keyboard", "nec", "held", "modifiers", "idle", "mixed", "absent",
         "unsupported", "no-msix", "masked", "unplug", "replug", "flood",
         "bootstick", "large-descriptor", "bad-neighbor", "bad-descriptor", "console-test", "combo-probe", "combo-ap",
         "combo-controller", "combo-user", "combo-test", "combo-recovery",
         "sustained", "sustained-nec", "msi", "sustained-msi"]
ACCEL = os.environ.get("USB_KEYBOARD_ACCEL", "tcg")
# USB_KEYBOARD_ROUTE=msi runs every selected case (and the recovery cases,
# which reuse Guest) on an MSI-only controller: nec-usb-xhci with msi=on,msix=off
# keeps its MSI capability (64-bit, 16 messages capable, no mask bits) and has
# no MSI-X one. qemu-xhci cannot model this: it never has an MSI capability.
# The `msi` and `sustained-msi` cases are that controller under any setting.
ROUTE = os.environ.get("USB_KEYBOARD_ROUTE", "msix")
MSI_CASES = {"msi", "sustained-msi"}
MODE = re.compile(rb"^XHCI INTERRUPT mode=(msix vectors=\d+|msi vectors=1 capable=\d+ address64=[01] per_vector_mask=[01] interrupters=1/\d+)$", re.M)


def route_of(name):
    return "msi" if ROUTE == "msi" or name in MSI_CASES else "msix"


def check_route(data, route):
    """The guest states the selected transport exactly once, and it is the one this controller model offers."""
    modes = MODE.findall(console_bytes(data))
    require(len(modes) == 1 and modes[0].split()[0] == route.encode(), f"interrupt mode {modes!r}, expected {route}")
VARIANT = os.environ.get("USB_KEYBOARD_VARIANT", "")
# Doom run25 failed after 86 runtime reports. The sustained cases deliver
# this many key reports (press and release each count) on one generation.
SUSTAINED = int(os.environ.get("USB_KEYBOARD_SUSTAINED_REPORTS", "2000"))
QUIET_REPORTS = re.compile(rb"^USB KEYBOARD QUIET late=\d+ max_events=\d+ reports=(\d+)$", re.M)
UNCREDITED = re.compile(rb"XHCI EVENT UNCREDITED final-rescan streak=\d+ generation=\d+\n")


def require(value, message):
    if not value:
        raise RuntimeError(message)


def console_bytes(data):
    # In this controlled QEMU fixture, complete configured trace records can
    # interrupt UART text between any two bytes. Their LF is not a UART LF.
    # The fixed guest programs/inputs do not print these trace record names.
    return TRACE_RECORD.sub(b"", data)


def shell_bytes(data):
    # Fixture programs never print these diagnostic names. Removing their
    # complete records reconstructs the user writes without changing case,
    # control bytes or malformed/unrecognized records.
    return SHELL_DIAGNOSTIC.sub(b"", console_bytes(data))


def complete_lines(text):
    """Text up to and including its last newline. A line the guest is still writing must not match: with re.M,
    `$` also matches at the end of the buffer, so a half-written "tick=254" read as 254 before its final 0
    arrived (merge73 deck r2's false usb-keyboard-test-cases failure). Applied after normalization, because a
    trace record's LF is not a UART LF and can follow a half-written UART line."""
    return text[:text.rfind(b"\n") + 1]


def raw_position(data, serial_position):
    skipped = 0
    for record in TRACE_RECORD.finditer(data):
        if record.start() - skipped > serial_position:
            break
        skipped += record.end() - record.start()
    return serial_position + skipped


def kernel_descriptor_reads(records):
    # The final device reset precedes the native xHCI enumeration. Firmware
    # may have fetched the complete configuration before that reset. Require
    # the native repeated device-descriptor reads to identify this segment.
    reset = max(n for n, record in enumerate(records) if record.get("reset"))
    native = records[reset + 1:]
    require(sum(r.get("descriptor") == 1 and r.get("requested") == 18 for r in native) >= 2,
            "native descriptor rereads missing after reset")
    return native


def normal_reports(data):
    active = {}
    reports = 0
    for line in data.splitlines():
        start = re.search(rb"usb_xhci_xfer_start (\S+): slotid (\d+), epid (\d+), streamid (\d+)$", line)
        success = re.search(rb"usb_xhci_xfer_success (\S+): len (\d+)$", line)
        if start:
            active[start[1]] = tuple(map(int, start.groups()[1:]))
        if success:
            identity = active.pop(success[1], None)
            reports += int(identity == (1, 3, 0) and success[2] == b"8")
    return reports


def check_sustained(data, reports):
    """Every report of one uninterrupted generation, with no runtime fault,
    fence, recovery or route refusal before the final process stop."""
    serial = console_bytes(data)
    require(reports >= 200, "sustained case below 200 reports")
    for marker in [b"CompletedWithoutInterrupt", b"USB KEYBOARD FAILED", b"USB KEYBOARD SUCCESSOR",
                   b"USB KEYBOARD RECOVERY", b"USB KEYBOARD RECLAIM"]:
        require(marker not in serial, f"sustained run hit {marker!r}")
    fences = re.findall(rb"^USB KEYBOARD FENCED reason=(.*)$", serial, re.M)
    require(fences == [b"processes finished"], f"sustained run fenced: {fences!r}")
    quiet = QUIET_REPORTS.findall(serial)
    require(len(quiet) == 1 and int(quiet[0]) >= reports, f"sustained reports {quiet!r} below {reports}")
    require(normal_reports(data) >= reports, "fewer actual eight-byte completions than sustained reports")
    uncredited = len(UNCREDITED.findall(serial))
    # A PASS with zero uncredited events never ran the final-rescan path:
    # it is regression evidence, not evidence that the lost-edge race was
    # met and absorbed.
    return {"reports": int(quiet[0]), "completions": normal_reports(data),
            "uncredited": uncredited, "final_rescan_exercised": uncredited > 0}


def check(data, keyboard=True, masked=False, accel="tcg"):
    require(accel in {"tcg", "kvm"}, "unsupported acceleration")
    serial = console_bytes(data)
    for marker in [b"SHELL SESSION OK\n", b"ABSD BOOT OK\n"]:
        require(marker in serial, f"missing {marker!r}")
    require(not re.search(rb"PANIC|KERNEL FAULT|USB KEYBOARD FAILED|QUARANTINED|SHELL SESSION FAILED", serial), "guest fault or failed driver")
    require(len(VECTOR.findall(data)) == len(DELIVERY.findall(data)), "unexpected USB-vector destination or delivery mode")
    progress = [tuple(map(int, m.groups())) for m in PROGRESS.finditer(serial)]
    require(all(0 < events <= 8 for _, events, _ in progress), "event budget exceeded")
    require(len({tick for tick, _, _ in progress}) == len(progress), "multiple device progress passes in one PIT tick")
    require(all(a[2] < b[2] for a, b in zip(progress, progress[1:])), "event acknowledgement did not advance")
    if keyboard:
        require(b"USB KEYBOARD READY\n" in serial, "keyboard not initialized")
        if accel == "tcg":
            require(DELIVERY.search(data), "no USB message to the BSP")
        else:
            require(progress, "no guest-side interrupt credit or completion progress")
        require(normal_reports(data) > 0, "no actual eight-byte normal-IN completion")
        enqueues = len(re.findall(rb"USB KEYBOARD ENQUEUED ", serial))
        require(normal_reports(data) >= enqueues, "enqueue receipts exceed actual report completions")
    if masked:
        require(not VECTOR.search(data), "masked vector delivered")
        require(b"Interrupt(CompletedWithoutInterrupt)" in serial, "wrong masked-route refusal")
    stop = [b"USB KEYBOARD STATE Halting\n", b"USB KEYBOARD HALTED stop=device-reported bme-readback=clear\n",
            b"USB KEYBOARD STATE Draining\n", b"USB KEYBOARD STATE Clean\n", b"USB KEYBOARD QUIET "]
    fenced = b"USB KEYBOARD STATE Fenced\n"
    if fenced in serial or any(marker in serial for marker in stop):
        for marker in stop:
            require(marker in serial, f"stop incomplete: {marker!r}")
        # Initialization can start already fenced after refusing a device.
        order = [serial.index(marker) for marker in ([fenced] if fenced in serial else []) + stop]
        require(order == sorted(order), "wrong stop order")
        quiet = serial.index(b"USB KEYBOARD QUIET ")
        after = data[raw_position(data, quiet):]
        require(not VECTOR.search(after), "USB message after quiet")
        require(not re.search(rb"usb_xhci_(oper_write|runtime_write|port_write|doorbell_write)\b|msix_write_config ", after), "device writes after quiet")
        require(b"USB KEYBOARD ENQUEUED " not in serial[quiet:], "input published after stop")
    elif keyboard:
        require(False, "keyboard never stopped")


class Guest:
    def __init__(self, name, qemu, work, serial=False, variant=None, keyboard=True,
                 devices=None, paused=False, extra_traces=(), accel="tcg"):
        require(accel in {"tcg", "kvm"}, "unsupported acceleration")
        self.name = name
        self.accel = accel
        self.path = work / (name + ".log")
        self.path.write_bytes(b"")
        self.output = self.path.open("ab")
        self.scratch = tempfile.TemporaryDirectory(prefix="absd-usb2-")
        self.qmp_path = Path(self.scratch.name) / "qmp"
        self.serial = None
        self.qmp = None
        self.fixture = None
        self.deadline = time.monotonic() + 90
        variant = variant or VARIANT or (name if name in {"masked", "console-test"} or name.startswith("combo-") else "base")
        args = qemu + ["-accel", self.accel, "-m", "128M", "-display", "none", "-nic", "none", "-no-reboot", "-no-shutdown",
            "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-cdrom", str(ROOT / f"build/absd-usb-keyboard-{variant}.iso"),
            "-qmp", f"unix:{self.qmp_path},server=on,wait=off"]
        # One inherited append descriptor preserves emitted UART/trace byte order.
        # A file sink keeps draining output while the host waits for guest exit.
        args += ["-serial", "stdio"]
        if paused:
            args += ["-S"]
        for trace in TRACES + list(extra_traces):
            args += ["-trace", trace]
        if devices is not None:
            args += devices
        elif name not in {"absent", "combo-probe", "combo-ap"}:
            msi = route_of(name) == "msi" and name not in {"nec", "sustained-nec"}
            device = "nec-usb-xhci" if msi or name in {"nec", "no-msix", "sustained-nec"} else "qemu-xhci"
            # Neither capability: INTx only, which the driver refuses.
            extra = ",msi=off,msix=off" if name == "no-msix" else ",msi=on,msix=off" if msi else ""
            extra += ",p2=12,p3=4" if name == "flood" else ",p2=8,p3=4" if name == "bootstick" else ""
            args += ["-device", device + ",id=xhci" + extra]
            if name == "unsupported":
                args += ["-device", "usb-mouse,id=mouse,bus=xhci.0,port=1"]
            elif keyboard:
                port = 6 if name == "bootstick" else 2 if name in {"large-descriptor", "bad-neighbor", "bad-descriptor"} else 1
                args += ["-device", f"usb-kbd,id=kbd,bus=xhci.0,port={port}"]
            if name in {"large-descriptor", "bad-neighbor", "bad-descriptor"}:
                fixture = runpy.run_path(str(ROOT / "scripts/usb-large-descriptor.py"))
                path = Path(self.scratch.name) / "usb"
                self.fixture = fixture["LargeDescriptor"](path, work / (name + "-device.json"),
                    descriptor_fault="transaction-device" if name == "bad-neighbor" else "bad-device" if name == "bad-descriptor" else None)
                args += ["-S", "-chardev", f"socket,id=usbfixture,path={path}",
                         "-device", "usb-redir,id=large,bus=xhci.0,port=1,chardev=usbfixture"]
            if name == "bootstick":
                self.disk = work / "read-only-stick.img"
                self.disk.write_bytes(b"USB unsupported-class fixture\n".ljust(65536, b"\0"))
                args += ["-drive", f"if=none,id=stick,file={self.disk},format=raw,readonly=on",
                         "-device", "usb-storage,id=stick-device,bus=xhci.0,port=5,drive=stick"]
        self.process = subprocess.Popen(args, cwd=ROOT, stdin=subprocess.PIPE if serial else subprocess.DEVNULL, stdout=self.output, stderr=subprocess.STDOUT)
        self.serial = self.process.stdin
        try:
            helpers = runpy.run_path(str(ROOT / "scripts/xhci-observe.py"))
            self.qmp = helpers["Qmp"](str(self.qmp_path), self.process, self.deadline)
            self.qmp.sock.settimeout(5)
            if self.fixture:
                self.qmp.execute("cont")
                require(self.fixture.connected.wait(timeout=5), "descriptor fixture did not connect")
        except BaseException:
            self.close()
            raise

    def data(self):
        return self.path.read_bytes()

    def console(self):
        return console_bytes(self.data())

    def wait(self, pattern, start=0, *, shell=False, prompt=False):
        """Wait for PATTERN in complete lines. prompt=True is only for a prompt such as `> `, which is legitimately
        an incomplete line: it searches the whole buffer and may not capture a value."""
        normalize = shell_bytes if shell else console_bytes
        lines = (lambda text: text) if prompt else complete_lines
        require(not (prompt and re.compile(pattern).groups), "a prompt wait must not capture a value")
        while time.monotonic() < self.deadline:
            data = self.data()
            match = re.search(pattern, lines(normalize(data[start:])), re.M)
            if match:
                return match
            require(self.process.poll() is None, f"guest exited before {pattern!r}")
            time.sleep(.005)
        raise RuntimeError(f"deadline waiting for {pattern!r}")

    def key(self, code, down=True, wait=True):
        before = len(self.data())
        self.qmp.execute("input-send-event", events=[{"type": "key", "data": {"down": down, "key": {"type": "qcode", "data": code}}}])
        if wait:
            self.wait(rb"USB KEYBOARD PROGRESS ", before)

    def tap(self, code):
        self.key(code)
        self.key(code, False)

    def type(self, text, final=False):
        names = {"\n": "ret", " ": "spc", "-": "minus"}
        for n, char in enumerate(text):
            code = names.get(char, char)
            self.key(code)
            if not (final and n == len(text) - 1):
                self.key(code, False)

    def write_serial(self, text):
        require(self.serial is not None, "case has read-only serial capture")
        self.wait(CONSOLE_BLOCKED)
        self.serial.write(text.encode())
        self.serial.flush()

    def endpoint(self, work):
        self.wait(rb"^USB KEYBOARD READY$")
        match = ENDPOINT.search(self.console())
        require(match, "missing endpoint identity")
        self.qmp.execute("stop")
        context = self.qmp.words(int(match[7], 16), 5)
        self.qmp.execute("cont")
        require(tuple(map(int, match.groups()[2:5])) == (3, 8, 6), "unexpected boot-keyboard endpoint")
        require(context[0] & 7 == 1 and (context[0] >> 16) & 255 == 6, "endpoint not Running with required interval")
        require((context[1] >> 3) & 7 == 7 and context[1] >> 16 == 8, "not an eight-byte interrupt-IN endpoint")
        dequeue = ((context[3] << 32) | context[2]) & ~15
        ring = int(match[6], 16)
        require(ring <= dequeue < ring + 7 * 16, "dequeue outside owned normal-IN ring")
        require(context[4] == (8 << 16) | 8, "endpoint service/TRB lengths wrong")
        (work / (self.name + "-endpoint.json")).write_text(json.dumps({"guest_fields": [x.decode() for x in match.groups()], "context": context}, indent=2) + "\n")

    def finish(self, expected=3):
        status = self.process.wait(timeout=max(1, self.deadline - time.monotonic()))
        require(status == expected, f"QEMU exit {status}, expected {expected}")
        return self.data()

    def close(self):
        if self.process.poll() is None:
            self.process.kill()  # Exact owned child, never a process pattern.
            self.process.wait()
        if self.fixture is not None:
            self.fixture.close()
        if self.qmp is not None:
            self.qmp.lines.close()
            self.qmp.sock.close()
        if self.serial is not None:
            self.serial.close()
        self.output.close()
        self.scratch.cleanup()


def run_case(name, qemu, work):
    writable = name in {"mixed", "absent", "unsupported", "no-msix", "masked", "unplug", "replug"}
    g = Guest(name, qemu, work, serial=writable, accel=ACCEL)
    try:
        if name.startswith("combo-"):
            status = g.process.wait(timeout=60)
            data = g.data()
            reason = b"test-requires-shell-keyboard" if name == "combo-test" else b"recovery-requires-keyboard" if name == "combo-recovery" else b"combination=ap-or-probe"
            require(status == 7 and b"USB KEYBOARD REFUSED " + reason + b"\n" in console_bytes(data), "combination not refused")
            require(b"XHCI CLAIMED" not in console_bytes(data) and not VECTOR.search(data), "refused boot touched controller")
            return
        keyboard = name not in {"absent", "unsupported", "no-msix", "masked"}
        if keyboard:
            g.endpoint(work)
        if name == "console-test":
            g.wait(rb"^USB CONSOLE READY$")
            g.type("a")
            g.wait(rb"^USB CONSOLE QUEUE READY$")
            g.type("b")
            g.wait(rb"USB KEYBOARD ENQUEUED bytes=1 total=2 dropped=0$")
            g.wait(rb"^USB CONSOLE RIGHTS OK$")
            g.wait(rb"^USB CONSOLE RACE ARMED$")
            g.key("c", wait=False)
            held = g.wait(rb"^USB KEYBOARD TEST RACE HELD deadline=(\d+)$")
            g.key("c", False, wait=False)
            released = g.wait(rb"^USB KEYBOARD TEST RACE RELEASED tick=(\d+)$")
            require(int(released[1]) >= int(held[1]), "fixture released before timed wait expired")
            g.wait(rb"^USB CONSOLE RACE OK$")
        else:
            g.wait(rb"^> ", prompt=True)
            if name in {"keyboard", "nec", "msi", "bootstick", "large-descriptor", "bad-neighbor", "bad-descriptor"}:
                g.type("hello-b\n")
                g.wait(rb"shell: hello-b exited 0", shell=True)
                if name == "bootstick":
                    require(b"USB KEYBOARD UNSUPPORTED port=9\n" in g.console(), "lower-port USB2 storage not examined/refused")
                if name == "bad-neighbor":
                    require(any(r.get("status") == 4 for r in g.fixture.records), "no transaction-error device response")
                    require(g.fixture.error is None, f"descriptor fixture failed: {g.fixture.error}")
                if name == "bad-descriptor":
                    require(any(r.get("descriptor") == 1 and r.get("returned") == 18 for r in g.fixture.records), "no malformed device descriptor response")
                    require(g.fixture.error is None, f"descriptor fixture failed: {g.fixture.error}")
                if name == "large-descriptor":
                    serial = g.console()
                    require(serial.index(b"USB KEYBOARD UNSUPPORTED port=5\n") < serial.index(b"USB KEYBOARD ENDPOINT slot=1 port=6 "), "large lower-port device hid the keyboard")
                    native = kernel_descriptor_reads(g.fixture.records)
                    require(any(r.get("descriptor") == 2 and r["requested"] == 9 and r["config_total"] > 1024
                                for r in native), "no real large configuration header read")
                    require(not any(r.get("descriptor") == 2 and r["requested"] > 9
                                    for r in native), "oversized configuration fetched by native driver")
                    require(g.fixture.error is None, f"descriptor fixture failed: {g.fixture.error}")
                g.type("quit\n", final=True)
            elif name == "held":
                g.key("q")
                g.tap("shift")  # Modifier-only reports must not repeat held q.
                g.key("q", False)
                g.type("uit\n", final=True)
            elif name == "modifiers":
                g.key("shift"); g.tap("a"); g.key("shift", False); g.tap("ret")
                g.wait(rb"shell: unknown program A\n", shell=True)
                before = len(g.data()); g.tap("caps_lock"); g.type("a\n")
                g.wait(rb"shell: unknown program A\n", before, shell=True)
                g.tap("caps_lock")
                g.key("ctrl"); g.tap("c"); g.key("ctrl", False); g.tap("ret")
                g.wait(rb"shell: unknown program \x03\n", shell=True)
                g.type("quit\n", final=True)
            elif name == "idle":
                idle = g.wait(IDLE)
                require(int(idle[1]) > 200, "insufficient no-key interval")
                g.type("quit\n", final=True)
            elif name == "mixed":
                g.type("h")
                g.wait(rb"USB KEYBOARD ENQUEUED bytes=1 total=1 dropped=0$")
                g.write_serial("ello-b\n")
                g.wait(rb"shell: hello-b exited 0", shell=True)
                g.type("q")
                g.wait(rb"USB KEYBOARD ENQUEUED bytes=1 total=2 dropped=0$")
                g.write_serial("uit\n")
            elif name in {"unplug", "replug"}:
                g.wait(IDLE)
                g.qmp.execute("device_del", id="kbd")
                g.wait(rb"^USB KEYBOARD QUIET ")
                require(b"USB KEYBOARD FENCED reason=disconnected\n" in g.console(), "disconnect did not fence")
                if name == "replug":
                    before = len(g.data())
                    g.qmp.execute("device_add", driver="usb-kbd", id="kbd2", bus="xhci.0", port="1")
                    g.key("q", wait=False)
                    time.sleep(.1)
                    require(b"USB KEYBOARD ENQUEUED" not in console_bytes(g.data()[before:]), "terminal driver rebound implicitly")
                g.write_serial("quit\n")
            elif name in {"sustained", "sustained-nec", "sustained-msi"}:
                # Modifier-only reports reach the report path without
                # filling the shell line. Each tap waits for its progress.
                g.deadline = time.monotonic() + 120 + SUSTAINED * 0.25
                for n in range(SUSTAINED // 2):
                    g.tap("shift" if n % 2 else "ctrl")
                g.type("quit\n", final=True)
            elif name == "flood":
                idle = g.wait(IDLE)
                for action in ["add", "del"]:
                    prior = PROGRESS.findall(g.console())
                    baseline = int(prior[-1][2]) if prior else int(idle[2])
                    before = len(g.data())
                    g.qmp.execute("stop")
                    for port in range(2, 13):
                        if action == "add":
                            g.qmp.execute("device_add", driver="usb-mouse", id=f"mouse{port}", bus="xhci.0", port=str(port))
                        else:
                            g.qmp.execute("device_del", id=f"mouse{port}")
                    g.qmp.execute("cont")
                    g.wait(rb"USB KEYBOARD PROGRESS tick=\d+ events=8 acknowledged=\d+$", before)
                    while True:
                        progress = PROGRESS.findall(console_bytes(g.data()[before:]))
                        if sum(int(x[1]) for x in progress) >= 11:
                            break
                        require(time.monotonic() < g.deadline and g.process.poll() is None, "port flood not acknowledged")
                        time.sleep(.005)
                    require(int(progress[-1][2]) >= baseline + 11, "flood acknowledgement counter did not advance")
                g.type("quit\n", final=True)
            else:
                if name in {"unsupported", "masked"}:
                    g.wait(rb"^USB KEYBOARD QUIET ")
                g.write_serial("quit\n")
        data = g.finish()
        check(data, keyboard=keyboard, masked=name == "masked", accel=g.accel)
        extra = check_sustained(data, SUSTAINED) if name.startswith("sustained") else {}
        serial = console_bytes(data)
        if keyboard or name in {"unsupported", "masked"}:
            check_route(data, "msix" if name in {"nec", "sustained-nec"} else route_of(name))
        if not keyboard:
            require(b"USB KEYBOARD READY" not in serial, "refused device became keyboard")
        if name == "absent":
            require(b"USB KEYBOARD REFUSED Absent\n" in serial, "wrong absent-controller refusal")
        if name == "no-msix":
            require(b"USB KEYBOARD REFUSED Interrupt(MissingMsi)\n" in serial, "wrong missing-route refusal")
            require(not MODE.search(serial), "refused controller reported an interrupt mode")
        if name == "unsupported":
            require(b"USB KEYBOARD UNSUPPORTED port=" in serial and b"INITIALIZATION FAILED" not in serial,
                    "unsupported class was not cleanly examined/refused")
        if name in {"absent", "no-msix"}:
            require(not VECTOR.search(data), "pre-arm refusal received USB delivery")
        if name == "bootstick":
            require(g.disk.read_bytes() == b"USB unsupported-class fixture\n".ljust(65536, b"\0"), "read-only storage fixture changed")
        return extra
    finally:
        g.close()


def self_test():
    class CapturedGuest:
        def __init__(self, data):
            self.observation = data
            self.deadline = time.monotonic() + 1
            self.process = self

        def data(self):
            return self.observation

        def poll(self):
            return 0

    # Reproduce the actual CapsLock capture: the correct A is followed by a
    # native progress record before the shell's own newline. Native checks
    # must still see that record, and wrong user bytes must remain wrong.
    diagnostic = b"USB KEYBOARD PROGRESS tick=89 events=1 acknowledged=30\n"
    interleaved = b"shell: unknown program A" + diagnostic + b"\n"
    Guest.wait(CapturedGuest(interleaved), rb"shell: unknown program A\n", shell=True)
    Guest.wait(CapturedGuest(interleaved), PROGRESS.pattern)
    for bad in [interleaved.replace(b"program A", b"program a"),
                interleaved.replace(b"events=1", b"events=bad")]:
        try:
            Guest.wait(CapturedGuest(bad), rb"shell: unknown program A\n", shell=True)
        except RuntimeError:
            continue
        raise RuntimeError("shell reconstruction accepted wrong bytes or a malformed diagnostic")
    # Only complete lines match. A buffer that ends mid-number never satisfies a wait (it times out), even
    # when a complete trace record follows the half-written UART text; the same guest, once the line is
    # complete, yields the full number.
    class RunningGuest(CapturedGuest):
        def poll(self):
            return None  # Still running: only the deadline can end the wait.

    class GrowingGuest(RunningGuest):
        def __init__(self, reads):
            super().__init__(b"")
            self.reads = list(reads)

        def data(self):
            if len(self.reads) > 1:
                self.observation = self.reads.pop(0)
            else:
                self.observation = self.reads[0]
            return self.observation

    released = rb"^USB KEYBOARD TEST RACE RELEASED tick=(\d+)$"
    trace = b"usb_xhci_doorbell_write off 0x0000 val 0x00000001\n"
    for partial in (b"USB KEYBOARD TEST RACE RELEASED tick=254",
                    b"USB KEYBOARD TEST RACE RELEASED tick=254" + trace):
        guest = RunningGuest(b"USB KEYBOARD TEST RACE HELD deadline=2540\n" + partial)
        guest.deadline = time.monotonic() + 0.05
        try:
            Guest.wait(guest, released)
        except RuntimeError as error:
            require(str(error).startswith("deadline waiting"), f"incomplete line refused for another reason: {error}")
        else:
            raise RuntimeError(f"wait matched an incomplete line: {partial!r}")
    grown = Guest.wait(GrowingGuest([b"USB KEYBOARD TEST RACE RELEASED tick=254",
                                     b"USB KEYBOARD TEST RACE RELEASED tick=254" + trace,
                                     b"USB KEYBOARD TEST RACE RELEASED tick=254" + trace + b"0\n"]), released)
    require(grown[1] == b"2540", f"completed line read as {grown[1]!r}, expected 2540")
    # A prompt has no newline of its own: prompt=True finds it at the end of the buffer, a line wait does not,
    # and a prompt wait cannot capture a value.
    Guest.wait(RunningGuest(b"ABSD shell\n> "), rb"^> ", prompt=True)
    guest = RunningGuest(b"ABSD shell\n> ")
    guest.deadline = time.monotonic() + 0.05
    try:
        Guest.wait(guest, rb"^> ")
    except RuntimeError as error:
        require(str(error).startswith("deadline waiting"), f"prompt refused for another reason: {error}")
    else:
        raise RuntimeError("a line wait matched a newline-less prompt")
    try:
        Guest.wait(RunningGuest(b"tick=254"), rb"tick=(\d+)", prompt=True)
    except RuntimeError as error:
        require("must not capture" in str(error), f"capturing prompt wait refused for another reason: {error}")
    else:
        raise RuntimeError("a prompt wait was allowed to capture a value")
    class SerialFixture:
        def __init__(self, observation):
            self.serial = io.BytesIO()
            self.observation = observation

        def wait(self, pattern):
            require(re.search(pattern, self.observation, re.M), "fixture read has not blocked")

    # The old prompt-only handshake writes before the blocked-read condition.
    # Exercise the real injection method, with an observation that cannot yet
    # satisfy that condition. No input may escape while wait is unsatisfied.
    early = SerialFixture(b"> ")
    try:
        Guest.write_serial(early, "quit\n")
    except RuntimeError as error:
        require(str(error) == "fixture read has not blocked", "wrong readiness refusal")
    else:
        raise RuntimeError("serial input admitted at prompt before the read blocked")
    require(early.serial.getvalue() == b"", "input escaped before blocked-read observation")
    ready = SerialFixture(b"> \nSHELL CONSOLE BLOCKED\n")
    Guest.write_serial(ready, "quit\n")
    require(ready.serial.getvalue() == b"quit\n", "blocked reader did not admit exact input")
    for prefix in [b"", b"> "]:
        require(re.search(IDLE, prefix + b"USB KEYBOARD IDLE ticks=250 outstanding=1 acknowledged=18\n", re.M), "idle receipt after prompt not recognized")
    good = (b"USB KEYBOARD READY\n"
            b"usb_xhci_xfer_start 0x123: slotid 1, epid 3, streamid 0\n"
            b"usb_xhci_xfer_success 0x123: len 8\n"
            b"apic_deliver_irq dest 0 dest_mode 0 delivery_mode 0 vector 208 trigger_mode 0\n"
            b"USB KEYBOARD PROGRESS tick=1 events=1 acknowledged=20\n"
            b"USB KEYBOARD STATE Fenced\nUSB KEYBOARD STATE Halting\n"
            b"USB KEYBOARD HALTED stop=device-reported bme-readback=clear\nUSB KEYBOARD STATE Draining\n"
            b"USB KEYBOARD STATE Clean\nUSB KEYBOARD QUIET late=0 max_events=1 reports=1\n"
            b"SHELL SESSION OK\nABSD BOOT OK\n")
    check(good)
    kvm_good = good.replace(b"apic_deliver_irq dest 0 dest_mode 0 delivery_mode 0 vector 208 trigger_mode 0\n", b"")
    check(kvm_good, accel="kvm")
    for missing in (b"USB KEYBOARD READY\n", b"USB KEYBOARD PROGRESS tick=1 events=1 acknowledged=20\n"):
        try:
            check(kvm_good.replace(missing, b""), accel="kvm")
        except RuntimeError:
            continue
        raise RuntimeError("KVM oracle accepted missing guest-side credit")
    sustained_good = good.replace(b"USB KEYBOARD QUIET late=0 max_events=1 reports=1\n",
                                  b"USB KEYBOARD QUIET late=0 max_events=1 reports=200\n").replace(
        b"USB KEYBOARD STATE Fenced\n", b"USB KEYBOARD FENCED reason=processes finished\nUSB KEYBOARD STATE Fenced\n")
    completion = b"usb_xhci_xfer_start 0x1: slotid 1, epid 3, streamid 0\nusb_xhci_xfer_success 0x1: len 8\n"
    sustained_good += completion * 200
    assert check_sustained(sustained_good, 200)["reports"] == 200
    for bad in [sustained_good.replace(b"reports=200", b"reports=86"),
                sustained_good + b"USB KEYBOARD FAILED Interrupt(CompletedWithoutInterrupt)\n",
                sustained_good.replace(b"reason=processes finished", b"reason=runtime fault"),
                sustained_good + b"USB KEYBOARD SUCCESSOR retired=1 generation=2 attempt=1\n",
                sustained_good.replace(completion * 200, completion * 150)]:
        try:
            check_sustained(bad, 200)
        except RuntimeError:
            continue
        raise RuntimeError("sustained oracle accepted a short, faulted or recovered run")
    prefixed = good
    for marker in [b"apic_deliver_irq", b"usb_xhci_xfer_start", b"usb_xhci_xfer_success"]:
        prefixed = prefixed.replace(marker, b"> " + marker)
    check(prefixed)
    irq = b"apic_deliver_irq dest 0 dest_mode 0 delivery_mode 0 vector 208 trigger_mode 0\n"
    interleaved = good.replace(b"USB KEYBOARD READY", b"USB KEY" + irq + b"BOARD READY")
    check(interleaved)
    queue = b"USB CONSOLusb_xhci_xfer_success 0x123: len 8\nE QUEUE READY\n"
    require(console_bytes(queue) == b"USB CONSOLE QUEUE READY\n", "trace interrupted native receipt")
    initial_stop = b"USB KEYBOARD UNAVAILABLE serial_fallback=1\n" + good[good.index(b"USB KEYBOARD STATE Halting"):]
    check(initial_stop, keyboard=False)
    bad = [good.replace(b"dest 0 dest_mode", b"dest 1 dest_mode"),
           good.replace(b"epid 3", b"epid 1"), good.replace(b"len 8", b"len 7"),
           good.replace(b"events=1 acknowledged", b"events=9 acknowledged"),
           good.replace(b"USB KEYBOARD HALTED stop=device-reported bme-readback=clear\n", b""),
           good + b"apic_deliver_irq dest 0 dest_mode 0 delivery_mode 0 vector 208 trigger_mode 0\n",
           good + b"usb_xhci_doorbell_write off 0x0004, val 0x00000003\n",
           b"apic_deliver_irq dest 1 dest_mode 0 delivery_mode 0 vector 208 trigger_mode 0\n" + good,
           good.replace(b"SHELL SESSION OK\n", b"SHELL SESSION FAILED\n"),
           b"> apic_deliver_irq dest 1 dest_mode 0 delivery_mode 0 vector 208 trigger_mode 0\n" + good,
           good + b"> apic_deliver_irq dest 0 dest_mode 0 delivery_mode 0 vector 208 trigger_mode 0\n",
           good + b"> usb_xhci_doorbell_write off 0x0004, val 0x00000003\n",
           good.replace(b"USB KEYBOARD QUIET ", b"USB KEYBOARD QUIusb_xhci_doorbell_write off 0x0004, val 0x00000003\nET ")]
    for data in bad:
        try:
            check(data)
        except RuntimeError:
            continue
        raise RuntimeError("keyboard oracle accepted a deterministic negative control")
    for marker in [b"USB KEYBOARD HALTED stop=device-reported bme-readback=clear\n", b"USB KEYBOARD STATE Draining\n"]:
        try:
            check(initial_stop.replace(marker, b""), keyboard=False)
        except RuntimeError:
            continue
        raise RuntimeError("keyboard oracle accepted an incomplete initial stop")
    msix_mode = b"XHCI INTERRUPT mode=msix vectors=16\n"
    msi_mode = b"XHCI INTERRUPT mode=msi vectors=1 capable=16 address64=1 per_vector_mask=0 interrupters=1/16\n"
    check_route(msix_mode + good, "msix")
    check_route(msi_mode + good, "msi")
    for data, route in [(good, "msi"), (msix_mode + good, "msi"), (msi_mode + good, "msix"),
                        (msi_mode + msi_mode + good, "msi"), (msi_mode.replace(b"vectors=1 ", b"vectors=2 ") + good, "msi"),
                        (b"> " + msi_mode + good, "msi")]:
        try:
            check_route(data, route)
        except RuntimeError:
            continue
        raise RuntimeError("route oracle accepted a missing, wrong, repeated or malformed mode line")
    print(f"usb-keyboard-test: oracle passed 8 positive and {len(bad) + 15} negative controls")


def main():
    if sys.argv[1:] == ["--self-test"]:
        self_test(); return
    require(ACCEL in {"tcg", "kvm"}, "unsupported acceleration")
    require(ROUTE in {"msix", "msi"}, "unsupported interrupt route")
    qemu = shlex.split(sys.argv[1] if len(sys.argv) > 1 else "qemu-system-x86_64")
    parent = ROOT / "build/usb-keyboard"; parent.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="run-", dir=parent))
    selected = os.environ.get("USB_KEYBOARD_CASES", "").split() or CASES
    require(not set(selected) - set(CASES), "unknown case selection")
    results = []
    name = "setup"
    try:
        for name in selected:
            start = time.monotonic()
            extra = run_case(name, qemu, work) or {}
            results.append({"case": name, "result": "PASS", "accel": ACCEL, "route": ROUTE,
                            "seconds": round(time.monotonic() - start, 3), **extra})
            print(f"usb-keyboard-test: {name}: PASS {extra or ''}".rstrip(), flush=True)
    except BaseException as error:
        results.append({"case": name, "result": "FAIL", "reason": str(error)})
        raise
    finally:
        (work / "results.json").write_text(json.dumps(results, indent=2) + "\n")
        print(f"usb-keyboard-test: logs {work}", flush=True)
    print(f"usb-keyboard-test: {len(results)} cases passed")


if __name__ == "__main__":
    main()
