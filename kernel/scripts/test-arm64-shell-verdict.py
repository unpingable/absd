#!/usr/bin/env python3
"""Host-only positive and negative controls for scripts/arm64-shell-test.py.

Uses a lightweight synthetic Python guest implementing the interactive serial
shell protocol so every failure condition (panic, wrong boot profile, dropped
input, missing blocked read, premature EOF, nonzero QEMU exit) is verified
without booting QEMU.
"""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
HARNESS = HERE / "arm64-shell-test.py"

FAKE_GUEST = r"""
import os
import sys

mode = sys.argv[1]

def send(data):
    os.write(1, data)

def read_line():
    buf = bytearray()
    prev_cr = False
    while True:
        chunk = os.read(0, 64)
        if not chunk:
            return None
        for b in chunk:
            if prev_cr and b == 10:
                prev_cr = False
                continue
            prev_cr = (b == 13)
            if b in (8, 127):
                if buf:
                    buf.pop()
                    send(b"\x08 \x08")
            elif b in (10, 13):
                send(b"\n")
                return bytes(buf)
            elif 32 <= b <= 126 and len(buf) < 96:
                buf.append(b)
                send(bytes([b]))

send(b"ABSD ARM64 KERNEL BOOT\n")
if mode == "wrong-profile":
    send(b"ARM A2 OK\n")
send(b"SHELL AUTHORITY handles=1 kinds=console\n")
send(b"absd shell: program [argument] [& or |], jobs, wait, kill N, or quit\n")
send(b"Programs: hello-b, exit7, sleeper [ticks], trap\n> ")

jobs_active = False
while True:
    line = read_line()
    if line is None:
        sys.exit(0)
    if line == b"exit7":
        send(b"shell: exit7 exited 7\n> ")
    elif line == b"help":
        send(b"Programs: hello-b, exit7, sleeper [ticks], trap\n> ")
    elif line == b"hello-b |":
        send(
            b"shell: hello-b exited 0\n"
            b"shell: captured 33 bytes from hello-b\n"
            b"user-B: hello from ELF userspace\n> "
        )
    elif line == b"sleeper 60000 &":
        jobs_active = True
        send(b"shell: started sleeper as job 1 (pid 5)\n> ")
    elif line == b"jobs":
        if jobs_active:
            send(b"job 1: sleeper pid 5 waiting\n> ")
        else:
            send(b"shell: no jobs\n> ")
    elif line == b"kill 1":
        send(b"shell: killed job 1\n> ")
    elif line == b"wait":
        jobs_active = False
        send(b"shell: job 1 (sleeper) killed\n> ")
    elif line == b"shell |":
        send(b"shell: reserved boot program\n> ")
    elif line == b"fault":
        send(b"shell: unknown program fault\n> ")
    elif line == b"trap":
        send(b"FAULT1 pid=6 kind=undefined access=none user=1 address=0x1\n")
        send(b"shell: trap faulted vector 0\n> ")
    elif line == b"hello-b":
        send(b"user-B: hello from ELF userspace\nshell: hello-b exited 0\n> ")
    elif line == b"quit":
        send(b"shell: bye\n")
        if mode == "premature-eof":
            sys.exit(0)
        send(b"INIT REAP OK\n")
        send(b"USER EXIT pid=1 status=0\n")
        if mode == "panic":
            send(b"ABSD ARM PANIC: synthetic fault\n")
        elif mode == "assertion":
            send(b"ASSERTION FAILED: synthetic\n")
        if mode == "overrun":
            send(b"ARM SHELL UART overruns=1 corrupt=0\n")
        elif mode == "corrupt":
            send(b"ARM SHELL UART overruns=0 corrupt=1\n")
        else:
            send(b"ARM SHELL UART overruns=0 corrupt=0\n")
        if mode == "dropped":
            send(b"ARM SHELL INPUT reads=10 waits=9 dropped=1\n")
        elif mode == "no-waits":
            send(b"ARM SHELL INPUT reads=10 waits=0 dropped=0\n")
        elif mode != "missing-input":
            send(b"ARM SHELL INPUT reads=10 waits=9 dropped=0\n")
        send(b"ARM SHELL RECLAIM OK\nARM PSCI POWEROFF\n")
        sys.exit(2 if mode == "nonzero-exit" else 0)
    else:
        send(b"shell: unknown program " + line + b"\n> ")
"""


class Arm64ShellVerdictControls(unittest.TestCase):
    def run_mode(self, mode):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            guest_py = tmp_dir / "fake_guest.py"
            guest_py.write_text(FAKE_GUEST)
            log_path = tmp_dir / "serial.log"
            return subprocess.run(
                [
                    sys.executable,
                    "-I",
                    str(HARNESS),
                    str(log_path),
                    sys.executable,
                    "-I",
                    str(guest_py),
                    mode,
                ],
                capture_output=True,
                text=True,
                timeout=20,
            )

    def test_clean_session_passes(self):
        proc = self.run_mode("ok")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("ARM SHELL TEST OK", proc.stdout)

    def test_negative_controls_fail(self):
        for mode in (
            "panic",
            "assertion",
            "wrong-profile",
            "overrun",
            "corrupt",
            "dropped",
            "no-waits",
            "missing-input",
            "premature-eof",
            "nonzero-exit",
        ):
            with self.subTest(mode=mode):
                proc = self.run_mode(mode)
                self.assertNotEqual(
                    proc.returncode,
                    0,
                    f"negative control {mode!r} unexpectedly passed",
                )


if __name__ == "__main__":
    unittest.main()
