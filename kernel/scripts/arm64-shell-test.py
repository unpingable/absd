"""Drive a real serial session. A PSCI poweroff alone can also mean panic."""
import os
from pathlib import Path
import re
import selectors
import subprocess
import sys
import time


def exercise(guest, log):
    deadline = time.monotonic() + 60
    pending = bytearray()
    with selectors.DefaultSelector() as selector:
        selector.register(guest.stdout, selectors.EVENT_READ)

        def expect(marker):
            while marker not in pending:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not selector.select(remaining):
                    raise TimeoutError(f"waiting for {marker!r}, pending tail={bytes(pending[-300:])!r}")
                data = os.read(guest.stdout.fileno(), 4096)
                if not data:
                    raise RuntimeError(f"guest stopped before {marker!r}, pending tail={bytes(pending[-300:])!r}")
                log.write(data)
                pending.extend(data)
            del pending[:pending.index(marker) + len(marker)]

        def command(line, *markers):
            guest.stdin.write(line)
            guest.stdin.flush()
            for marker in markers:
                expect(marker)
            expect(b"> ")

        expect(b"SHELL AUTHORITY handles=1 kinds=console\n")
        expect(b"absd shell: ")
        expect(b"\n> ")
        # Split an input line across reads, including a correction and CRLF.
        guest.stdin.write(b"exit8")
        guest.stdin.flush()
        expect(b"exit8")
        command(b"\x7f7\r\n", b"shell: exit7 exited 7\n")
        # A werewolf holds down O. Only the first 96 bytes should echo and run.
        howl = b"aw" + b"o" * 94
        command(howl + b"oooo!\r", howl + b"\nshell: unknown program " + howl + b"\n")
        print("AWOO OK (96-byte howl, extra floof trimmed)")
        command(b"help\r", b"Programs: hello-b, exit7, sleeper [ticks], trap\n")
        command(b"hello-b |\n", b"shell: hello-b exited 0\n",
                b"shell: captured 33 bytes from hello-b\n", b"user-B: hello from ELF userspace\n")
        command(b"sleeper 60000 &\r", b"shell: started sleeper as job 1 ")
        command(b"jobs\r", b"job 1: sleeper pid ")
        command(b"kill 1\r", b"shell: killed job 1\n")
        command(b"wait\r", b"shell: job 1 (sleeper) killed\n")
        command(b"jobs\r", b"shell: no jobs\n")
        command(b"shell |\r", b"shell: reserved boot program\n")
        command(b"fault\r", b"shell: unknown program fault\n")
        command(b"trap\r", b"kind=undefined", b"shell: trap faulted vector 0\n")
        command(b"hello-b\r", b"user-B: hello from ELF userspace\n", b"shell: hello-b exited 0\n")
        guest.stdin.write(b"quit\r")
        guest.stdin.flush()
        expect(b"shell: bye\n")
        expect(b"INIT REAP OK\n")
        expect(b"USER EXIT pid=1 status=0\n")
        expect(b"ARM SHELL RECLAIM OK\nARM PSCI POWEROFF\n")
        extra, _ = guest.communicate(timeout=5)
        log.write(extra)
        if guest.returncode or pending or extra:
            raise RuntimeError(f"unexpected shutdown, QEMU status {guest.returncode}")


def main(path, command):
    with path.open("wb", buffering=0) as log, subprocess.Popen(
        command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0
    ) as guest:
        try:
            exercise(guest, log)
        finally:
            if guest.poll() is None:
                guest.kill()
    serial = path.read_bytes()
    if b"PANIC" in serial or b"ASSERTION FAILED" in serial or b"ARM A2 OK" in serial:
        raise RuntimeError("panic or incorrect boot profile")
    if not re.search(rb"^ARM SHELL UART overruns=0 corrupt=0$", serial, re.M):
        raise RuntimeError("UART errors or missing UART accounting")
    if not re.search(rb"^ARM SHELL INPUT reads=[1-9]\d* waits=[1-9]\d* dropped=0$", serial, re.M):
        raise RuntimeError("missing blocked console read or lost input")
    print(f"ARM SHELL TEST OK ({path})")


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2:])
