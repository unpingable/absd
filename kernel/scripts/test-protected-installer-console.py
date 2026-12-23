#!/usr/bin/env python3
"""Drive a protected no-target installer ISO inside an admitted QEMU worker."""

import argparse
import os
from pathlib import Path
import selectors
import subprocess
import time


def exchange(guest, serial):
    with selectors.DefaultSelector() as selector:
        selector.register(guest.stdout, selectors.EVENT_READ)

        def receive(marker):
            reply = bytearray()
            deadline = time.monotonic() + 30
            while marker is None or marker not in reply:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not selector.select(timeout=remaining):
                    raise RuntimeError(f"serial timeout waiting for {marker!r}")
                chunk = os.read(guest.stdout.fileno(), 4096)
                if not chunk:
                    if marker is not None:
                        raise RuntimeError(f"guest exited before {marker!r}")
                    break
                serial.write(chunk)
                serial.flush()
                reply.extend(chunk)
            return reply

        prompt = b"install> "
        boot = receive(b"You can also use the serial port.")
        if prompt in boot or b"Type help" in boot or b"serial-attached=true" in boot:
            raise RuntimeError("an unattended UART offered a command prompt")
        guest.stdin.write(b"\r")
        guest.stdin.flush()
        replies = [boot, receive(prompt)]
        for command in (
            b"help", b"devices", b"written", b"alibi", b"x", b"x" * 33, b"install 12345678", b"install", b"why", b"exit"
        ):
            guest.stdin.write(command + b"\r")
            guest.stdin.flush()
            replies.append(receive(None if command == b"exit" else prompt))
        return replies


def check(replies, status):
    boot, attached, help_reply, devices, written, alibi, unknown, truncated, token, install, why, _ = replies
    expected = (
        (boot, b"uart-detected=true ps2-attached=false usb-attached=false serial-attached=false"),
        (boot, b"This run of the installer has not written to any disk."),
        (boot, b"It is safe to reinstall on the same disk to start over."),
        (written, b"It is safe to reinstall on the same disk to start over."),
        (alibi, b"It is safe to reinstall on the same disk to start over."),
        (boot, b"INSTALL CONTAINMENT REFUSED reason=beyond-plan"),
        (boot, b"INSTALL REFUSED no-block-device: storage-binding-refused"),
        (attached, b"BOOTABLE yes scope=installer-console ps2=false serial=true usb=false"),
        (attached, b"Serial connection ready."),
        (attached, b"Ready. Type help"),
        (help_reply, b"Type written to check whether this run wrote to disk."),
        (why, b"Input is working."),
        (devices, b"INSTALL DEVICES shown="),
        (devices, b"filter=all"),
        (devices, b"PCI "),
        (alibi, b"INSTALL EFFECT no-commit-attempted"),
        (written, b"INSTALL EFFECT no-commit-attempted"),
        (unknown, b"Unknown command. Type help to see your choices."),
        (truncated, b"That command was too long or contained an invalid character."),
        (token, b"Unknown command."),
        (install, b"There is no current erase question. Type install to review your choices or why for details."),
        (why, b"INSTALL COMMAND REFUSED target-not-ready"),
    )
    for reply, marker in expected:
        if marker not in reply:
            raise RuntimeError(f"missing serial marker {marker!r}")
    for reply in (boot, written, alibi):
        if b"Only the disk you choose and confirm will be erased." not in reply:
            raise RuntimeError("missing disk selection warning")
        if b"No disks have been changed." in reply:
            raise RuntimeError("the installer claimed prior runs made no changes")
    for reply in (unknown, truncated, token, install):
        if b"INSTALL COMMAND REFUSED" in reply:
            raise RuntimeError("a command refusal exposed its diagnostic token before why")
    summary = next((line for line in boot.splitlines() if line.startswith(
        (b"The installer could not use", b"The storage controller", b"The installer could not")
    )), None)
    if summary is None or why.splitlines()[1:2] != [summary]:
        raise RuntimeError("why did not open with the no-target summary")
    for reply in (boot, why, written, alibi):
        for marker in (b"INSTALLABLE no", b"QUALIFIED no"):
            if marker not in reply:
                raise RuntimeError(f"missing posture marker {marker!r}")
    if status != 3:
        raise RuntimeError(f"QEMU exit {status}, expected clean debug-exit 3")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("iso", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if not args.iso.is_file():
        parser.error("expected a regular installer ISO file")
    args.output.mkdir()
    serial_path = args.output / "serial.log"
    worker_path = args.output / "qemu.log"
    command = [
        "qemu-system-x86_64", "-accel", "kvm", "-machine", "pc",
        "-cpu", "host", "-smp", "1", "-m", "1024", "-nodefaults",
        "-device", "VGA", "-display", "none", "-nic", "none",
        "-cdrom", str(args.iso.resolve()), "-boot", "d", "-no-reboot",
        "-monitor", "none", "-serial", "stdio",
        "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
    ]
    print(repr(command), flush=True)
    try:
        with serial_path.open("wb") as serial, worker_path.open("wb") as worker:
            with subprocess.Popen(
                command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=worker
            ) as guest:
                try:
                    replies = exchange(guest, serial)
                    status = guest.wait(timeout=5)
                finally:
                    if guest.poll() is None:
                        guest.kill()
    finally:
        for log in (serial_path, worker_path):
            data = log.read_bytes()
            for marker in (
                b"ABSD PANIC", b"KERNEL FAULT vector=", b"stop=failed",
                b"INSTALL CONTAINMENT LOST", b"INSTALLABLE yes", b"BLOCK DEVICE OK",
                b"INSTALL PLAN", b"INSTALL ERASE", b"INSTALL INSTALLED", b"INSTALL INCOMPLETE",
                b"INSTALL EFFECT UNCERTAIN",
            ):
                if marker in data:
                    raise RuntimeError(f"unexpected {marker!r} in {log}")
    check(replies, status)
    print(f"PASS no-target installer console: {args.iso.name}", flush=True)


if __name__ == "__main__":
    main()
