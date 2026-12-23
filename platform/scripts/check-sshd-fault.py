#!/usr/bin/env python3
"""Artifact gate for the sshd forced CONTROL fence (#384 native plan).

usage: check-sshd-fault.py absent ELF...
       check-sshd-fault.py present ELF SPEC

The forced fence is compiled only with sshd's `fault-qualification`
feature and configured only at build time (ABSD_SSHD_FORCE_FENCE=SPEC).
`absent` proves a production sshd carries neither the marker nor any spec;
`present` proves a qualification sshd carries the marker and exactly the
named spec. An accident guard, like check-native-netstack-elf.py: it reads
bytes and claims no integrity beyond them. served_kernel.py applies the
same marker refusal to every ordinary and release kernel build.
"""
import re
import sys
from pathlib import Path

MARKER = b"SSHD QUALIFICATION FORCED CONTROL FENCE"
SPEC = re.compile(rb"(?:all|receipts):[0-9]+|rebind:0")


def check(mode, elf, spec=None):
    data = Path(elf).read_bytes()
    if not data.startswith(b"\x7fELF"):
        raise ValueError(f"{elf}: not an ELF")
    if mode == "absent":
        if MARKER in data:
            raise ValueError(f"{elf}: production sshd carries the forced CONTROL fence")
        return
    if mode != "present" or spec is None or not SPEC.fullmatch(spec.encode()):
        raise ValueError("usage: present ELF SPEC with SPEC all:N, receipts:N or rebind:0")
    if MARKER not in data:
        raise ValueError(f"{elf}: qualification sshd lacks the forced CONTROL fence")
    if spec.encode() not in data:
        raise ValueError(f"{elf}: qualification sshd does not carry spec {spec}")


def main(argv):
    if len(argv) >= 2 and argv[0] == "absent":
        for elf in argv[1:]:
            check("absent", elf)
    elif len(argv) == 3 and argv[0] == "present":
        check("present", argv[1], argv[2])
    else:
        raise ValueError(__doc__.split("\n\n")[1])


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except ValueError as error:
        sys.exit(str(error))
