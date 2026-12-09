#!/usr/bin/env python3
import pathlib
import sys

ALPHABET = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def expected():
    body = bytearray(ALPHABET[(index + index // 256) % len(ALPHABET)] for index in range(65536))
    for block in range(256):
        body[block * 256:block * 256 + 8] = block.to_bytes(8, "little")
    child = bytes(body) + b"\nLINUX L2 BULK READV WRITABLE OK\n"
    return child + child + b"LINUX L2 BULK NATIVE OK\n"


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: write-linux-l2-bulk-expected.py OUTPUT")
    pathlib.Path(sys.argv[1]).write_bytes(expected())


if __name__ == "__main__":
    main()
