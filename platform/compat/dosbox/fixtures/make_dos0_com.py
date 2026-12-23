#!/usr/bin/env python3
import hashlib
import sys
from pathlib import Path


def u16(value):
    return value.to_bytes(2, "little")


def _oracle_require(condition, message=None):
    if not condition:
        raise AssertionError(message() if message is not None else "oracle check failed")


def main():
    if not __debug__:
        raise SystemExit("make_dos0_com: optimized Python is refused")
    if len(sys.argv) != 2:
        raise SystemExit("usage: make_dos0_com.py OUTPUT_DIRECTORY")
    output = Path(sys.argv[1])
    msg = b"DOS0 READY\r\n$"
    prompt = b"KEY=$"
    ending = b"\r\n$"
    code_length = 37
    msg_address = 0x100 + code_length
    prompt_address = msg_address + len(msg)
    ending_address = prompt_address + len(prompt)
    instructions = b"".join(
        [
            b"\xba" + u16(msg_address),
            b"\xb4\x09\xcd\x21",
            b"\xba" + u16(prompt_address),
            b"\xb4\x09\xcd\x21",
            b"\xb4\x00\xcd\x16",
            b"\x88\xc2",
            b"\xb4\x02\xcd\x21",
            b"\xba" + u16(ending_address),
            b"\xb4\x09\xcd\x21",
            b"\x30\xc0",
            b"\xb4\x4c\xcd\x21",
        ]
    )
    _oracle_require(len(instructions) == code_length, lambda: "DOS-0 instruction length differs")
    com = instructions + msg + prompt + ending
    _oracle_require(len(com) == 58, lambda: "DOS-0 COM length differs")
    output.mkdir(parents=True, exist_ok=True)
    (output / "dos0.com").write_bytes(com)
    lines = ["static const unsigned char dos0_com[] = {"]
    for offset in range(0, len(com), 12):
        lines.append("    " + " ".join(f"0x{byte:02x}," for byte in com[offset : offset + 12]))
    lines.append("};")
    (output / "dos0_com.h").write_text("\n".join(lines) + "\n")
    (output / "expected.txt").write_bytes(b"DOS0 READY\r\nKEY=A\r\n")
    print(f"DOS0 COM WRITTEN bytes={len(com)} sha256={hashlib.sha256(com).hexdigest()} out={output}")


if __name__ == "__main__":
    main()
