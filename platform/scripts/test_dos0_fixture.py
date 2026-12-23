#!/usr/bin/env python3
import hashlib
import re
import subprocess
import sys
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
generator = root / "compat/dosbox/fixtures/make_dos0_com.py"


def word(value):
    return value.to_bytes(2, "little")


msg = b"DOS0 READY\r\n$"
prompt = b"KEY=$"
ending = b"\r\n$"
msg_address = 0x125
prompt_address = 0x132
ending_address = 0x137
expected_instructions = b"".join(
    [
        b"\xba" + word(msg_address),
        b"\xb4\x09\xcd\x21",
        b"\xba" + word(prompt_address),
        b"\xb4\x09\xcd\x21",
        b"\xb4\x00\xcd\x16",
        b"\x88\xc2",
        b"\xb4\x02\xcd\x21",
        b"\xba" + word(ending_address),
        b"\xb4\x09\xcd\x21",
        b"\x30\xc0",
        b"\xb4\x4c\xcd\x21",
    ]
)
assert len(expected_instructions) == 37
assert msg_address == 0x100 + len(expected_instructions)
assert prompt_address == msg_address + len(msg)
assert ending_address == prompt_address + len(prompt)
expected = expected_instructions + msg + prompt + ending
assert len(expected) == 58

with tempfile.TemporaryDirectory(prefix="dos0-fixture-") as temporary:
    output = Path(temporary)
    subprocess.run([sys.executable, "-I", str(generator), str(output)], check=True)
    com = (output / "dos0.com").read_bytes()
    header = (output / "dos0_com.h").read_text()
    assert com == expected, "decoded instructions or string offsets differ"
    values = bytes(int(value, 16) for value in re.findall(r"0x([0-9a-fA-F]{2})", header))
    assert values == com, "the C header bytes differ from the COM file"
    assert (output / "expected.txt").read_bytes() == b"DOS0 READY\r\nKEY=A\r\n"

assert (root / "compat/dosbox/fixtures/expected.txt").read_bytes() == b"DOS0 READY\r\nKEY=A\r\n"
assert len(b"DOS0 READY\r\nKEY=A\r\n") == 19
print(f"DOS0 FIXTURE OK bytes={len(com)} sha256={hashlib.sha256(com).hexdigest()}")
