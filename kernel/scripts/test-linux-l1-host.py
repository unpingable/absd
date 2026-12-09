#!/usr/bin/env python3
import hashlib
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

EXPECTED_OUTPUT = b"LINUX L1 OK\n"
EXPECTED_SHA256 = "0f0e38353299aaec2c4af36622427478dd9c449dadd426ae293d92faba8016c8"
IMAGE_MIN = 0x0000008000400000


def check(path: Path) -> bytes:
    data = path.read_bytes()
    if data[:4] != b"\x7fELF" or data[4:6] != b"\x02\x01":
        raise SystemExit(f"{path}: not little-endian ELF64")
    machine = struct.unpack_from("<H", data, 18)[0]
    executable = struct.unpack_from("<H", data, 16)[0]
    entry = struct.unpack_from("<Q", data, 24)[0]
    phoff = struct.unpack_from("<Q", data, 32)[0]
    phentsize = struct.unpack_from("<H", data, 54)[0]
    phnum = struct.unpack_from("<H", data, 56)[0]
    if executable != 2 or machine != 62 or entry != IMAGE_MIN:
        raise SystemExit(f"{path}: wrong Linux x86-64 ET_EXEC identity")
    if phentsize != 56 or phnum != 1 or phoff + phentsize > len(data):
        raise SystemExit(f"{path}: expected exactly one program header and no PT_INTERP")
    kind, flags = struct.unpack_from("<II", data, phoff)
    virtual_address = struct.unpack_from("<Q", data, phoff + 16)[0]
    if kind != 1 or flags != 5 or virtual_address != IMAGE_MIN:
        raise SystemExit(f"{path}: unexpected RX PT_LOAD placement")
    if data.count(b"\x0f\x05") < 6 or data.count(b"\xcd\x80") != 2:
        raise SystemExit(f"{path}: Linux syscall instructions or negative fallback changed")
    digest = hashlib.sha256(data).hexdigest()
    if digest != EXPECTED_SHA256:
        raise SystemExit(f"{path}: sha256 {digest} does not match pinned Linux L1 identity")
    result = subprocess.run([str(path)], capture_output=True, check=False)
    if result.returncode != 0 or result.stdout != EXPECTED_OUTPUT or result.stderr:
        raise SystemExit(
            f"{path}: Linux control failed rc={result.returncode} stdout={result.stdout!r} stderr={result.stderr!r}"
        )
    return data


def materialize(source: Path, scratch: Path) -> Path:
    if not source.is_dir():
        return source
    obj = scratch / "linux_l1.o"
    image = scratch / "linux_l1.elf"
    subprocess.run(["as", "--64", "-o", str(obj), str(source / "linux_l1.S")], check=True)
    subprocess.run(
        ["ld", "-static", "-T", str(source / "linux_l1.ld"), "-o", str(image), str(obj)],
        check=True,
    )
    return image


def main() -> None:
    if len(sys.argv) not in (2, 4) or (len(sys.argv) == 4 and sys.argv[2] != "--embedded"):
        raise SystemExit("usage: test-linux-l1-host.py FIXTURE_DIR [--embedded BUILT_FIXTURE]")
    with tempfile.TemporaryDirectory(prefix="absd-linux-l1-host-") as temporary:
        source_path = materialize(Path(sys.argv[1]).resolve(), Path(temporary))
        source = check(source_path)
    if len(sys.argv) == 4:
        embedded = check(Path(sys.argv[3]).resolve())
        if embedded != source:
            raise SystemExit("embedded Linux fixture differs from the host-verified original")
    digest = hashlib.sha256(source).hexdigest()
    print(f"LINUX L1 HOST IDENTITY OK sha256={digest} copies={1 if len(sys.argv) == 2 else 2}")


if __name__ == "__main__":
    main()
