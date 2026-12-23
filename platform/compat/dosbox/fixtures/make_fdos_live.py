#!/usr/bin/env python3
import datetime
import hashlib
import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path


def _oracle_require(condition, message=None):
    if not condition:
        raise AssertionError(message() if message is not None else "oracle check failed")


if not __debug__:
    raise SystemExit("make_fdos_live: optimized Python is refused")
root = Path(__file__).resolve().parents[3]
if len(sys.argv) != 2:
    raise SystemExit("usage: make_fdos_live.py NEW_OUTPUT_DIRECTORY")
archive_path = os.environ.get("ABSD_FDOS_SOURCE_ARCHIVE")
if not archive_path:
    raise SystemExit("make_fdos_live: ABSD_FDOS_SOURCE_ARCHIVE is required")
archive = Path(archive_path)
output = Path(sys.argv[1])
output.mkdir(parents=True, exist_ok=True)
if any(output.iterdir()):
    raise SystemExit(f"output is not empty: {output}")
fields = (root / "compat/dosbox/FREEDOS-PIN").read_text().splitlines()[1].split()
archive_hash = hashlib.sha256(archive.read_bytes()).hexdigest()
_oracle_require(archive_hash == fields[3],
                lambda: f"FreeDOS archive SHA-256 differs: expected {fields[3]}, got {archive_hash}")
original_hash = "3f7834ea4575ba05d106e4b8f59f886da7bfb1979ee386be2a2deba8df518925"
installer = b"if exist SETUP.BAT CALL SETUP.BAT BOOT"

with zipfile.ZipFile(archive) as source:
    original = source.read("144m/x86BOOT.img")
    notice = source.read("readme.txt")
_oracle_require(len(original) == 1474560, lambda: "FreeDOS floppy size differs")
_oracle_require(hashlib.sha256(original).hexdigest() == original_hash, lambda: "FreeDOS boot image SHA-256 differs")
_oracle_require(original[510:512] == b"\x55\xaa", lambda: "FreeDOS boot signature differs")
_oracle_require(int.from_bytes(original[11:13], "little") == 512, lambda: "FreeDOS bytes per sector differs")
_oracle_require(int.from_bytes(original[24:26], "little") == 18, lambda: "FreeDOS sectors per track differs")
_oracle_require(int.from_bytes(original[26:28], "little") == 2, lambda: "FreeDOS head count differs")

original_path = output / "original.img"
original_path.write_bytes(original)
image = output / "fdos_live.img"
image.write_bytes(original)
original_autoexec = subprocess.run(["mtype", "-i", str(image), "::FDAUTO.BAT"],
                                   check=True, capture_output=True).stdout
_oracle_require(original_autoexec.count(installer) == 1, lambda: "expected exactly one FreeDOS installer command")
modified = original_autoexec.replace(installer, b"rem " + installer)
autoexec = output / "FDAUTO.BAT"
autoexec.write_bytes(modified)
timestamp = datetime.datetime(2022, 2, 20, 12, 17).timestamp()
os.utime(autoexec, (timestamp, timestamp))
subprocess.run(["mcopy", "-m", "-o", "-i", str(image), str(autoexec), "::FDAUTO.BAT"], check=True)
autoexec.unlink()
live = image.read_bytes()
derived_hash = hashlib.sha256(live).hexdigest()
_oracle_require(derived_hash != original_hash, lambda: "FreeDOS boot image was not changed")
_oracle_require(live[510:512] == b"\x55\xaa", lambda: "FreeDOS boot signature changed")
live_autoexec = subprocess.run(["mtype", "-i", str(image), "::FDAUTO.BAT"],
                               check=True, capture_output=True).stdout
_oracle_require(live_autoexec == modified, lambda: "FreeDOS startup file differs from the intended edit")
for name in ["::KERNEL.SYS", "::/FREEDOS/BIN/COMMAND.COM"]:
    program = subprocess.run(["mtype", "-i", str(image), name], check=True,
                             capture_output=True).stdout
    if name == "::KERNEL.SYS":
        _oracle_require(len(program) == 46485, lambda: "FreeDOS kernel size differs")
    original_program = subprocess.run(["mtype", "-i", str(original_path), name],
                                      check=True, capture_output=True).stdout
    _oracle_require(program == original_program, lambda: f"FreeDOS program changed: {name}")
original_path.unlink()

with (output / "fdos_image.h").open("w") as header:
    header.write('#include "dosbox.h"\n')
    header.write("static const Bit8u fdos_image[] = {\n")
    for offset in range(0, len(live), 12):
        header.write("    " + ", ".join(f"0x{value:02x}" for value in live[offset:offset + 12]) + ",\n")
    header.write("};\n")
(output / "expected.txt").write_bytes(b"DOS1 VERIFIED\n")
(output / "FREEDOS-NOTICE.txt").write_bytes(notice)
receipt = {
    "schema_version": 1,
    "source_archive": fields[2],
    "archive_sha256": archive_hash,
    "original_member": "144m/x86BOOT.img",
    "original_image_sha256": original_hash,
    "derived_image_sha256": derived_hash,
    "autoexec_change": "if exist SETUP.BAT CALL SETUP.BAT BOOT -> rem if exist SETUP.BAT CALL SETUP.BAT BOOT",
    "attestation": "DOS1 VERIFIED\n",
}
(output / "MEDIA.json").write_text(json.dumps(receipt, indent=2) + "\n")
print(f"DOS1 MEDIA WRITTEN bytes={len(live)} sha256={derived_hash} out={output}")
