#!/usr/bin/env python3
import hashlib
import json
import os
import re
import subprocess
import tempfile
import zipfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
if not os.environ.get("ABSD_FDOS_SOURCE_ARCHIVE"):
    if os.environ.get("ABSD_PROFILE") == "full":
        raise SystemExit("ABSD FDOS MEDIA FAIL: missing required inputs: ABSD_FDOS_SOURCE_ARCHIVE")
    print("ABSD FDOS MEDIA SKIPPED reason=missing-input inputs=ABSD_FDOS_SOURCE_ARCHIVE outcome=NOT_RUN")
    raise SystemExit(0)

archive = Path(os.environ["ABSD_FDOS_SOURCE_ARCHIVE"])
pin = (root / "compat/dosbox/FREEDOS-PIN").read_text().splitlines()[1].split()
assert pin[0] == "FreeDOS" and pin[1] == "1.3"
assert hashlib.sha256(archive.read_bytes()).hexdigest() == pin[3], "ABSD_FDOS_SOURCE_ARCHIVE hash mismatch"
original_sha = "3f7834ea4575ba05d106e4b8f59f886da7bfb1979ee386be2a2deba8df518925"
installer = b"if exist SETUP.BAT CALL SETUP.BAT BOOT"

with zipfile.ZipFile(archive) as source:
    original = source.read("144m/x86BOOT.img")
    readme = source.read("readme.txt")
assert hashlib.sha256(original).hexdigest() == original_sha
assert len(original) == 1474560
assert original[510:512] == b"\x55\xaa"
assert int.from_bytes(original[11:13], "little") == 512
assert int.from_bytes(original[24:26], "little") == 18
assert int.from_bytes(original[26:28], "little") == 2

with tempfile.TemporaryDirectory(prefix="dos1-media-test-") as temporary:
    subprocess.run(["python3", "-I", str(root / "compat/dosbox/fixtures/make_fdos_live.py"), temporary], check=True)
    output = Path(temporary)
    original_path = output / "reference.img"
    original_path.write_bytes(original)
    live = (output / "fdos_live.img").read_bytes()
    assert len(live) == len(original)
    assert hashlib.sha256(live).hexdigest() != original_sha
    assert live[510:512] == b"\x55\xaa"
    receipt = json.loads((output / "MEDIA.json").read_text())
    assert receipt["archive_sha256"] == pin[3]
    assert receipt["original_image_sha256"] == original_sha
    assert receipt["derived_image_sha256"] == hashlib.sha256(live).hexdigest()
    assert (output / "expected.txt").read_bytes() == b"DOS1 VERIFIED\n"
    assert len((output / "expected.txt").read_bytes()) == 14
    header = (output / "fdos_image.h").read_text()
    encoded = bytes(int(value, 16) for value in re.findall(r"0x([0-9a-fA-F]{2})", header))
    assert encoded == live
    assert (output / "FREEDOS-NOTICE.txt").read_bytes() == readme

    def autoexec(path):
        return subprocess.run(["mtype", "-i", str(path), "::FDAUTO.BAT"], check=True,
                              capture_output=True).stdout
    original_autoexec = autoexec(original_path)
    live_autoexec = autoexec(output / "fdos_live.img")
    assert installer in original_autoexec
    assert b"rem " + installer in live_autoexec
    assert installer not in live_autoexec.replace(b"rem " + installer, b"")
    for name in ["::KERNEL.SYS", "::/FREEDOS/BIN/COMMAND.COM"]:
        original_program = subprocess.run(["mtype", "-i", str(original_path), name],
                                          check=True, capture_output=True).stdout
        live_program = subprocess.run(["mtype", "-i", str(output / "fdos_live.img"), name],
                                      check=True, capture_output=True).stdout
        assert live_program == original_program, name

with tempfile.TemporaryDirectory(prefix="dos1-media-repeat-") as temporary:
    subprocess.run(["python3", "-I", str(root / "compat/dosbox/fixtures/make_fdos_live.py"), temporary], check=True)
    assert (Path(temporary) / "fdos_live.img").read_bytes() == live

print(f"DOS1 MEDIA OK bytes={len(live)} sha256={hashlib.sha256(live).hexdigest()}")
