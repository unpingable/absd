#!/usr/bin/env python3
import importlib.util
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("linux_l1_host", ROOT / "scripts/test-linux-l1-host.py")
HOST = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(HOST)

with tempfile.TemporaryDirectory(prefix="absd-linux-l1-contract-") as temporary:
    scratch = Path(temporary)
    original = HOST.materialize(ROOT / "tests/fixtures/linux-l1", scratch)
    data = bytearray(original.read_bytes())
    data[15] = 1
    mutant = scratch / "linux_l1_mutant.elf"
    mutant.write_bytes(data)
    mutant.chmod(original.stat().st_mode)
    try:
        HOST.check(mutant)
    except SystemExit as error:
        if "sha256" not in str(error):
            raise
    else:
        raise AssertionError("non-pinned ELF bytes passed the Linux L1 identity gate")

print("LINUX L1 HOST CONTRACT OK non-pinned ELF refused")
