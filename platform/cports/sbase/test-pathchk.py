"""Run the original pathname checker against real file and directory operands."""
from pathlib import Path
import subprocess
import sys
import tempfile


program = Path(sys.argv[1]).resolve(strict=True)
with tempfile.TemporaryDirectory(prefix="sbase-pathchk-") as directory:
    (Path(directory) / "file").write_bytes(b"ordinary file\n")
    cases = [
        (("file", "new/item"), 0, b""),
        (("-p", "dir/Alpha_01"), 0, b""),
        (("-p", "entry space"), 1, b"nonportable character"),
        (("-p", "a" * 15), 1, b"component longer than 14 bytes"),
        (("-P", "dir/-flag"), 1, b"leading '-'"),
        (("-P", ""), 1, b"empty filename"),
        (("file/item",), 1, b"file/item"),
        ((), 1, b"usage:"),
    ]
    for arguments, status, message in cases:
        result = subprocess.run([program, *arguments], cwd=directory, capture_output=True, timeout=10)
        assert result.returncode == status and not result.stdout, (arguments, result)
        assert (message in result.stderr if message else not result.stderr), (arguments, result)

print("SBASE PATHCHK HOST OK: ordinary and future paths, portable names and refusal controls")
