"""Host reference checks for the pinned sbase implementation."""
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

rev = Path(sys.argv[1]).resolve(strict=True)


def run(*args, source=b""):
    return subprocess.run([rev, *args], input=source, capture_output=True, timeout=5)


sample = "ABç你\n\nno LF".encode()
expected = "你çBA\n\nFL on".encode()
result = run(source=sample)
assert (result.returncode, result.stdout, result.stderr) == (0, expected, b"")
with TemporaryDirectory(prefix="rev-reference-") as folder:
    source = Path(folder) / "text"
    source.write_bytes(b"abc\n")
    empty = Path(folder) / "empty"
    empty.touch()
    result = run(empty, source, "-", source=sample)
    assert (result.returncode, result.stdout, result.stderr) == (0, b"cba\n" + expected, b"")
    absent = Path(folder) / "absent"
    result = run(absent, source)
    assert result.returncode == 1 and result.stdout == b"cba\n"
    assert str(absent).encode() in result.stderr
result = run("-z")
assert result.returncode == 1 and not result.stdout and b"usage:" in result.stderr
print("REV HOST REFERENCE PASS stdin, UTF-8, empty and unterminated lines, named files and refusals")
