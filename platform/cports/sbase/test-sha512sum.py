"""Check SHA-512 output and comparison against Python's independent digest."""
from hashlib import sha512
from pathlib import Path
import subprocess
import sys
import tempfile


program = Path(sys.argv[1]).resolve(strict=True)
payload = bytes(range(256)) * 37
digest = sha512(payload).hexdigest().encode()
result = subprocess.run([program], input=payload, capture_output=True, timeout=5)
assert (result.returncode, result.stdout, result.stderr) == (0, digest + b"  <stdin>\n", b""), result
with tempfile.TemporaryDirectory(prefix="sbase-sha512-") as directory:
    root = Path(directory)
    (root / "file name").write_bytes(payload)
    result = subprocess.run([program, "file name"], cwd=root, capture_output=True, timeout=5)
    assert (result.returncode, result.stdout, result.stderr) == (0, digest + b"  file name\n", b""), result
    check = root / "checksums"
    check.write_bytes(result.stdout)
    result = subprocess.run([program, "-c", "checksums"], cwd=root, capture_output=True, timeout=5)
    assert (result.returncode, result.stdout, result.stderr) == (0, b"file name: OK\n", b""), result
    (root / "file name").write_bytes(payload + b"X")
    result = subprocess.run([program, "-c", "checksums"], cwd=root, capture_output=True, timeout=5)
    assert result.returncode == 1 and result.stdout == b"file name: FAILED\n", result
print("SBASE SHA512SUM HOST OK: binary stdin, named file, correct and changed checksum")
