"""Check SHA-1 interoperability against Python's independent digest."""
from hashlib import sha1
from pathlib import Path
import subprocess
import sys
import tempfile


program = Path(sys.argv[1]).resolve(strict=True)
payload = bytes(range(256)) * 37
digest = sha1(payload).hexdigest().encode()
result = subprocess.run([program], input=payload, capture_output=True, timeout=5)
assert (result.returncode, result.stdout, result.stderr) == (0, digest + b"  <stdin>\n", b""), result
with tempfile.TemporaryDirectory(prefix="sbase-sha1-") as directory:
    root = Path(directory)
    (root / "file name").write_bytes(payload)
    result = subprocess.run([program, "file name"], cwd=root, capture_output=True, timeout=5)
    assert (result.returncode, result.stdout, result.stderr) == (0, digest + b"  file name\n", b""), result
    check = root / "checksums"
    check.write_bytes(digest + b"  file name\n")
    result = subprocess.run([program, "-c", "checksums"], cwd=root, capture_output=True, timeout=5)
    assert (result.returncode, result.stdout, result.stderr) == (0, b"file name: OK\n", b""), result
    (root / "file name").write_bytes(payload + b"X")
    result = subprocess.run([program, "-c", "checksums"], cwd=root, capture_output=True, timeout=5)
    assert result.returncode == 1 and result.stdout == b"file name: FAILED\n", result

    for name, listing in (
        ("empty", b""),
        ("odd-digest", digest + b"0  file name\n"),
        ("nonhex-digest", b"z" * 40 + b"  file name\n"),
        ("binary-marker", digest + b" *file name\n"),
    ):
        (root / name).write_bytes(listing)
        result = subprocess.run([program, "-c", name], cwd=root, capture_output=True, timeout=5)
        assert result.returncode == 1 and not result.stdout and result.stderr, (name, result)

    result = subprocess.run([program, "-c", "."], cwd=root, capture_output=True, timeout=5)
    assert result.returncode == 1 and not result.stdout and result.stderr, result
print("SBASE SHA1SUM HOST OK: independent two-space listing, exact digest syntax and read failures")
