"""Check block copies, preservation and error paths against literal bytes."""
from pathlib import Path
import subprocess
import sys
import tempfile


program = Path(sys.argv[1]).resolve(strict=True)
payload = bytes(range(256)) * 2 + b"tail"


def run(*arguments, data=None, cwd=None):
    return subprocess.run([program, *arguments], input=data, cwd=cwd,
                          capture_output=True, timeout=10)


with tempfile.TemporaryDirectory(prefix="sbase-dd-") as directory:
    root = Path(directory)
    source = root / "source.bin"
    source.write_bytes(payload)

    copied = root / "copied.bin"
    result = run(f"if={source}", f"of={copied}", "bs=64", "skip=3", "count=5")
    assert (result.returncode, result.stdout, result.stderr) == (
        0, b"", b"5+0 records in\n5+0 records out\n"), result
    assert copied.read_bytes() == payload[3 * 64:8 * 64]

    result = run("bs=37", "count=2", data=payload[:100])
    assert (result.returncode, result.stdout, result.stderr) == (
        0, payload[:74], b"2+0 records in\n2+0 records out\n"), result

    result = run(f"if={source}", "bs=16", "skip=32", "count=4")
    assert (result.returncode, result.stdout, result.stderr) == (
        0, payload[-4:], b"0+1 records in\n0+1 records out\n"), result

    preserved = root / "preserved.bin"
    preserved.write_bytes(b"X" * 100)
    result = run(f"if={source}", f"of={preserved}", "bs=32", "count=2", "conv=notrunc")
    assert (result.returncode, result.stdout, result.stderr) == (
        0, b"", b"2+0 records in\n2+0 records out\n"), result
    assert preserved.read_bytes() == payload[:64] + b"X" * 36

    source.write_bytes(b"X")
    preserved.write_bytes(b"abcdefgh")
    result = run(f"if={source}", f"of={preserved}", "ibs=1", "obs=4", "seek=1", "count=1",
                 "conv=notrunc")
    assert result.returncode == 0 and not result.stdout, result
    assert preserved.read_bytes() == b"abcdXfgh"

    preserved.write_bytes(b"abcdefgh")
    result = run(f"if={source}", f"of={preserved}", "ibs=1", "obs=4", "seek=1", "count=1")
    assert result.returncode == 0 and not result.stdout, result
    assert preserved.read_bytes() == b"abcdX"

    for operands in (
        ("ibs=18446744073709551615", "obs=2"),
        ("ibs=2", "skip=9223372036854775807"),
        ("obs=2", "seek=9223372036854775807"),
        ("bs=4611686018427387904x4",),
        ("bs=4611686018427387905x4",),
    ):
        preserved.write_bytes(b"unchanged")
        result = run(f"if={source}", f"of={preserved}", *operands)
        assert result.returncode == 1 and not result.stdout and result.stderr, result
        assert preserved.read_bytes() == b"unchanged", operands

    before = sorted(root.iterdir())
    result = run(f"if={root / 'missing'}", f"of={root / 'must-not-exist'}")
    assert result.returncode == 1 and not result.stdout and result.stderr, result
    assert sorted(root.iterdir()) == before

    result = run("bs=0", data=b"unchanged")
    assert result.returncode == 1 and not result.stdout and result.stderr, result

    result = run(f"if={source}", f"of={root}")
    assert result.returncode == 1 and not result.stdout and result.stderr, result

print("SBASE DD HOST OK: binary slices, output-block seeks, truncation, notrunc and bounded refusals")
