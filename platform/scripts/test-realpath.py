#!/usr/bin/env python3
"""Check canonical-path output, continuation after failures and quiet mode."""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory(prefix="absd-realpath-host-") as temporary:
    work = Path(temporary)
    binary = work / "realpath"
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", str(root / "src/bin/realpath.rs"),
                    "-o", str(binary)], check=True)
    (work / "sub").mkdir()
    (work / "-file").touch()

    def run(*args):
        return subprocess.run([binary, *args], cwd=work, capture_output=True, timeout=10)

    result = run("--", "sub/../-file", "-file")
    line = str(work.resolve() / "-file").encode() + b"\n"
    assert (result.returncode, result.stdout, result.stderr) == (0, line * 2, b""), result
    for args in (("-q", "missing", "-file"), ("-eq", "", "-file")):
        result = run(*args)
        assert (result.returncode, result.stdout, result.stderr) == (1, line, b""), result
    result = run("missing")
    assert result.returncode == 1 and not result.stdout and b"missing" in result.stderr, result
    assert run("-m", "missing").returncode == 2
    assert run().returncode == 2
print("realpath host controls passed")
