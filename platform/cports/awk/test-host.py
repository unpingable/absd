#!/usr/bin/env python3
"""Behavioral controls for the actual adapted Awk source built for the host."""
from pathlib import Path
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory(prefix="absd-awk-host-") as temporary:
    work = Path(temporary)

    def run(*args, data=b""):
        return subprocess.run([binary, *args], input=data, capture_output=True, cwd=work, timeout=10)

    result = run("-F:", r'$1 ~ /^a/ {sum += $2} END {printf "%.1f\n", sum}',
                 data=b"a:3.5\nbar:10\nabc:2\n")
    assert (result.returncode, result.stdout, result.stderr) == (0, b"5.5\n", b""), result
    # A real pipe exercises the adapted executable's ordinary stdin path.
    with subprocess.Popen(["printf", "alpha 2\nbeta 3\n"], stdout=subprocess.PIPE, cwd=work) as producer:
        with producer.stdout:
            result = subprocess.run([binary, '{sum += $2} END {print sum}'], stdin=producer.stdout,
                                    capture_output=True, cwd=work, timeout=10)
        assert producer.wait(timeout=10) == 0
    assert (result.returncode, result.stdout, result.stderr) == (0, b"5\n", b""), result
    (work / "select.awk").write_text('{print $2 > "output"}')
    result = run("-f", "select.awk", data=b"foo alpha\nbar beta\n")
    assert result.returncode == 0 and (work / "output").read_bytes() == b"alpha\nbeta\n", result
    result = run("{ if ( }")
    assert result.returncode != 0 and not result.stdout and b"syntax" in result.stderr, result
    result = run('BEGIN {print 1/0}')
    assert result.returncode != 0 and b"zero" in result.stderr, result
    result = run('{ print > "unknown/path" }', data=b"file\n")
    assert result.returncode != 0 and b"unknown/path" in result.stderr, result
print("Awk host controls passed")
