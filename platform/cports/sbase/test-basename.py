"""Verify suffix handling and ordinary path forms with the sbase executable."""
import subprocess
import sys


program = sys.argv[1]
for args, expected in ((["/home/operator/project.c", ".c"], b"project\n"),
                       (["docs/manual///"], b"manual\n"), (["/"], b"/\n"),
                       (["name", "name"], b"name\n"), (["name", "long-suffix"], b"name\n"),
                       (["--", "-option"], b"-option\n"),
                       ([""], b".\n"), (["", "."], b".\n"),
                       (["ordinary", ""], b"ordinary\n"), (["", ""], b".\n")):
    result = subprocess.run([program, *args], capture_output=True, timeout=5)
    assert (result.returncode, result.stdout, result.stderr) == (0, expected, b""), result
result = subprocess.run([program], capture_output=True, timeout=5)
assert result.returncode == 1 and b"usage:" in result.stderr, result
print("SBASE BASENAME HOST OK: path, suffix, quoting boundary and missing operand")
