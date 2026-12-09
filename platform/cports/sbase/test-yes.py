"""Check repeated output and termination when the reader goes away."""
import os
import select
import subprocess
import sys


program = sys.argv[1]
for arguments, expected in (([], b"y\n"), (["ABSD operator"], b"ABSD operator\n")):
    with subprocess.Popen([program, *arguments], stdout=subprocess.PIPE) as producer:
        try:
            assert select.select([producer.stdout], [], [], 5)[0], "first lines unavailable"
            assert producer.stdout.read(len(expected) * 4) == expected * 4
        finally:
            producer.terminate()
            producer.wait(timeout=5)

reader, writer = os.pipe()
os.close(reader)
with os.fdopen(writer, "wb") as broken_pipe:
    result = subprocess.run([program], stdout=broken_pipe, stderr=subprocess.PIPE,
                            restore_signals=False, timeout=2)
assert result.returncode == 1, result
assert b"stdout" in result.stderr, result
print("SBASE YES HOST OK: default and custom lines, closed output terminates")
