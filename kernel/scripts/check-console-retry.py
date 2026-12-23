#!/usr/bin/env python3
"""Check a console-retry suite boot (make console-retry-test): every retried
console line reached COM1 exactly once, the child killed while waiting in a
retry never printed, and the suite case and the boot ended OK."""
import pathlib
import sys

log = pathlib.Path(sys.argv[1]).read_bytes().decode("latin-1").replace("\r", "")
lines = log.split("\n")


def fail(message):
    print(f"console-retry: {message}", file=sys.stderr)
    sys.exit(1)


for marker in ("CONSOLE RETRY BEGIN", "CONSOLE RETRY DEADLINE OK", "CONSOLE RETRY OK writes=2 killed_waiting=1", "USERSPACE BOOTSTRAP OK", "ABSD BOOT OK"):
    if lines.count(marker) != 1:
        fail(f"expected exactly one line {marker!r}, found {lines.count(marker)}")
begin = lines.index("CONSOLE RETRY BEGIN")
end = lines.index("CONSOLE RETRY OK writes=2 killed_waiting=1")
section = lines[begin:end]
for line, want in (("CONSOLE RETRY WRITE once", 1), ("CONSOLE RETRY TRANSFER once", 1),
                   ("user-sleeper: slept for the requested ticks", 1)):
    got = section.count(line)
    if got != want:
        fail(f"{line!r}: {got} copies between BEGIN and OK, want {want}")
for bad in ("CONSOLE RETRY EXPIRED WRITE LEAK", "PANIC", "KERNEL FAULT", "init: FAILED"):
    if bad in log:
        fail(f"unexpected {bad!r}")
print("console-retry: retried lines exactly once, killed waiter silent, suite OK")
