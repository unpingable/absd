"""Serve one GET for a Preview 5 example via QEMU guestfwd stdin/stdout."""
from pathlib import Path
import signal
import sys

signal.alarm(30)
source = sys.stdin.buffer
dest = sys.stdout.buffer
allowed = {b"/longest.c": "longest.c", b"/cal.tgz": "cal.tgz"}
request = source.readline(2048).split()
if (len(request) != 3 or request[0] != b"GET" or request[1] not in allowed
        or request[2] not in (b"HTTP/1.0", b"HTTP/1.1")):
    sys.exit(1)
for _ in range(64):
    header = source.readline(4096)
    if header == b"\r\n":
        break
    if not header.endswith(b"\r\n"):
        sys.exit(1)
else:
    sys.exit(1)
path = Path(__file__).resolve().parent / "kit" / allowed[request[1]]
if path.is_symlink() or not path.is_file():
    sys.exit(1)
with path.open("rb") as stream:
    body = stream.read(4 * 1024 * 1024 + 1)
if not 0 < len(body) <= 4 * 1024 * 1024:
    sys.exit(1)
dest.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\n"
           b"Content-Type: application/octet-stream\r\n"
           b"Content-Length: %d\r\n\r\n" % len(body))
dest.write(body)
dest.flush()
