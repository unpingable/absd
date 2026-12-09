"""The one pinned staged-std identity for the native TLS/QUIC fixture tools, and their shared ring lock.

Used by scripts/check-native-tls-ipv6-host.py, build-native-tls-fixture.py and build-native-quic-fixture.py,
which load this file by path (they run under python3 -I, which does not put scripts/ on sys.path).

PINNED is the identity scripts/stage-library.sh produces and checks for the current std patch: SHA-256 of the
`sha256sum`-format lines ("<hex>  library/<path>") of every staged library file in byte order of the path,
plus the file and byte counts. When patches/rust-1.95.0-absd-std.patch changes, stage-library.sh must be
re-pinned and so must this; scripts/test-staged-std-pin.py fails with "re-pin needed: <old> -> <new>" until
both agree with a fresh recomputation. The native matrix oracles keep their historical c354 values on
purpose: they check old receipts, not the current tree.
"""
import errno
import fcntl
import hashlib
from pathlib import Path
import sys
import time

PINNED = {
    "sha256": "c63c72b0c98b56b534f331bacb76cfc84ce0c351042aa34dc70066f5923e4285",
    "files": 2252,
    "bytes": 45936315,
}

RING_LOCK = "tls/tree/.ring-row.lock"
RING_LOCK_WAIT_S = 600


class Mismatch(Exception):
    pass


def identity(library):
    """The staged-std identity of a `.../rust/library` directory, as stage-library.sh computes it."""
    library = Path(library)
    if any(path.is_symlink() for path in library.rglob("*")):
        raise Mismatch("staged std source contains a symlink")
    files = sorted((path for path in library.rglob("*") if path.is_file()),
                   key=lambda path: path.relative_to(library).as_posix().encode())
    lines = "".join(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  library/{path.relative_to(library).as_posix()}\n"
                    for path in files)
    return {"sha256": hashlib.sha256(lines.encode()).hexdigest(), "files": len(files),
            "bytes": sum(path.stat().st_size for path in files)}


def require_pinned(library):
    """Return the identity of LIBRARY, or raise Mismatch naming both identities."""
    found = identity(library)
    if found != PINNED:
        raise Mismatch(f"staged std differs from the pinned identity: pinned {describe(PINNED)}, "
                       f"staged {describe(found)}; re-stage with scripts/stage-library.sh, or re-pin "
                       f"scripts/staged_std.py if the std patch changed")
    return found


def describe(value):
    return f"{value['sha256']} ({value['files']} files, {value['bytes']} bytes)"


def hold_ring_lock(root, wait_s=RING_LOCK_WAIT_S, interval_s=1.0):
    """Take the per-worktree ring lock the target-check-tls-pcm gate row uses; hold it until this process exits.

    tls/tree/ring and quic/tree/ring are per-worktree links into a staged ring. Two staging tools in one worktree
    can otherwise replace each other's live link. Waits up to WAIT_S, then refuses (SystemExit) without touching
    anything. Returns the open file object; keep a reference for as long as the lock must be held.
    """
    path = Path(root) / RING_LOCK
    path.parent.mkdir(parents=True, exist_ok=True)
    handle = open(path, "a")
    deadline = time.monotonic() + wait_s
    announced = False
    while True:
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            return handle
        except OSError as error:
            if error.errno not in (errno.EAGAIN, errno.EACCES):
                handle.close()
                raise
        if time.monotonic() >= deadline:
            handle.close()
            raise SystemExit(f"another run holds {RING_LOCK} in this worktree; lock not acquired after {wait_s} s, nothing touched")
        if not announced:
            print(f"waiting up to {wait_s} s for {RING_LOCK} (another run in this worktree)", file=sys.stderr)
            announced = True
        time.sleep(interval_s)
