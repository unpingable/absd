#!/usr/bin/env python3
"""One rule for validated artifacts: the validated digest is the only source
of truth.

A producer reads an artifact's bytes once, validates those bytes, hashes
those same bytes and writes those same bytes; it records that SHA-256 in
`<artifact>.validated-sha256` beside it (`admit`). Nothing reopens a path to
obtain a trusted digest. From then on:

- Every record (MANIFEST, the release manifest, a media receipt, PLAN.json,
  SHA256SUMS) takes the artifact's digest from that record (`recorded`),
  never from a fresh hash of whatever is at the path.
- Every copy or publish step (`place`) reads the bytes it copies once,
  requires them to match the record, writes exactly those bytes, re-hashes
  the destination and carries the record with it.
- Each copy is admitted only once its bytes match the record, before any
  record names it. Each publish then ends with `verify_all`, a readback of
  every recorded file against its record before the producer reports
  success: extra evidence, not a substitute for admission.

Out of scope: bytes swapped after the final verify with nothing consuming
them. Every consumer checks what it uses against the record (the release
manifest, MANIFEST, the receipt or PLAN.json), so such a swap is refused at
use, not at publication.

The kernel build tree's fixed durable-iso outputs are shared between Make
invocations. `build_tree_lock` holds an advisory exclusive flock on the tree
from clearing those outputs through reading what Make wrote. It keeps
cooperating builders (these tools, which all take it) from interfering with
one another. It is not protection against an arbitrary writer that does not
take the lock; that writer's bytes still face the boot-contract check, but
their provenance is not established. A process that already holds the lock
(media.py around its operator_image subprocess) passes the locked descriptor
down in ABSD_KERNEL_BUILD_LOCK_FD.
"""
import contextlib
import fcntl
import hashlib
import os
import pathlib
import re

SUFFIX = ".validated-sha256"
LOCK_NAME = ".durable-build.lock"
LOCK_FD_VARIABLE = "ABSD_KERNEL_BUILD_LOCK_FD"


class Refused(Exception):
    pass


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def record_path(path):
    return pathlib.Path(str(path) + SUFFIX)


def write_record(path, digest):
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise Refused(f"{path}: not a SHA-256 digest: {digest!r}")
    record_path(path).write_text(digest + "\n")
    return digest


def admit(data, destination, validate=None, *, carry_record=True):
    """Admit bytes already in memory: validate exactly these bytes (when a
    validator is given), hash them, write them, re-hash the destination and
    record the digest beside it (unless the caller's own record, such as a
    release manifest, carries it). Returns the digest."""
    if validate is not None:
        validate(data)
    want = sha256(data)
    destination = pathlib.Path(destination)
    destination.write_bytes(data)
    verify(destination, want)
    return write_record(destination, want) if carry_record else want


def recorded(path):
    """The validated digest recorded for `path`."""
    record = record_path(path)
    if record.is_symlink() or not record.is_file():
        raise Refused(f"{path}: no validated digest record")
    text = record.read_text()
    if not re.fullmatch(r"[0-9a-f]{64}\n", text):
        raise Refused(f"{path}: malformed validated digest record")
    return text.strip()


def verify(path, digest=None):
    """Refuse unless `path` holds the validated bytes (its record, or
    `digest` when the caller carries it)."""
    want = recorded(path) if digest is None else digest
    found = sha256(pathlib.Path(path).read_bytes())
    if found != want:
        raise Refused(f"{path} is {found}, not the validated {want}")
    return want


def place(source, destination, *, carry_record=True):
    """Copy a validated artifact: the bytes read once must match the source's
    record, the destination must then hold exactly them, and the record
    goes with them. Returns the validated digest."""
    want = recorded(source)
    data = pathlib.Path(source).read_bytes()
    if sha256(data) != want:
        raise Refused(f"{source} is not the validated {want}")
    return admit(data, destination, carry_record=carry_record)


def verify_all(paths):
    """The final pass of a publish: every recorded file against its record."""
    return {str(path): verify(path) for path in paths}


@contextlib.contextmanager
def build_tree_lock(kernel):
    """Exclusive ownership of `kernel`'s build tree for one durable build."""
    inherited = os.environ.get(LOCK_FD_VARIABLE)
    lock = pathlib.Path(kernel) / "build" / LOCK_NAME
    lock.parent.mkdir(parents=True, exist_ok=True)
    if inherited is not None:
        fd = int(inherited)
        held, wanted = os.fstat(fd), os.stat(lock)
        if (held.st_dev, held.st_ino) != (wanted.st_dev, wanted.st_ino):
            raise Refused(f"{LOCK_FD_VARIABLE}={fd} is not {lock}")
        # The same open file description: the caller's exclusive lock.
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield fd
        return
    fd = os.open(lock, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield fd
    finally:
        os.close(fd)
