"""Transient step-6 import framing and read-only recovery decisions."""
import hashlib
import struct

MAGIC = b"ABSDBAT1"
# First-stage bounds for the boot payload, not filesystem or release limits.
BUDGET = 8 << 20
MAX_PAYLOAD = 256 << 20
RUNTIME_RAM_MIB = 384
REFUSAL = ("ABSD PANIC", "KERNEL FAULT vector=", "init: FAILED",
           "FIXTURE IMPORT FAILED", "FIXTURE IMPORT STOP", "BATCH INPUT REFUSED")


def prefix(path, data):
    name = path.encode()
    if not name or len(name) > 65535:
        raise ValueError(f"invalid import path length: {path}")
    return struct.pack("<H", len(name)) + name + struct.pack("<Q", len(data))


def plan(files, budget=BUDGET):
    batches = []
    current, used = [], 4
    for path, data in files:
        size = len(prefix(path, data)) + 32 + len(data)
        if current and used + size > budget:
            batches.append(current)
            current, used = [], 4
        current.append((path, data))
        used += size
    if current:
        batches.append(current)
    return batches


def plan_identity(files):
    identity = hashlib.sha256()
    for path, data in files:
        identity.update(prefix(path, data))
        identity.update(hashlib.sha256(data).digest())
    return identity.hexdigest()


def payload_size(batches):
    return 16 + sum(4 + sum(len(prefix(path, data)) + 32 + len(data)
                           for path, data in entries) for entries in batches)


def encode(batches, *, fresh=False):
    """The header SHA-256 binds path, size and per-file digest in order."""
    stream = bytearray(MAGIC + struct.pack("<II", int(fresh), len(batches)))
    receipts = []
    for index, entries in enumerate(batches, 1):
        stream += struct.pack("<I", len(entries))
        identity = hashlib.sha256()
        for path, data in entries:
            header = prefix(path, data) + hashlib.sha256(data).digest()
            identity.update(header)
            stream += header
            stream += data
        receipts.append(f"FIXTURE BATCH OK index={index} files={len(entries)} sha256={identity.hexdigest()}")
    return stream, receipts


def verify_transcript(status, text, expected, count):
    if status != "3" or any(marker in text for marker in REFUSAL):
        raise ValueError(f"batch importer did not stop cleanly (QEMU status {status})")
    lines = text.splitlines()
    observed = [line for line in lines if line.startswith(("FIXTURE BATCH ", "FIXTURE IMPORT OK"))]
    if observed != [*expected, f"FIXTURE IMPORT OK files={count}"]:
        raise ValueError("batch importer checkpoint or terminal receipt differs from the plan")


def remaining(original, observed, files):
    """Compare actual file bytes with the one permitted prefix of effects."""
    expected = dict(original)
    done = 0
    for path, data in files:
        if path in original:
            raise ValueError(f"stage import would overwrite {path}")
        if path not in observed:
            break
        if observed[path] != data:
            raise ValueError(f"stage import digest differs at {path}")
        expected[path] = data
        done += 1
    if observed != expected:
        raise ValueError("stage import changes files outside its verified prefix")
    return files[done:]
