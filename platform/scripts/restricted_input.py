#!/usr/bin/env python3
"""In-band restricted-input marking and publication controls."""

import hashlib
import importlib
import io
import lzma
import pathlib
import struct
import tarfile
import zlib


INPUT_ID = b"alpine-busybox-static-1.38.0-r8"
INPUT_SHA256 = b"d49461299bd396c94798049581d5765285537fb21b2f68eb7d372767c28207f1"
MARKER = b"ABSD-RESTRICTED-INPUT\0" + INPUT_ID + b"\0" + INPUT_SHA256
BUSYBOX_NOTE = bytes.fromhex(
    "040000001400000003000000474e550031c146fe31ab4175cdaaab21a65e83ed7c66c970")
# userland/PIN, c/picolibc/PIN and cports/pdpmake/UPSTREAM.json. Only opaque
# members below an exact outer-archive digest are exempt; every readable layer
# and the outer bytes themselves are still scanned.
PINNED_UPSTREAM_ARCHIVE_SHA256 = frozenset({
    "037c0bdd2183d3a0009b3b421a98b9ec43cbc7dedeaaefeded646d1ed26d72d7",
    "44e2bab43dfe2c171743297631ce558c6d9ed38b87a66fd751cef617574b375e",
    "64e8c412e1c40fa6eb1a72d2b5cdbcbfe6ceca4cbea454edbad54557ffc747fa",
    "7ae5b9fc6a8149bc45ea0ba3ba434a69a16d1460d19f6d01b6f04cc885b8e02b",
    "86f6bb67bcc7df3ba7a3f11da72eaeb2cf58c23e9a35a7dbcd316395d934c634",
})
MAX_MEMBER_BYTES = 256 << 20
MAX_TOTAL_EXPANDED_BYTES = 1 << 30


class Refused(ValueError):
    pass


def _carry_gzip_marker(data):
    if len(data) < 10 or data[3]:
        raise Refused("unsupported compressed container for restricted-input marker")
    field = b"RI" + struct.pack("<H", len(MARKER)) + MARKER
    return data[:3] + b"\x04" + data[4:10] + struct.pack("<H", len(field)) + field + data[10:]


def _unsupported_container(data):
    return data.startswith((b"\xfd7zXZ\x00", b"\x28\xb5\x2f\xfd", b"PK\x03\x04", b"PK\x05\x06",
                            b"PK\x07\x08", b"BZh", b"7z\xbc\xaf\x27\x1c", b"\x04\x22\x4d\x18"))


def _gzip_marker_present(data):
    if len(data) < 12 or not data.startswith(b"\x1f\x8b\x08") or not data[3] & 4:
        return False
    extra_bytes = struct.unpack_from("<H", data, 10)[0]
    extra = data[12:12 + extra_bytes]
    if len(extra) != extra_bytes:
        return False
    offset = 0
    while offset + 4 <= len(extra):
        size = struct.unpack_from("<H", extra, offset + 2)[0]
        field = extra[offset + 4:offset + 4 + size]
        if len(field) != size:
            return False
        if extra[offset:offset + 2] == b"RI" and field == MARKER:
            return True
        offset += 4 + size
    return False


def carry_marker(data):
    """Carry the record without making a supported container unreadable."""
    if data.startswith(b"\x1f\x8b\x08"):
        return data if _gzip_marker_present(data) else _carry_gzip_marker(data)
    if _unsupported_container(data):
        raise Refused("unsupported compressed container for restricted-input marker")
    return data if MARKER in data else data + MARKER


def restricted_reason_bytes(data, name="artifact"):
    if MARKER in data:
        return f"{name}: restricted_input marker for {INPUT_ID.decode()}"
    if BUSYBOX_NOTE in data:
        return f"{name}: restricted_input embedded GNU build ID for {INPUT_ID.decode()}"
    return None


def _restricted_reason_stream(source, name, chunk_size):
    if chunk_size < 1:
        raise ValueError("chunk_size must be positive")
    carry = b""
    overlap = max(len(MARKER), len(BUSYBOX_NOTE)) - 1
    while chunk := source.read(chunk_size):
        data = carry + chunk
        reason = restricted_reason_bytes(data, name)
        if reason is not None:
            return reason
        carry = data[-overlap:]
    return None


def restricted_reason_path(path, chunk_size=1 << 20):
    """Scan an uncompressed byte stream, including matches across reads."""
    path = pathlib.Path(path)
    with path.open("rb") as source:
        return _restricted_reason_stream(source, str(path), chunk_size)


def _container_prefix(data):
    return data.startswith((b"\x1f\x8b\x08", b"\xfd7zXZ\x00", b"\x28\xb5\x2f\xfd",
                            b"LZIP", b"\x1f\x9d")) or _unsupported_container(data)


class _ExpansionBudget:
    def __init__(self):
        self.remaining = MAX_TOTAL_EXPANDED_BYTES

    def check(self, size, name):
        if size > MAX_MEMBER_BYTES:
            raise Refused(f"{name}: per-member decompression cap of {MAX_MEMBER_BYTES} bytes exceeded")
        if size > self.remaining:
            raise Refused(f"{name}: total decompression cap of {MAX_TOTAL_EXPANDED_BYTES} bytes exceeded")

    def charge(self, data, name):
        self.check(len(data), name)
        self.remaining -= len(data)
        return data


def _output_chunk_size(output, budget):
    return min(1 << 20, MAX_MEMBER_BYTES - len(output) + 1, budget.remaining + 1)


def _gzip_segments(data, name, budget):
    remaining = data
    while remaining:
        if not remaining.startswith(b"\x1f\x8b\x08"):
            raise Refused(f"{name}: damaged compressed input cannot be inspected")
        stream = zlib.decompressobj(16 + zlib.MAX_WBITS)
        output = bytearray()
        pending = remaining
        try:
            while not stream.eof:
                if not pending:
                    raise Refused(f"{name}: damaged compressed input cannot be inspected")
                output.extend(stream.decompress(pending, max_length=_output_chunk_size(output, budget)))
                budget.check(len(output), name)
                pending = stream.unconsumed_tail
        except zlib.error as error:
            raise Refused(f"{name}: damaged compressed input cannot be inspected") from error
        yield budget.charge(bytes(output), name)
        remaining = stream.unused_data
        if remaining and not remaining.strip(b"\0"):
            remaining = b""


def _xz_decompress(data, name, budget):
    stream = lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
    output = bytearray()
    pending = data
    try:
        while not stream.eof:
            if stream.needs_input:
                if not pending:
                    raise Refused(f"{name}: damaged compressed input cannot be inspected")
                chunk, pending = pending, b""
            else:
                chunk = b""
            output.extend(stream.decompress(chunk, max_length=_output_chunk_size(output, budget)))
            budget.check(len(output), name)
    except (lzma.LZMAError, EOFError) as error:
        raise Refused(f"{name}: damaged compressed input cannot be inspected") from error
    return budget.charge(bytes(output), name)


def _zstd_decompress(data, name, budget):
    try:
        module = importlib.import_module("compression.zstd")
    except ImportError as error:
        raise Refused(f"{name}: opaque compressed input cannot be inspected") from error
    output = bytearray()
    try:
        with module.ZstdFile(io.BytesIO(data), "rb") as source:
            while chunk := source.read(_output_chunk_size(output, budget)):
                output.extend(chunk)
                budget.check(len(output), name)
    except Refused:
        raise
    except Exception as error:
        raise Refused(f"{name}: damaged compressed input cannot be inspected") from error
    return budget.charge(bytes(output), name)


def _require_publishable_data(data, name, depth, budget, pinned_upstream=False):
    if depth > 8:
        raise Refused(f"{name}: compressed/container nesting is too deep")
    reason = restricted_reason_bytes(data, name)
    if reason is not None:
        raise Refused(reason)
    pinned_upstream = pinned_upstream or hashlib.sha256(data).hexdigest() in PINNED_UPSTREAM_ARCHIVE_SHA256
    if data.startswith(b"\x1f\x8b\x08"):
        for index, unpacked in enumerate(_gzip_segments(data, name, budget)):
            _require_publishable_data(unpacked, f"{name}!gzip[{index}]", depth + 1, budget, pinned_upstream)
        return
    if data.startswith(b"\xfd7zXZ\x00"):
        unpacked = _xz_decompress(data, name, budget)
        _require_publishable_data(unpacked, name + "!xz", depth + 1, budget, pinned_upstream)
        return
    if data.startswith(b"\x28\xb5\x2f\xfd"):
        unpacked = _zstd_decompress(data, name, budget)
        _require_publishable_data(unpacked, name + "!zstd", depth + 1, budget, pinned_upstream)
        return
    if _unsupported_container(data) or data.startswith((b"LZIP", b"\x1f\x9d")):
        if not pinned_upstream:
            raise Refused(f"{name}: opaque compressed input cannot be inspected")
        return
    try:
        archive = tarfile.open(fileobj=io.BytesIO(data), mode="r:")
    except tarfile.ReadError:
        return
    try:
        with archive:
            _require_publishable_tar_members(archive, depth, budget, pinned_upstream)
    except tarfile.ReadError as error:
        if pinned_upstream:
            return
        raise Refused(f"{name}: damaged tar input cannot be inspected") from error


def require_publishable_bytes(data, name="artifact"):
    _require_publishable_data(data, name, 0, _ExpansionBudget())


def require_publishable_path(path, chunk_size=1 << 20):
    path = pathlib.Path(path)
    with path.open("rb") as source:
        prefix = source.read(8)
        if _container_prefix(prefix):
            require_publishable_bytes(prefix + source.read(), str(path))
            return
    try:
        archive = tarfile.open(path, mode="r:")
    except tarfile.ReadError:
        reason = restricted_reason_path(path, chunk_size)
        if reason is not None:
            raise Refused(reason)
        return
    try:
        with path.open("rb") as source:
            pinned_upstream = hashlib.file_digest(source, "sha256").hexdigest() in PINNED_UPSTREAM_ARCHIVE_SHA256
        with archive:
            require_publishable_tar(archive, pinned_upstream=pinned_upstream)
    except tarfile.ReadError as error:
        raise Refused(f"{path}: damaged tar input cannot be inspected") from error


def require_publishable_tree(root, *, git_dir=None):
    root = pathlib.Path(root)
    excluded = pathlib.Path(git_dir).resolve() if git_dir is not None else None

    def walk(directory, parents):
        resolved = directory.resolve()
        if excluded is not None and (resolved == excluded or excluded in resolved.parents):
            return
        if resolved in parents:
            raise Refused(f"{directory}: directory symlink loop cannot be inspected")
        for path in sorted(directory.iterdir()):
            if path.is_dir():
                walk(path, parents | {resolved})
            elif path.is_file():
                require_publishable_path(path)

    walk(root, frozenset())


def _require_publishable_tar_members(archive, depth, budget, pinned_upstream):
    safe_metadata = {tarfile.DIRTYPE, tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.XHDTYPE,
                     tarfile.XGLTYPE, tarfile.SOLARIS_XHDTYPE, tarfile.GNUTYPE_LONGNAME,
                     tarfile.GNUTYPE_LONGLINK}
    for member in archive:
        if member.isfile():
            budget.check(member.size, member.name)
            with archive.extractfile(member) as stream:
                data = stream.read(MAX_MEMBER_BYTES + 1)
            if len(data) != member.size:
                raise Refused(f"{member.name}: damaged tar member is short")
            budget.charge(data, member.name)
            _require_publishable_data(data, member.name, depth + 1, budget, pinned_upstream)
        elif member.type not in safe_metadata:
            raise Refused(f"{member.name}: unsafe tar member type {member.type!r}")


def require_publishable_tar(archive, *, pinned_upstream=False):
    stream = archive.fileobj
    try:
        position = stream.tell()
        stream.seek(0)
    except (AttributeError, OSError, io.UnsupportedOperation) as error:
        raise Refused("tar container cannot be inspected") from error
    try:
        reason = _restricted_reason_stream(stream, getattr(archive, "name", None) or "tar archive", 1 << 20)
    finally:
        stream.seek(position)
    if reason is not None:
        raise Refused(reason)
    _require_publishable_tar_members(archive, 0, _ExpansionBudget(), pinned_upstream)


def require_l2_bytes(data, name="L2 artifact"):
    """An L2 producer must mark even an opaque/compressed final container."""
    if _unsupported_container(data):
        raise Refused(f"{name}: unsupported compressed container for restricted-input marker")
    marked = _gzip_marker_present(data) if data.startswith(b"\x1f\x8b\x08") else MARKER in data
    if not marked:
        raise Refused(f"{name}: missing restricted-input marker for {INPUT_ID.decode()}")


def require_l2_path(path, chunk_size=1 << 20):
    if chunk_size < 1:
        raise ValueError("chunk_size must be positive")
    path = pathlib.Path(path)
    with path.open("rb") as source:
        prefix = source.read(65547)
        if prefix.startswith(b"\x1f\x8b\x08"):
            if _gzip_marker_present(prefix):
                return
            raise Refused(f"{path}: missing restricted-input marker for {INPUT_ID.decode()}")
        if _unsupported_container(prefix):
            raise Refused(f"{path}: unsupported compressed container for restricted-input marker")
        if MARKER in prefix:
            return
        carry = prefix
        while chunk := source.read(chunk_size):
            data = carry + chunk
            if MARKER in data:
                return
            carry = data[-(len(MARKER) - 1):]
    raise Refused(f"{path}: missing restricted-input marker for {INPUT_ID.decode()}")
