"""Build and read the optional absd-games operator image payload."""
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import tarfile
import tempfile

PROGRAMS = {
    "arithmetic": (),
    "banner": (),
    "caesar": (),
    "factor": ("pr_tbl.c", "spsp.c"),
    "fortune": (),
    "morse": (),
    "number": (),
    "pom": (),
    "primes": ("pattern.c", "pr_tbl.c", "spsp.c"),
    "random": ("randomize_fd.c",),
    "strfile": (),
    "unstr": (),
    "wump": (),
}
SHARE = "share/absd-games"
RECEIPT = f"{SHARE}/ARTIFACT.json"
NOTICES = ("APACHE-2.0", "BERKELEY", "BSD-NOTICES", "LLVM-LICENSE", "PICOLIBC-NOTICES", "SOURCES")
DATABASES = ("absd", "fortunes", "unix-disc-horse")
PAYLOAD = frozenset(
    [f"bin/{name}" for name in PROGRAMS]
    + [f"{SHARE}/fortune/{base}{suffix}" for base in DATABASES for suffix in ("", ".dat")]
    + [f"{SHARE}/notices/{name}" for name in NOTICES]
)
MAX_BYTES = 4 * (1 << 20)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def package(stage, output, build):
    files = {name: (stage / name).read_bytes() for name in PAYLOAD}
    files[RECEIPT] = (json.dumps({
        "name": "absd-games",
        "target": "x86_64-unknown-absd",
        "files": {name: digest(data) for name, data in files.items()},
        "build": build,
    }, sort_keys=True, indent=2) + "\n").encode()
    with tempfile.TemporaryDirectory(prefix=".absd-games-", dir=output.parent) as temporary:
        candidate = Path(temporary) / output.name
        with candidate.open("xb") as raw, gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as zipped:
            with tarfile.open(fileobj=zipped, mode="w|", format=tarfile.USTAR_FORMAT) as archive:
                for name, data in sorted(files.items()):
                    member = tarfile.TarInfo(name)
                    member.size = len(data)
                    member.mode = 0o755 if name.startswith("bin/") else 0o644
                    archive.addfile(member, io.BytesIO(data))
        expected = digest(candidate.read_bytes())
        if {name[1:]: data for name, data in image_files(candidate, expected)} != files:
            raise ValueError("absd-games: package readback differs")
        os.link(candidate, output)
    return expected


def image_files(path, expected):
    """Return only known logical operator paths, after complete archive verification."""
    path = Path(path)
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("absd-games: expected a regular package file")
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES or digest(raw) != expected:
        raise ValueError("absd-games: package size or SHA-256 differs")

    entries = {}
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
            expanded = stream.read(MAX_BYTES + 1)
    except (OSError, EOFError) as error:
        raise ValueError("absd-games: invalid gzip stream") from error
    if len(expanded) > MAX_BYTES:
        raise ValueError("absd-games: expanded package exceeds 4 MiB")
    try:
        archive = tarfile.open(fileobj=io.BytesIO(expanded), mode="r:")
    except tarfile.TarError as error:
        raise ValueError("absd-games: invalid tar stream") from error
    with archive:
        for member in archive:
            name = member.name
            mode = 0o755 if name.startswith("bin/") else 0o644
            if ((name not in PAYLOAD and name != RECEIPT) or name in entries
                    or not member.isfile() or member.mode != mode or member.size == 0):
                raise ValueError(f"absd-games: invalid member {name!r}")
            entries[name] = archive.extractfile(member).read()
    if entries.keys() != PAYLOAD | {RECEIPT}:
        raise ValueError("absd-games: missing package files")
    receipt = json.loads(entries[RECEIPT])
    actual = {name: digest(entries[name]) for name in PAYLOAD}
    if (not isinstance(receipt, dict) or receipt.get("name") != "absd-games"
            or receipt.get("target") != "x86_64-unknown-absd" or receipt.get("files") != actual):
        raise ValueError("absd-games: package receipt differs")
    return [("/" + name, data) for name, data in sorted(entries.items())]
