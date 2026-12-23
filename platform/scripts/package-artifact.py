#!/usr/bin/env python3
"""Package verified ports stages or explicit independent artifacts for native pkg."""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import sys
import tarfile
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import restricted_input

TARGET = "x86_64-unknown-absd"
COMPONENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*\Z")


class Refused(ValueError):
    pass


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def regular(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise Refused(f"{path}: expected a regular file")
    return info


def read(path):
    regular(path)
    return path.read_bytes()


def component(value, label):
    if not COMPONENT.fullmatch(value) or len(value.encode()) > 64:
        raise Refused(f"invalid {label}")
    return value


def declared(value, label):
    data = value.encode()
    if not data or len(data) > 512 or any(byte < 32 or byte == 127 for byte in data):
        raise Refused(f"invalid {label}")
    return value


def common(parser, program=True):
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--source", required=True)
    parser.add_argument("--toolchain", required=True)
    parser.add_argument("--release", required=True)
    for flag in ("--kernel-abi", "--app-abi", "--c-abi", "--fsd-protocol", "--fs-format"):
        parser.add_argument(flag, type=int, required=True)
    parser.add_argument("--receipt-sha256", required=True)
    if program:
        parser.add_argument("--authority", choices=("stdio-only", "replace-file", "graphical"), default="stdio-only")


def manifest_bytes(args, entrypoint, files, receipt_id, restricted):
    component(args.name, "package name")
    component(args.version, "package version")
    declared(args.source, "declared source")
    declared(args.toolchain, "declared toolchain")
    component(args.release, "release identity")
    if receipt_id != sha256(files["root/ARTIFACT.json"]):
        raise Refused("declared receipt identity differs from packaged ARTIFACT.json")
    for name in files:
        parts = name.split("/")
        if (len(parts) < 2 or len(parts) > 6 or parts[0] != "root" or len(name.encode()) > 200
                or any(not COMPONENT.fullmatch(part) or len(part.encode()) > 64 for part in parts[1:])):
            raise Refused(f"invalid package path: {name}")
    authority = args.authority
    if entrypoint is None:
        if any(data.startswith(b"\x7fELF") for data in files.values()):
            raise Refused("data package contains an ELF object")
        authority = "none"
    elif entrypoint not in files or not entrypoint.startswith("root/bin/"):
        raise Refused("entry point must be a packaged root/bin file")
    provider = {"stdio-only": "static-absd-stdio", "replace-file": "static-absd-fsd",
                "graphical": "static-absd-foreground", "none": "data"}[authority]
    lines = [
        "format = 1", f"name = {json.dumps(args.name)}", f"version = {json.dumps(args.version)}",
        f"target = {json.dumps(TARGET)}", 'profile = "operator"',
        'kind = "data"' if entrypoint is None else f"entrypoint = {json.dumps(entrypoint)}",
        f"release = {json.dumps(args.release)}", f"kernel_abi = {args.kernel_abi}", f"app_abi = {args.app_abi}",
        f"c_abi = {args.c_abi}", f"fsd_protocol = {args.fsd_protocol}", f"fs_format = {args.fs_format}",
        f"provider = {json.dumps(provider)}", f"authority = {json.dumps(authority)}", 'publisher = "unauthenticated"',
        f"source = {json.dumps(args.source)}", 'receipt = "root/ARTIFACT.json"',
        f'receipt_sha256 = "{receipt_id}"', f"toolchain = {json.dumps(args.toolchain)}",
        f"restricted_input = {'true' if restricted else 'false'}",
    ]
    if binding := getattr(args, "data_binding", None):
        package, path, expected = binding
        argument = args.data_argument or ""
        component(package, "data package name")
        if (authority != "graphical" or package == args.name
                or not path.startswith("root/data/") or not argument.startswith("-")
                or not re.fullmatch(r"[0-9a-f]{64}", expected)):
            raise Refused("invalid graphical data binding")
        declared(path, "data package path")
        declared(argument, "data package argument")
        lines.extend(("", "[data]", f"package = {json.dumps(package)}", f"path = {json.dumps(path)}",
                      f"argument = {json.dumps(argument)}", f"sha256 = {json.dumps(expected)}"))
    elif getattr(args, "data_argument", None) is not None:
        raise Refused("data argument requires a data binding")
    lines.extend(("", "[files]"))
    lines.extend(f"{json.dumps(name)} = \"{sha256(data)}\"" for name, data in sorted(files.items()))
    return ("\n".join(lines) + "\n").encode()


def tar_bytes(manifest, files, entrypoint):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:", format=tarfile.USTAR_FORMAT) as archive:
        members = [("absd-package.toml", manifest, 0o644)]
        members.extend((name, data, 0o755 if name == entrypoint else 0o644)
                       for name, data in sorted(files.items()))
        for name, data, mode in members:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = mode
            info.mtime = 0
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            archive.addfile(info, io.BytesIO(data))
    return output.getvalue()


def archive_bytes(manifest, files, entrypoint, restricted):
    raw = gzip.compress(tar_bytes(manifest, files, entrypoint), compresslevel=9, mtime=0)
    return restricted_input.carry_marker(raw) if restricted else raw


def publish(output, raw):
    if output.exists() or output.is_symlink():
        raise Refused("output already exists")
    parent = output.parent.resolve(strict=True)
    output = parent / output.name
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(prefix=".package-artifact-", dir=parent, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        readback(temporary)
        os.link(temporary, output)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def readback(path):
    raw = read(path)
    with tarfile.open(fileobj=io.BytesIO(gzip.decompress(raw)), mode="r:", format=tarfile.USTAR_FORMAT) as archive:
        members = archive.getmembers()
        if any(not member.isfile() or member.uid != 0 or member.gid != 0 or member.mtime != 0
               for member in members):
            raise Refused("output readback found an invalid tar member")
        names = [member.name for member in members]
        if len(names) != len(set(names)) or "absd-package.toml" not in names:
            raise Refused("output readback found duplicate or missing members")
        contents = {member.name: archive.extractfile(member).read() for member in members}
    import tomllib
    manifest = tomllib.loads(contents["absd-package.toml"].decode())
    files = manifest.pop("files")
    del contents["absd-package.toml"]
    if set(contents) != set(files) or manifest["receipt_sha256"] != sha256(contents["root/ARTIFACT.json"]):
        raise Refused("output readback found a file-list or receipt contradiction")
    for name, expected in files.items():
        if sha256(contents[name]) != expected:
            raise Refused(f"output readback digest mismatch: {name}")
    return raw


def ports(args):
    stage = args.stage.resolve(strict=True)
    receipt_path = stage / "ARTIFACT.json"
    receipt_bytes = read(receipt_path)
    if sha256(receipt_bytes) != args.receipt_sha256:
        raise Refused("artifact identity differs from expected SHA-256")
    receipt = json.loads(receipt_bytes)
    if (receipt.get("schema_version") != 1 or receipt.get("target") != TARGET
            or not isinstance(receipt.get("entry"), str) or not isinstance(receipt.get("files"), dict)):
        raise Refused("invalid artifact manifest")
    name = component(receipt["entry"], "stage entry")
    args.name = name
    files = {}
    expected = set(receipt["files"]) | {"ARTIFACT.json"}
    actual = {str(path.relative_to(stage)) for path in stage.rglob("*") if path.is_file()}
    if actual != expected:
        raise Refused("stage contains unexpected or missing entries")
    for relative, record in receipt["files"].items():
        path = stage / relative
        data = read(path)
        info = regular(path)
        if (record != {"mode": stat.S_IMODE(info.st_mode), "bytes": len(data), "sha256": sha256(data)}):
            raise Refused(f"staged bytes differ: {relative}")
        files[f"root/{relative}"] = data
    files["root/ARTIFACT.json"] = receipt_bytes
    return args, files, f"root/bin/{name}"


def independent(args):
    args.name = component(args.name, "package name")
    executable = read(args.executable)
    receipt = read(args.receipt)
    if sha256(receipt) != args.receipt_sha256:
        raise Refused("independent receipt identity differs from expected SHA-256")
    files = {
        f"root/bin/{args.name}": executable,
        "root/ARTIFACT.json": receipt,
    }
    if not args.notice:
        raise Refused("independent producer requires at least one notice")
    for path in args.notice:
        component(path.name, "notice filename")
        files[f"root/notices/{path.name}"] = read(path)
    return args, files, f"root/bin/{args.name}"


def data(args):
    args.name = component(args.name, "package name")
    receipt = read(args.receipt)
    if sha256(receipt) != args.receipt_sha256:
        raise Refused("data receipt identity differs from expected SHA-256")
    files = {"root/ARTIFACT.json": receipt}
    for path in args.payload:
        name = f"root/data/{component(path.name, 'data filename')}"
        if name in files:
            raise Refused(f"duplicate data filename: {path.name}")
        files[name] = read(path)
    for path in args.notice:
        name = f"root/licenses/{component(path.name, 'notice filename')}"
        if name in files:
            raise Refused(f"duplicate notice filename: {path.name}")
        files[name] = read(path)
    return args, files, None


def produce(args, loader):
    args, files, entrypoint = loader(args)
    restricted = any(restricted_input.restricted_reason_bytes(data, name) is not None
                     for name, data in files.items())
    manifest = manifest_bytes(args, entrypoint, files, args.receipt_sha256, restricted)
    raw = archive_bytes(manifest, files, entrypoint, restricted)
    publish(args.output, raw)
    print(f"PACKAGE ARTIFACT sha256={sha256(raw)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    ports_parser = commands.add_parser("ports")
    common(ports_parser)
    ports_parser.add_argument("--stage", type=Path, required=True)
    independent_parser = commands.add_parser("independent")
    common(independent_parser)
    independent_parser.add_argument("--name", required=True)
    independent_parser.add_argument("--executable", type=Path, required=True)
    independent_parser.add_argument("--receipt", type=Path, required=True)
    independent_parser.add_argument("--notice", type=Path, action="append")
    independent_parser.add_argument("--data-binding", nargs=3, metavar=("PACKAGE", "PATH", "SHA256"))
    independent_parser.add_argument("--data-argument")
    data_parser = commands.add_parser("data")
    common(data_parser, program=False)
    data_parser.set_defaults(authority="none")
    data_parser.add_argument("--name", required=True)
    data_parser.add_argument("--receipt", type=Path, required=True)
    data_parser.add_argument("--payload", type=Path, action="append", required=True)
    data_parser.add_argument("--notice", type=Path, action="append", required=True)
    args = parser.parse_args()
    try:
        if not re.fullmatch(r"[0-9a-f]{64}", args.receipt_sha256):
            raise Refused("receipt SHA-256 must be 64 lowercase hexadecimal bytes")
        produce(args, {"ports": ports, "independent": independent, "data": data}[args.command])
    except (OSError, Refused, ValueError, KeyError, json.JSONDecodeError, tarfile.TarError) as error:
        sys.exit(f"package-artifact: {error}")


if __name__ == "__main__":
    main()
