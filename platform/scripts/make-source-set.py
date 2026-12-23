#!/usr/bin/env python3
"""Produce an offline platform browse set from pinned distribution records."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from operator_build_receipt import COMMANDS

SCOPE = (
    "src", "runtime", "fs", "fsd", "net", "netstack", "release", "sh", "sftp",
    "broker", "sqlite/Cargo.toml", "vendor", "LICENSE", "LICENSES", "REUSE.toml",
    "provenance.toml", "README.md", "Cargo.toml", "Cargo.lock", ".cargo/config.toml",
    "targets", "user-linker.ld", "patches/rust-1.95.0-absd-std.patch",
    "scripts/prepare-and-build.sh",
    "scripts/inputs.sh", "scripts/verify-inputs.sh", "scripts/stage-library.sh",
    "scripts/stage-utils.sh", "scripts/rustc-staged.sh",
)
OMISSIONS = (
    "Kernel, Utils, compiler sources and upstream dependency payloads are external.",
    "Platform services and recipes outside the listed paths, generated inputs and build outputs are omitted.",
    "This is a browse set with partial build closure. Distribution references retain their original scope.",
)
MAX_MEMBER = 8 * 1024 * 1024
MAX_MANIFEST = 512 * 1024


def sha(data):
    return hashlib.sha256(data).hexdigest()


def digest(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ValueError("invalid SHA-256 digest")
    return value


def segment(value):
    return isinstance(value, str) and value not in {".", ".."} and bool(
        re.fullmatch(r"[a-zA-Z0-9_.+-]+", value)
    )


def reject_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate record key: {key!r}")
        result[key] = value
    return result


def read_pinned(path, pin, label):
    data = path.read_bytes()
    if sha(data) != digest(pin):
        raise ValueError(f"{label} digest mismatch")
    return json.loads(data, object_pairs_hook=reject_duplicates)


def git(repo, *args):
    return subprocess.check_output(
        ["git", "-C", str(repo), "--literal-pathspecs", *args]
    )


def revision_members(repo, revision):
    entries = {}
    for line in git(repo, "ls-tree", "-rz", "--full-tree", revision, "--", *SCOPE).split(b"\0"):
        if not line:
            continue
        mode_type_id, name = line.decode("ascii").split("\t", 1)
        mode, kind, oid = mode_type_id.split()
        if kind != "blob" or mode not in {"100644", "100755"}:
            raise ValueError(f"non-regular Git member: {name!r}")
        if any(not segment(part) for part in name.split("/")):
            raise ValueError(f"unsafe Git path: {name!r}")
        entries[name] = oid
    if not entries:
        raise ValueError("revision has no platform browse members")

    archive = git(repo, "archive", "--format=tar", revision, "--", *entries)
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as tree:
        for member in tree:
            if member.isdir():
                continue
            oid = entries.pop(member.name, None)
            if oid is None or not member.isreg() or member.size > MAX_MEMBER:
                raise ValueError(f"unexpected, oversized or non-regular archive member: {member.name!r}")
            with tree.extractfile(member) as stream:
                data = stream.read()
            # export-ignore and export-subst must not silently alter the selected Git members.
            blob = hashlib.sha1(f"blob {len(data)}\0".encode() + data, usedforsecurity=False)
            if blob.hexdigest() != oid:
                raise ValueError(f"archive differs from Git blob: {member.name!r}")
            yield f"platform/{member.name}", data
    if entries:
        raise ValueError("archive omitted selected Git members")


def references(assets):
    result = {}
    for role, record in assets.items():
        if not (role in {"source", "rust_source", "native_audit", "boot_source_attachment"}
                or role.endswith("_notices") or role.startswith(("kernel_rust_", "native_source:"))):
            continue
        name = record["name"]
        if not segment(name):
            raise ValueError(f"unsafe release asset name: {name!r}")
        result[role] = {"name": name, "sha256": digest(record["sha256"])}
    return result


def json_bytes(record):
    return (json.dumps(record, indent=2, sort_keys=True) + "\n").encode()


def write_new(path, data):
    with path.open("xb") as stream:
        stream.write(data)


def produce(args):
    if not segment(args.command) or args.command not in COMMANDS:
        raise ValueError("not a platform core command")
    if args.binding.exists() or args.binding.is_symlink():
        raise ValueError("binding already exists")
    rev = git(args.repo, "rev-parse", "--verify", "--end-of-options", f"{args.revision}^{{commit}}")
    revision = rev.decode().strip()
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("unsupported platform Git identity")
    distribution = read_pinned(args.release_set, args.release_set_sha256, "release-set")
    if distribution["schema"] != "absd-preview-release-set/1":
        raise ValueError("unsupported release-set schema")
    release = distribution["release"]
    if not segment(release):
        raise ValueError("invalid release identifier")
    if distribution["sources"]["platform"] != revision:
        raise ValueError("platform revision mismatch")
    plan_pin = distribution["disk_notice_coverage"]["native_c"]["stock_plan_sha256"]
    plan = read_pinned(args.stock_plan, plan_pin, "stock plan")
    if (plan["schema"], plan["release"], plan["platform"]) != (
        "absd-public-blank-plan/1", release, revision
    ):
        raise ValueError("stock plan identity mismatch")
    artifact_path = f"/bin/{args.command}"
    artifact_pin = plan["files"].get(f"/releases/{release}{artifact_path}")
    if artifact_pin is None:
        raise ValueError(f"missing installed artifact declaration: {artifact_path}")
    binding = {
        "schema": "absd-source-binding/1", "release": release, "revision": revision,
        "release_set_sha256": args.release_set_sha256, "stock_plan_sha256": plan_pin,
        "artifact_path": artifact_path, "artifact_sha256": digest(artifact_pin),
    }
    files = dict(revision_members(args.repo, revision))
    manifest = {
        "schema": "absd-source-set/1", "release": release, "revision": revision,
        "release_set_sha256": args.release_set_sha256, "set": "src-base",
        "build_closure": "partial", "omissions": OMISSIONS,
        "references": references(distribution["assets"]),
        "members": [
            {"path": name, "bytes": len(data), "sha256": sha(data)}
            for name, data in sorted(files.items())
        ],
    }
    raw_manifest = json_bytes(manifest)
    if len(raw_manifest) > MAX_MANIFEST:
        raise ValueError("source manifest exceeds consumer limit")
    binding["manifest_sha256"] = sha(raw_manifest)
    parent = args.media / "src/releases" / args.release_set_sha256
    parent.mkdir(parents=True, exist_ok=True)
    bundle = parent / binding["manifest_sha256"]
    bundle.mkdir()
    try:
        for name, data in files.items():
            path = bundle / name
            path.parent.mkdir(parents=True, exist_ok=True)
            write_new(path, data)
            path.chmod(0o444)
        write_new(bundle / "MANIFEST", raw_manifest)
        (bundle / "MANIFEST").chmod(0o444)
        write_new(args.binding, json_bytes(binding))
    except BaseException:
        shutil.rmtree(bundle)
        raise
    return bundle


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--release-set", type=Path, required=True)
    parser.add_argument("--release-set-sha256", required=True)
    parser.add_argument("--stock-plan", type=Path, required=True)
    parser.add_argument("--command", required=True)
    parser.add_argument("--media", type=Path, required=True, help="writable staging root for local media")
    parser.add_argument("--binding", type=Path, required=True, help="fresh file for separate owner custody")
    args = parser.parse_args()
    try:
        bundle = produce(args)
    except (ValueError, OSError, KeyError, TypeError, AttributeError, subprocess.CalledProcessError) as error:
        print(f"source-set producer: REFUSED: {error}", file=sys.stderr)
        return 1
    print(bundle)
    return 0


if __name__ == "__main__":
    sys.exit(main())
