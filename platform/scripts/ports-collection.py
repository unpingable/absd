#!/usr/bin/env python3
"""Build and verify private artifacts from the maintained ABSD C ports."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
TARGET = "x86_64-unknown-absd"
ENTRIES = {
    "sponge": ("sbase", "sbase.LICENSE", "fixed-image input available via build-ports.sh"),
    "minigzip": ("zlib", "zlib.LICENSE", "C ports runtime fixture, staged by the collection"),
    "lua": ("lua", "lua.LICENSE", "C ports runtime fixture, staged by the collection"),
    "neatvi": ("neatvi", "neatvi.LICENSE", "private managed-terminal editor"),
    "awk": ("awk", "awk.LICENSE", "stock image input and standalone One True Awk"),
    "cal": ("sbase", "sbase.LICENSE", "standalone staged calendar utility"),
    "tsort": ("sbase", "sbase.LICENSE", "standalone staged dependency sorter"),
    "fold": ("sbase", "sbase.LICENSE", "standalone staged text folder"),
    "cols": ("sbase", "sbase.LICENSE", "standalone staged vertical column formatter"),
    "rev": ("sbase", "sbase.LICENSE", "standalone staged line filter"),
    "mktemp": ("sbase", "sbase.LICENSE", "standalone staged temporary-file utility"),
    "pathchk": ("sbase", "sbase.LICENSE", "standalone staged pathname checker"),
    "basename": ("sbase", "sbase.LICENSE", "standalone sbase pathname component utility"),
    "sha512sum": ("sbase", "sbase.LICENSE", "standalone staged SHA-512 checksum utility"),
    "yes": ("sbase", "sbase.LICENSE", "standalone staged repeated line producer"),
    "dd": ("sbase", "sbase.LICENSE", "standalone staged block copy utility"),
    "sha1sum": ("sbase", "sbase.LICENSE", "standalone staged SHA-1 interoperability utility"),
}
SBASE_SINGLE = {"cal", "tsort", "fold", "cols", "rev", "mktemp", "pathchk", "basename", "sha512sum", "yes", "dd", "sha1sum"}
COMMON_NOTICES = ("Apache-2.0.txt", "COPYING.picolibc", "llvm-project.LICENSE")
MANIFEST = "ARTIFACT.json"
SCHEMA_VERSION = 1


class Refused(Exception):
    pass


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def regular(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise Refused(f"{path}: expected a regular file")
    return info


def describe(path):
    info = regular(path)
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return {"sha256": digest, "bytes": info.st_size, "mode": stat.S_IMODE(info.st_mode)}


def rows(path, width):
    for line in path.read_text().splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        row = line.split("\t")
        if len(row) != width or any(not field for field in row):
            raise Refused(f"{path}: invalid pin row")
        yield row


def archives(name, distfiles):
    if name == "neatvi":
        table = ROOT / "cports/neatvi/PIN"
        pins = list(rows(table, 5))
    elif name == "awk":
        # This pin is NAME=VALUE lines, as scripts/build-awk-port.sh reads it.
        table = ROOT / "cports/awk/PIN"
        pin = dict(line.split("=", 1) for line in table.read_text().splitlines())
        if set(pin) != {"version", "url", "sha256"}:
            raise Refused(f"{table}: invalid pin")
        pins = [["awk", pin["version"], pin["url"], pin["sha256"]]]
    else:
        userland = name == "sponge" or name in SBASE_SINGLE
        table = ROOT / ("userland/PIN" if userland else "cports/programs.tsv")
        pins = [row for row in rows(table, 5 if userland else 6)
                if (row[0] != "pdpmake" if userland else row[4] in {"run", "input"})]
        if name in SBASE_SINGLE:
            pins = [row for row in pins if row[0] == "sbase"]
    if ([row[0] for row in pins].count(ENTRIES[name][0]) != 1
            or len(pins) != len({row[0] for row in pins})):
        raise Refused(f"{table}: missing selected port or duplicate source")
    inputs = {}
    for source, version, url, digest, *_ in pins:
        archive = Path(urlsplit(url).path).name
        if not all(re.fullmatch(r"[a-zA-Z0-9_-][a-zA-Z0-9_.-]*", key) for key in (source, archive)):
            raise Refused(f"{table}: invalid source or archive name")
        relative = Path(source, "dl", archive)
        path = distfiles / relative
        if describe(path)["sha256"] != digest:
            raise Refused(f"{archive}: SHA-256 mismatch against {table.name}")
        inputs[relative] = {"source": source, "version": version, "url": url, "sha256": digest}
    return inputs


def run(argv, env, capture=False):
    return subprocess.run(
        argv, env=env, cwd=ROOT, check=True, text=True, stdout=subprocess.PIPE if capture else None,
    ).stdout


def apply_zlib_variant(args, env):
    if args.zlib_fastest and args.entry != "minigzip":
        raise Refused("--zlib-fastest is only valid for minigzip")
    if args.zlib_fastest:
        env["ZLIB_EXTRA_FLAGS"] = "-DFASTEST"
    return "fastest" if args.zlib_fastest else "stock"


def python_script(name, *args):
    return [sys.executable, "-B", "-I", ROOT / "scripts" / name, *args]


def source_record(command, env):
    record = json.loads(run(command, env, capture=True))
    if (not isinstance(record, dict)
            or any(not isinstance(record.get(key), str) for key in ("commit", "dirty"))):
        raise Refused("c_kit_source.py returned an unexpected source record")
    return record


def kit_context(kit, env):
    run(python_script("c_kit_source.py", "kit", ROOT, kit), env, capture=True)
    stamp = [line for line in (kit / "BUILT-FROM").read_text().splitlines()
             if not line.startswith("source ")]
    files = {str(path.relative_to(kit)): describe(path)["sha256"]
             for path in sorted(kit.rglob("*")) if path.is_file() and path != kit / "BUILT-FROM"}
    for line in stamp:
        if line.startswith("lib/"):
            path, expected = line.split()
            if path not in files:
                raise Refused(f"{path}: C kit archive named in BUILT-FROM is missing")
            if files[path] != expected:
                raise Refused(f"{path}: C kit archive differs from BUILT-FROM")
    return {"built_from": stamp, "files": files}


def kit_notices():
    with (ROOT / "provenance/config.toml").open("rb") as stream:
        config = tomllib.load(stream)
    components = [component for artifact in config["artifact"] if artifact["name"] == "operator-image"
                  for component in artifact["component"]
                  if component["name"] in {"picolibc", "LLVM compiler-rt builtins"}]
    paths = [ROOT / "LICENSES/Apache-2.0.txt"]
    paths.extend(ROOT / notice for component in components for notice in component["notice_files"])
    if sorted(path.name for path in paths) != sorted(COMMON_NOTICES):
        raise Refused("C kit notice declarations differ from the artifact layout")
    return {path.name: path for path in paths}


def lua_notice(header):
    notices = [block for block in re.findall(rb"/\*.*?\*/", header, re.DOTALL)
               if b"Lua.org, PUC-Rio." in block
               and b"Permission is hereby granted" in block
               and b"USE OR OTHER DEALINGS IN THE SOFTWARE." in block]
    if len(notices) != 1:
        raise Refused("expected one complete Lua MIT notice in src/lua.h")
    return notices[0] + b"\n"


def artifact_layout(name):
    return {
        "bin": {name: 0o755},
        "notices": dict.fromkeys((*COMMON_NOTICES, ENTRIES[name][1]), 0o644),
    }


def verify(path, expected):
    if not stat.S_ISDIR(path.lstat().st_mode):
        raise Refused(f"{path}: expected an artifact directory")
    manifest = path / MANIFEST
    regular(manifest)
    data = manifest.read_bytes()
    if sha256(data) != expected:
        raise Refused("artifact identity differs from expected SHA-256")
    record = json.loads(data)
    if (not isinstance(record, dict) or type(record.get("schema_version")) is not int
            or record["schema_version"] != SCHEMA_VERSION
            or record.get("target") != TARGET or not isinstance(record.get("entry"), str)
            or record["entry"] not in ENTRIES or not isinstance(record.get("files"), dict)):
        raise Refused("invalid artifact manifest")
    if record["entry"] == "minigzip" and record.get("build_variant") not in {"stock", "fastest"}:
        raise Refused("invalid minigzip build variant")
    layout = artifact_layout(record["entry"])
    if {item.name for item in path.iterdir()} != {*layout, MANIFEST}:
        raise Refused("artifact directory contains unexpected or missing entries")
    files = {}
    for directory, entries in layout.items():
        parent = path / directory
        if not stat.S_ISDIR(parent.lstat().st_mode) or {item.name for item in parent.iterdir()} != entries.keys():
            raise Refused(f"{directory}: unexpected or missing staged entries")
        for filename, mode in entries.items():
            relative = f"{directory}/{filename}"
            files[relative] = describe(path / relative)
            if files[relative]["mode"] != mode:
                raise Refused(f"{relative}: unexpected staged mode")
    if files != record["files"]:
        raise Refused("staged bytes differ from artifact manifest")


def build(args):
    build_variant = apply_zlib_variant(args, {})
    # Both legacy builders use unquoted Make/shell path expansions.
    out = args.output.parent.resolve(strict=True) / args.output.name
    kit = args.kit.resolve()  # Distfile corruption is diagnosed before kit use.
    if any(not re.fullmatch(r"/[a-zA-Z0-9_./+-]+", str(path)) for path in (ROOT, out, kit)):
        raise Refused("checkout, kit and output paths require shell-safe components")
    if out.is_relative_to(ROOT) or out.is_relative_to(kit) or kit.is_relative_to(out):
        raise Refused("output must be outside the source checkout and C kit")
    if os.path.lexists(out):
        raise Refused("output already exists")
    inputs = archives(args.entry, args.distfiles)
    with tempfile.TemporaryDirectory(prefix=".ports-collection-", dir=out.parent) as temporary:
        work = Path(temporary)
        (work / "home").mkdir()
        (work / "tmp").mkdir()
        local_kit = work / "ckit/kit"
        upstream = work / "upstream"
        cports = work / "cports"
        userland = work / "userland"
        installed = work / "image-input"
        env = {
            "PATH": os.environ.get("PATH", os.defpath), "HOME": str(work / "home"),
            "TMPDIR": str(work / "tmp"), "LC_ALL": "C", "MAKEFLAGS": "-j1",
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
            "ABSD_CKIT_BUILD": str(local_kit.parent), "ABSD_CPORTS_BUILD": str(cports),
            "ABSD_USERLAND_BUILD": str(userland), "ABSD_PORTS_DIR": str(installed),
            "ABSD_USERLAND_UPSTREAM": str(upstream), "ABSD_CPORTS_UPSTREAM": str(upstream),
            "ABSD_PORTS_REQUIRE_BUILT": "1",
        }
        apply_zlib_variant(args, env)
        source_command = python_script("c_kit_source.py", "source", ROOT)
        source = source_record(source_command, env)
        if source["dirty"] != "no":
            raise Refused("a clean committed platform checkout is required")
        context = kit_context(kit, env)
        if args.entry == "neatvi" and context["built_from"].count("c-foreground 1") != 1:
            raise Refused("Neatvi requires a separate C kit built with ABSD_C_FOREGROUND=1")
        shutil.copytree(kit, local_kit)
        if kit_context(local_kit, env) != context:
            raise Refused("C kit changed during private staging")
        for relative, pin in inputs.items():
            dest = upstream / relative
            dest.parent.mkdir(parents=True)
            shutil.copyfile(args.distfiles / relative, dest)
            if describe(dest)["sha256"] != pin["sha256"]:
                raise Refused(f"{relative.name}: archive changed during private staging")

        stage = work / "artifact"
        (stage / "bin").mkdir(parents=True)
        (stage / "notices").mkdir()
        binary = stage / "bin" / args.entry
        name = args.entry
        source_name, notice_name, delivery = ENTRIES[name]
        if name == "sponge":
            for script in ("build-userland.sh", "install-userland-ports.sh"):
                run(["sh", ROOT / "scripts" / script], env)
            elf = userland / "absd/sponge"
            shutil.copyfile(installed / "sponge", binary)
            rounds = userland / "repro"
            notice = (ROOT / "userland/sbase.LICENSE").read_bytes()
        elif name in SBASE_SINGLE:
            archive, = inputs
            run(["sh", ROOT / "cports/sbase/build.sh", name, upstream / archive, cports], env)
            elf = cports / "absd" / name
            shutil.copyfile(elf, binary)
            rounds = cports / "repro"
            notice = (ROOT / "userland/sbase.LICENSE").read_bytes()
        elif name == "neatvi":
            archive, = inputs
            port = ROOT / "cports/neatvi"
            run(["sh", port / "build.sh", upstream / archive, cports], env)
            elf = cports / "absd" / name
            shutil.copyfile(elf, binary)
            rounds = cports / "repro"
            notice = (port / notice_name).read_bytes()
        elif name == "awk":
            archive, = inputs
            port = ROOT / "cports/awk"
            run(["sh", port / "build.sh", upstream / archive, cports], env)
            elf = cports / "absd" / name
            shutil.copyfile(elf, binary)
            rounds = cports / "repro"
            notice = (cports / "notices" / notice_name).read_bytes()
        else:
            run(["sh", ROOT / "scripts/build-cports.sh"], env)
            elf = cports / "absd" / name
            shutil.copyfile(elf, binary)
            rounds = cports / "repro"
            pin = next(pin for pin in inputs.values() if pin["source"] == source_name)
            source_tree = upstream / source_name / "absd" / f"{source_name}-{pin['version']}"
            if name == "lua":
                notice = lua_notice((source_tree / "src/lua.h").read_bytes())
            else:
                notice = (source_tree / "LICENSE").read_bytes()
        binary.chmod(0o755)
        run(python_script("check-c-elf.py", binary), env)
        gated = describe(elf)["sha256"]
        receipt = rounds / "round1.sha256"
        if receipt.read_bytes() != receipt.with_name("round2.sha256").read_bytes():
            raise Refused("builder rounds differ")
        if f"{gated}  absd/{name}" not in receipt.read_text().splitlines():
            raise Refused("gated ELF does not match both builder rounds")
        (stage / "notices" / notice_name).write_bytes(notice)
        (stage / "notices" / notice_name).chmod(0o644)
        for filename, path in kit_notices().items():
            dest = stage / "notices" / filename
            shutil.copyfile(path, dest)
            dest.chmod(0o644)
        # absd-cc records the effective target toolchain on each link. Strip
        # host path spellings while preserving versions and the builtins pin.
        target_tools = {}
        for line in elf.with_suffix(".toolchain").read_text().splitlines():
            tool, _, version_or_digest = line.split(maxsplit=2)
            target_tools[tool] = version_or_digest
        host_tools = {tool: run([tool, "--version"], env, capture=True).splitlines()[0]
                      for tool in ("gcc", "make")}
        host_tools["python3"] = sys.version.split()[0]
        host_tools["llvm-strip-18"] = run(["llvm-strip-18", "--version"], env, capture=True).strip()
        if name in {"awk", "sponge"}:
            # The stock userland build used by sponge also builds Awk.
            # The parser generator; its version line starts with the host path.
            host_tools["byacc"] = run(["byacc", "-V"], env, capture=True).strip().rpartition(" - ")[2]
        if source_record(source_command, env) != source:
            raise Refused("platform source changed during build")
        record = {
            "schema_version": SCHEMA_VERSION, "entry": name, "target": TARGET,
            "platform_commit": source["commit"], "distfiles": list(inputs.values()),
            "delivery": delivery,
            "coupling": ("ABSD managed foreground keys and POSIX file operations"
                         if name == "neatvi" else "portable Unix C with the ABSD POSIX adapter"),
            "runtime": "unobserved for this staged identity",
            "kit": context, "host_tools": host_tools, "target_tools": target_tools,
            "posix_sha256": describe(cports / "lib/libabsd-posix.a")["sha256"],
            "gated_elf_sha256": gated, "matching_clean_target_rounds": 2,
            **({"build_variant": build_variant} if name == "minigzip" else {}),
            "files": {f"{directory}/{filename}": describe(stage / directory / filename)
                      for directory, entries in artifact_layout(name).items() for filename in entries},
        }
        data = (json.dumps(record, sort_keys=True, indent=2) + "\n").encode()
        (stage / MANIFEST).write_bytes(data)
        expected = sha256(data)
        verify(stage, expected)
        # Reserve exclusively. The rename publishes the complete private stage
        # over our own empty directory, never over a prior successful run.
        out.mkdir(mode=0o700)
        stage.chmod(0o700)
        try:
            stage.rename(out)
        except OSError:
            out.rmdir()
            raise
    print(f"PORT ARTIFACT {name} {TARGET} sha256={expected} {out}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    builder = commands.add_parser("build")
    builder.add_argument("entry", choices=ENTRIES)
    builder.add_argument("--target", choices=[TARGET], required=True)
    builder.add_argument("--zlib-fastest", action="store_true")
    for flag in ("--distfiles", "--kit", "--output"):
        builder.add_argument(flag, type=Path, required=True)
    checker = commands.add_parser("verify")
    checker.add_argument("stage", type=Path)
    checker.add_argument("sha256")
    args = parser.parse_args()
    try:
        if args.command == "build":
            build(args)
        else:
            verify(args.stage, args.sha256)
            print(f"PORT ARTIFACT VERIFIED sha256={args.sha256}")
    except (OSError, Refused, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"ports-collection: {error}")
    except KeyError as error:
        # A record or declaration lacks a required field: refuse, no traceback.
        sys.exit(f"ports-collection: required field {error} is missing")


if __name__ == "__main__":
    main()
