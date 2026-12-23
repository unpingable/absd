#!/usr/bin/env python3
"""Build the optional absd-games archive with the revision-matched C kit."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
PORT = ROOT / "cports/absd-games"
sys.path.insert(0, str(ROOT / "scripts"))

import c_kit_source
import games_package


def run(*args, **kwargs):
    subprocess.run(args, check=True, **kwargs)


def build(args):
    work = args.output.resolve()
    if args.kit:
        kit_build = args.kit.resolve()
        kit = kit_build / "kit"
        identity = c_kit_source.kit_identity(ROOT, kit)
    work.mkdir()
    source = work / "source"
    shutil.copytree(PORT / "upstream", source)
    for path in sorted((PORT / "patches").glob("*.patch")):
        with path.open("rb") as patch:
            run("patch", "--batch", "--fuzz=0", "-p1", cwd=source, stdin=patch)

    env = dict(os.environ, LC_ALL="C", TMPDIR=str(work))
    host = work / "host"
    host.mkdir()
    for name, helpers in games_package.PROGRAMS.items():
        run("clang-18", "-O2", "-D_GNU_SOURCE", "-Wno-deprecated-non-prototype",
            f"-I{PORT / 'include'}", f"{name}.c", *helpers, "-lm", "-o", host / name,
            cwd=source, env=env)
    subprocess.run([sys.executable, "-B", "-I", PORT / "test_host.py", host, work],
                   check=True, env=env)
    if not args.kit:
        return

    posix_build = work / "posix"
    run("sh", ROOT / "scripts/build-posix.sh", env=dict(
        env, ABSD_CKIT_BUILD=str(kit_build), ABSD_CPORTS_BUILD=str(posix_build)))
    posix = posix_build / "lib/libabsd-posix.a"
    stage = work / "stage"
    (stage / "bin").mkdir(parents=True)
    for name, helpers in games_package.PROGRAMS.items():
        binary = stage / "bin" / name
        run(kit / "bin/absd-cc", "-DABSD_GAMES_TARGET", "-Wno-deprecated-non-prototype",
            f"-I{PORT / 'include'}", "-o", binary, f"{name}.c", *helpers, PORT / "picolibc-rng.c", posix,
            cwd=source, env=env)
        link_map = binary.with_suffix(".map")
        run(sys.executable, "-B", "-I", ROOT / "scripts/check-c-elf.py", binary, "--map", link_map)
        run("llvm-strip-18", binary)
        run(sys.executable, "-B", "-I", ROOT / "scripts/check-c-elf.py", binary)
        for extension in (".map", ".toolchain"):
            binary.with_suffix(extension).rename(work / (name + extension))
    database = stage / games_package.SHARE / "fortune"
    database.mkdir(parents=True)
    for name in games_package.DATABASES:
        shutil.copyfile(PORT / "data" / name, database / name)
        run(host / "strfile", "-s", name, cwd=database, env=env)
    notices = stage / games_package.SHARE / "notices"
    notices.mkdir()
    for name, path in {
        "APACHE-2.0": ROOT / "LICENSE",
        "BERKELEY": source / "BERKELEY",
        "LLVM-LICENSE": ROOT / "cxx/llvm-project.LICENSE",
        "PICOLIBC-NOTICES": ROOT / "provenance/linked-notices/native-c-197/picolibc/SOURCE-NOTICES.txt",
        "SOURCES": PORT / "SOURCES.md",
    }.items():
        shutil.copyfile(path, notices / name)
    with (notices / "BSD-NOTICES").open("w") as bundle:
        for path in sorted((PORT / "upstream").iterdir()):
            if path.suffix in (".c", ".h"):
                # Each imported program or header has its complete notice in
                # the first block. Retain the original spelling and clauses.
                notice, stop, _ = path.read_text().partition("*/")
                if not notice.startswith("/*") or not stop or "Redistribution" not in notice:
                    raise ValueError(f"{path}: missing upstream notice")
                bundle.write(f"{path.name}\n{notice}{stop}\n\n")
    metadata = {
        **identity,
        "posix_sha256": c_kit_source.digest(posix),
        "kit_archives": {p.name: c_kit_source.digest(p) for p in sorted((kit / "lib").iterdir())},
        "toolchain": (work / "fortune.toolchain").read_text().splitlines(),
        "upstream_sha256": {p.name: c_kit_source.digest(p) for p in sorted((PORT / "upstream").iterdir())},
    }
    output = work / "absd-games.tgz"
    print(f"{games_package.package(stage, output, metadata)}  {output}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="fresh scratch directory")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--host-only", action="store_true")
    mode.add_argument("--kit", type=Path, help="the output of build-c-kit.sh, containing kit/")
    args = parser.parse_args()
    try:
        build(args)
    except (OSError, ValueError, subprocess.CalledProcessError, c_kit_source.Refused) as error:
        sys.exit(f"build-absd-games: {error}")


if __name__ == "__main__":
    main()
