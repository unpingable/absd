#!/usr/bin/env python3
"""Assemble, verify or stage an optional DOS development package."""

import argparse
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import optional_packages as op

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "compat/dosbox/package.toml"
RECIPE = (
    "compat/dosbox/COPYING", "compat/dosbox/SDL-COPYING", "compat/dosbox/PIN",
    "compat/dosbox/SDL-PIN", "compat/dosbox/stage-dosbox.sh", "compat/dosbox/sources.mk",
    "compat/dosbox/patches", "compat/dosbox/host", "compat/dosbox/fixtures/make_dos0_com.py",
    "scripts/check-c-elf.py", "cxx/bin/absd-c++", "c/include",
)
# The C-kit, POSIX and sysroot recipes plus their source inputs and pin
# checks. Archive from the clean kit producer's commit, which can precede
# the package assembler's commit.
RUNTIME = (
    ".cargo/config.toml", "Cargo.toml", "Cargo.lock", "user-linker.ld", "provenance.toml", "REUSE.toml",
    "LICENSES/Apache-2.0.txt", "broker", "fs", "fsd", "release", "runtime",
    "c/absd-c", "c/libabs", "c/posix", "c/include", "c/bin/absd-cc", "c/absd-c.ld",
    "c/picolibc/PIN", "c/picolibc/options.txt", "c/picolibc/cross-absd.txt",
    "scripts/build-c-kit.sh", "scripts/build-posix.sh", "scripts/build-picolibc.sh",
    "scripts/c_kit_source.py", "scripts/check-c-headers.py", "scripts/check-fs-kinds.py", "scripts/absd_fs.py",
    "scripts/inputs.sh", "scripts/verify-inputs.sh", "scripts/stage-library.sh", "scripts/stage-utils.sh",
    "scripts/rustc-staged.sh",
    "targets/x86_64-unknown-absd.json", "pins/library.Cargo.lock",
    "patches/rust-1.95.0-absd-std.patch",
    "patches/sqlite-3.54.0-clock.patch", "patches/grep-cli-0.1.12-absd-stdin.patch",
    "patches/sunset-server-channel.patch", "patches/sunset-terminal-metadata.patch",
    "patches/sunset-pubkey-signature.patch", "ssh/Cargo.toml", "ssh/Cargo.lock",
    "ssh/keys/Cargo.toml", "ssh/enroll/Cargo.toml", "tls/Cargo.toml", "tls/Cargo.lock",
    "compat/programs.tsv", "pins/compat", "vendor/rustc-literal-escaper",
    "vendor/ctrlc-stub", "vendor/tempfile", "vendor/nix-absd", "vendor/conch-parser", "vendor/shell-glob",
    "vendor/getrandom-rdrand",
)


def kit_commit(kit):
    fields = {}
    needed = {"commit", "dirty", "dosbox-graphics", "lib/libabs.a", "lib/libabs_builtins.a", "lib/crt0.o",
              "lib/libc.a", "lib/libm.a"}
    for line in (kit / "BUILT-FROM").read_text().splitlines():
        key, _, value = line.partition(" ")
        if key in needed:
            if key in fields:
                raise op.InvalidPackage(f"repeated C kit producer field: {key}")
            fields[key] = value
    if (needed != fields.keys() or fields["dirty"] != "no" or fields["dosbox-graphics"] != "1"
            or not re.fullmatch(r"[0-9a-f]{40}", fields["commit"])):
        raise op.InvalidPackage("runtime source requires a clean, commit-identified DOS graphics C kit")
    for name in sorted(key for key in needed if key.startswith("lib/")):
        if op.digest((kit / name).read_bytes()) != fields[name]:
            raise op.InvalidPackage(f"{name} differs from C kit producer record")
    return fields["commit"]


def runtime_archive(commit):
    return subprocess.check_output(["git", "archive", "--format=tar.gz", commit, "--", *RUNTIME], cwd=ROOT)


def checked(directory, package):
    if (directory / "package.toml").read_bytes() != MANIFEST.read_bytes():
        raise op.InvalidPackage("package declaration differs from the repository record")
    seal = op.package_files(directory, package)
    source = directory / "sources/absd-runtime.tar.gz"
    if source.read_bytes() != runtime_archive(kit_commit(directory / "kit")):
        raise op.InvalidPackage("ABSD runtime source archive differs from the C kit producer's source")
    return seal


def build(args, package, out):
    if subprocess.check_output(["git", "status", "--porcelain", "--", *RECIPE], cwd=ROOT):
        raise op.InvalidPackage("commit the recipe inputs before assembling the package")
    subprocess.run([sys.executable, "-I", str(ROOT / "scripts/check-c-elf.py"), str(args.dosbox),
                    "--map", str(args.dosbox.with_suffix(".map"))], check=True)
    commit = kit_commit(args.kit)
    for dest in ("bin", "sources", "notices", "lib", "kit/lib", "kit/bin", "cxx/lib"):
        (out / dest).mkdir(parents=True, exist_ok=True)
    shutil.copyfile(MANIFEST, out / "package.toml")
    shutil.copy2(ROOT / "compat/dosbox/rebuild.sh", out / "rebuild.sh")
    for c in package["component"]:
        archive = args.sources / Path(c["archive"]).name
        if op.digest(archive.read_bytes()) != c["sha256"]:
            raise op.InvalidPackage(f"{archive}: source archive digest differs")
        shutil.copyfile(archive, out / c["archive"])
        with tarfile.open(archive, "r:*") as tar:
            (out / c["notice"]).write_bytes(tar.extractfile(c["member"]).read())
    for source, dest in (
        (ROOT / "compat/dosbox/README.md", "notices/README.md"),
        (ROOT / "LICENSES/Apache-2.0.txt", "notices/Apache-2.0"),
        (ROOT / "cxx/llvm-project.LICENSE", "notices/LLVM-LICENSE"),
        (args.gpl3, "notices/" + "G" + "PL-3"),
        (args.dosbox, package["payload"]),
        (args.posix, "lib/libabsd-posix.a"),
        (args.builtins, "lib/libclang_rt.builtins-x86_64.a"),
    ):
        shutil.copy2(source, out / dest)
    for key in ("kit", "cxx"):
        source = getattr(args, key)
        shutil.copytree(source / "include", out / key / "include")
        for dest in package["relink"]:
            if dest.startswith(key + "/") and not (out / dest).exists():
                shutil.copy2(source / dest.removeprefix(key + "/"), out / dest)
    with (out / "recipe.tar.gz").open("wb") as stream:
        subprocess.run(["git", "archive", "--format=tar.gz", "HEAD", *RECIPE],
                       check=True, cwd=ROOT, stdout=stream)
    (out / "sources/absd-runtime.tar.gz").write_bytes(runtime_archive(commit))
    # Use the same Utils pin and tree verifier as the runtime build.
    with tempfile.TemporaryDirectory(prefix="utils-", dir=out.parent) as scratch:
        subprocess.run(["sh", "-eu", "-c", """
            root=$1
            ABSD_UTILS_SOURCE=$2
            . "$root/scripts/inputs.sh"
            absd_stage_input Utils "$ABSD_UTILS_SOURCE" "$ABSD_UTILS_COMMIT" "$ABSD_UTILS_TREE" "$3"
        """, "stage-utils", ROOT, args.utils.resolve(), scratch], check=True, cwd=ROOT)
        with (out / "sources/absd-utils.tar.gz").open("wb") as stream:
            subprocess.run(["tar", "--sort=name", "--mtime=@0", "--owner=0", "--group=0",
                            "-czf", "-", "-C", scratch, "."], check=True, stdout=stream)
    # Preserve input attribution without the producer's directory names.
    for suffix in ("map", "toolchain"):
        content = args.dosbox.with_suffix("." + suffix).read_text()
        for source, label in ((args.kit, "kit"), (args.cxx, "cxx"),
                              (args.posix.parent, "lib"), (args.builtins.parent, "lib"),
                              (args.dosbox.parent, "dosbox-objects")):
            content = content.replace(str(source.resolve()) + "/", label + "/")
        (out / f"link.{suffix}").write_text(content)
    (out / package["payload"]).chmod(0o755)
    (out / "SHA256SUMS").write_text(checked(out, package))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    make = commands.add_parser("build")
    for field in ("sources", "dosbox", "kit", "cxx", "posix", "builtins", "gpl3", "utils"):
        make.add_argument("--" + field, type=Path, required=True)
    make.add_argument("directory", type=Path)
    for name in ("check", "install"):
        action = commands.add_parser(name)
        action.add_argument("directory", type=Path)
        if name == "install":
            action.add_argument("destination", type=Path)
    args = parser.parse_args()
    try:
        policy = tomllib.loads((ROOT / "provenance/config.toml").read_text())["licence_policy"]
        package = next(p for p in op.declarations(ROOT, policy) if p["name"] == "dos")
        if args.command == "build":
            if args.directory.exists() or args.directory.is_symlink():
                raise op.InvalidPackage("use a fresh package destination")
            with tempfile.TemporaryDirectory(prefix=".dos-", dir=args.directory.parent) as scratch:
                out = Path(scratch) / "dos"
                build(args, package, out)
                out.rename(args.directory)
        else:
            seal_text = (args.directory / "SHA256SUMS").read_text()
            if checked(args.directory, package) != seal_text:
                raise op.InvalidPackage("package files differ from SHA256SUMS")
            if args.command == "install":
                # Explicitly produce an application staging tree for the importer.
                # Capture the payload once and check it before making the tree.
                payload = package["payload"]
                data = (args.directory / payload).read_bytes()
                seal = dict(line.strip().split("  ")[::-1] for line in
                            seal_text.splitlines())
                if op.digest(data) != seal[payload]:
                    raise op.InvalidPackage("installation payload differs from SHA256SUMS")
                if args.destination.exists() or args.destination.is_symlink():
                    raise op.InvalidPackage("use a fresh installation staging directory")
                with tempfile.TemporaryDirectory(prefix=".dos-install-", dir=args.destination.parent) as scratch:
                    staging = Path(scratch) / "install"
                    target = staging / payload
                    target.parent.mkdir(parents=True)
                    target.write_bytes(data)
                    target.chmod(0o755)
                    staging.rename(args.destination)
        print(f"DOS PACKAGE {args.command.upper()} OK (demonstrated in development)")
    except (OSError, ValueError, KeyError, StopIteration, tarfile.TarError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"DOS PACKAGE REFUSED: {error}\n")


if __name__ == "__main__":
    main()
