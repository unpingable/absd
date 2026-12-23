#!/usr/bin/env python3
"""Build separate Doom, Freedoom Phase 1 and Doom source media artifacts."""
import argparse
from hashlib import file_digest, sha256 as hash_bytes
import gzip
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zipfile

ROOT = Path(__file__).resolve().parents[1]
ENGINE = "e257a09527062bfb986b6e5e0780839b6cbd5b71"
ADAPTER = "024bd83cc11dac6e4fd9b02f10718468850a3b2b"
FOREGROUND = "ad120fc812340ed2d7c94d640d90296820dbbd5833cab652feff4ca54deabe40"
RUNTIME = "f7de9bddbf30d184e87f078a957c9712e0d730ff"
UTILS = "4606e24a1bcf4296222e881a18d5637460711be2"
FREEDOOM_ZIP = "3f9b264f3e3ce503b4fb7f6bdcb1f419d93c7b546f4df3e874dd878db9688f59"
FREEDOOM_WAD = "7323bcc168c5a45ff10749b339960e98314740a734c30d4b9f3337001f9e703d"
PICOLIBC = "64e8c412e1c40fa6eb1a72d2b5cdbcbfe6ceca4cbea454edbad54557ffc747fa"
POSIX = "97a2afa1f59de0da9f79b1c63a2f6969a5cd0f5dd667fb42787a8102f655248c"
GPL3 = "3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986"
KIT = {
    "lib/libabs.a": "f4ab00c86446b85a14ee8a6dfe31d0b6400255aeddd56446e8a4163a293792bd",
    "lib/libabs_builtins.a": "b68948d257a4537d0510826fb47f9fb0457372b5f9eb32124607b37326301efc",
    "lib/crt0.o": "105d0a8ae15def76cf0c3f004b3b2774d2e05659c47e8910fb5bbb18fb4deac6",
    "lib/libc.a": "8c16a425e1973ecb4dace7db356568e2c13b18a4a21d4cdc01dd3d9f59f88fd4",
    "lib/libm.a": "c2d28c345bae008e69871ad4f1d4fb2ab8c20b2997f6b2e03028ab2b199cb289",
}
BRIDGE = {
    "libabsd_runtime-*.rlib": "decabb00ffd5829a5e277c42036edbe260956ce08853c77229a9880adf9c6746",
    "libcore-*.rlib": "a2ceea9438c10d0bbb9ef36f6c0c0b427f77eb29b3d7228ab5b722495a10b923",
}


def sha256(data):
    return hash_bytes(data).hexdigest()


def digest(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def verify(path, expected, label):
    if digest(path) != expected:
        raise ValueError(f"{label} SHA-256 mismatch: {path}")


def git(repo, *command):
    return subprocess.check_output(["git", "-C", str(repo), *command])


def freedoom_payload(source):
    verify(source, FREEDOOM_ZIP, "Freedoom release")
    with zipfile.ZipFile(source) as archive:
        wad = archive.read("freedoom-0.13.0/freedoom1.wad")
        notice = archive.read("freedoom-0.13.0/COPYING.txt")
    if sha256(wad) != FREEDOOM_WAD or not wad.startswith(b"IWAD"):
        raise ValueError("Freedoom IWAD SHA-256 or signature mismatch")
    return {
        "share/freedoom/freedoom1.wad": wad,
        "share/licenses/freedoom/COPYING.txt": notice,
    }


def write_data(path, files):
    with path.open("xb") as stream, gzip.GzipFile(filename="", mode="wb", fileobj=stream, mtime=0) as zipped:
        with tarfile.open(fileobj=zipped, mode="w|", format=tarfile.USTAR_FORMAT) as archive:
            for name, data in sorted(files.items()):
                member = tarfile.TarInfo(name)
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))


def package_media(bundle, release):
    """Package the exact native ELF, corresponding-source receipt and IWAD."""
    wad = bundle / "freedoom1.wad"
    verify(wad, FREEDOOM_WAD, "Freedoom IWAD")
    common = [sys.executable, "-B", "-I", str(ROOT / "scripts/package-artifact.py")]
    abi = ["--release", release, "--kernel-abi", "2", "--app-abi", "1",
           "--c-abi", "2", "--fsd-protocol", "3", "--fs-format", "2"]
    receipt = bundle / "ARTIFACT.json"
    notices = [part for path in sorted((bundle / "doom-notices").iterdir())
               for part in ("--notice", str(path))]
    subprocess.run([
        *common, "independent", *abi, "--name", "doom", "--version", "20261210",
        "--authority", "graphical", "--data-binding", "freedoom", "root/data/freedoom1.wad",
        FREEDOOM_WAD, "--data-argument=-iwad",
        "--source", f"doomgeneric {ENGINE}, adapter {ADAPTER}, runtime {RUNTIME}",
        "--toolchain", "Rust 1.95.0, Clang 18, LLD 17, Picolibc 1.8.12",
        "--receipt", str(receipt), "--receipt-sha256", digest(receipt),
        "--executable", str(bundle / "doom.elf"), "--output", str(bundle / "doom-20261210.tgz"),
        *notices,
    ], check=True)
    notice = bundle / "freedoom-COPYING.txt"
    data_receipt = bundle / "FREEDOOM-ARTIFACT.json"
    with data_receipt.open("x") as stream:
        json.dump({
            "source": "Freedoom v0.13.0 official GitHub release",
            "zip_sha256": FREEDOOM_ZIP,
            "iwad_sha256": FREEDOOM_WAD,
            "iwad_bytes": wad.stat().st_size,
            "license": "BSD-3-Clause",
            "notice_sha256": digest(notice),
        }, stream, sort_keys=True, indent=2)
        stream.write("\n")
    subprocess.run([
        *common, "data", *abi, "--name", "freedoom", "--version", "0.13.0",
        "--source", f"Freedoom v0.13.0 release {FREEDOOM_ZIP}",
        "--toolchain", "lossless ZIP extraction",
        "--receipt", str(data_receipt), "--receipt-sha256", digest(data_receipt),
        "--payload", str(wad), "--notice", str(notice),
        "--output", str(bundle / "freedoom-0.13.0.tgz"),
    ], check=True)


def archive_tree(directory, output, name):
    with output.open("xb") as stream, gzip.GzipFile(filename="", mode="wb", fileobj=stream, mtime=0) as zipped:
        with tarfile.open(fileobj=zipped, mode="w|") as archive:
            def normalized(member):
                member.uid = member.gid = member.mtime = 0
                member.uname = member.gname = ""
                return member
            archive.add(directory, name, filter=normalized)


def linkage_notice(source_hash, engine_hash, adapter_hash):
    return f"""Doom for ABSD. The combined executable is distributed under GPL-3.0.
Doomgeneric retains its upstream terms and GPL-2.0 text. The linked sha1.c
from GnuPG is GPL-3.0-or-later. The ABSD runtime, libabs C objects and POSIX
adapter are statically linked. Their Apache-2.0 terms are preserved in source.
Apache-2.0 is compatible with GPL-3.0 and incompatible with GPL-2.0-only.
Linked Picolibc members and Rust library inputs retain their upstream notices.
See LINKED-NOTICES and the link map for the inputs present in this binary.

Accompany this executable with doom-source.tar.gz (GPL-3.0 section 6).
The archive includes the linked runtime's preferred source, interfaces,
patches, and the scripts used to control compilation and linking.
doom-source.tar.gz sha256 {source_hash}
doomgeneric upstream tarball sha256 {engine_hash}
ABSD adapter patch sha256 {adapter_hash}
#91 foreground patch sha256 {FOREGROUND}

Use an ordinary managed local graphical foreground job. Installation,
selection and the optional data archive confer no runtime grant.
"""


def inputs(args):
    if git(args.doom_repo, "rev-parse", "HEAD").decode().strip() != ADAPTER:
        raise ValueError("expected the exact ABSD adapter checkout")
    verify(args.foreground_patch, FOREGROUND, "foreground patch")
    verify(args.picolibc, PICOLIBC, "Picolibc source")
    verify(args.gpl3, GPL3, "GPL-3.0 text")
    kit = args.kit_build / "kit"
    stamp = (kit / "BUILT-FROM").read_text().splitlines()
    if f"commit {RUNTIME}" not in stamp or "dirty no" not in stamp:
        raise ValueError("expected the clean #91 C kit source")
    for name, identity in KIT.items():
        verify(kit / name, identity, name)
    deps = args.kit_build / "absd-c/x86_64-unknown-absd/release/deps"
    for glob, identity in BRIDGE.items():
        paths = list(deps.glob(glob))
        if len(paths) != 1:
            raise ValueError(f"expected one kit bridge input: {glob}")
        verify(paths[0], identity, glob)
    verify(args.cports_build / "lib/libabsd-posix.a", POSIX, "ABSD POSIX adapter")


def corresponding_source(args, work, bundle, build, platform):
    tree = work / "source"
    tree.mkdir()
    engine = tree / "doomgeneric-upstream.tar.gz"
    engine.write_bytes(gzip.compress(git(args.doom_repo, "archive", "--format=tar", ENGINE), mtime=0))
    adapter = tree / "absd-adapter.patch"
    adapter.write_bytes(git(args.doom_repo, "diff", "--binary", ENGINE, ADAPTER, "--",
                            ".", ":(exclude)assets/freedoom1.wad"))
    # The original build script also checks Git ancestry and the separate IWAD.
    # Include the exact application graph and the BSD notice for its tracked WAD.
    git(args.doom_repo, "bundle", "create", str(tree / "doom-adapter.bundle"), "HEAD")
    shutil.copyfile(args.foreground_patch, tree / "doom-console.patch")
    (tree / "absd-runtime.tar.gz").write_bytes(gzip.compress(
        git(args.runtime_repo, "archive", "--format=tar", RUNTIME), mtime=0))
    (tree / "absd-utils.tar.gz").write_bytes(gzip.compress(
        git(args.utils_repo, "archive", "--format=tar", UTILS), mtime=0))
    shutil.copyfile(args.picolibc, tree / "picolibc-1.8.12.tar.xz")
    library = args.rust_toolchain / "lib/rustlib/src/rust/library"
    archive_tree(library, tree / "rust-1.95.0-library.tar.gz", "library")
    registry = tree / "registry"
    registry.mkdir()
    lock = tomllib.loads((platform / "c/absd-c/Cargo.lock").read_text())
    for package in lock["package"]:
        if package.get("source", "").startswith("registry+"):
            name = f"{package['name']}-{package['version']}.crate"
            crate = args.cargo_cache / name
            verify(crate, package["checksum"], name)
            shutil.copyfile(crate, registry / name)
    for name, source in (
        ("COPYING.GPL-2.0", work / "engine/LICENSE"),
        ("COPYING.GPL-3.0", args.gpl3),
        ("FREEDOOM-COPYING.txt", bundle / "freedoom-COPYING.txt"),
        ("REBUILD.md", ROOT / "docs/DOOM-MEDIA.md"),
        ("doom-media.py", Path(__file__)),
        ("package-artifact.py", ROOT / "scripts/package-artifact.py"),
        ("restricted_input.py", ROOT / "scripts/restricted_input.py"),
        ("doom.map", build / "doomgeneric.map"),
        ("doom-build.json", build / "build.json"),
        ("doom-bridge.json", build / "foreground_bridge.o.json"),
    ):
        shutil.copyfile(source, tree / name)
    archive_tree(tree, bundle / "doom-source.tar.gz", "doom-source")
    return digest(engine), digest(adapter)


def assemble(args, work, bundle):
    files = freedoom_payload(args.freedoom_zip)
    inputs(args)
    notice = "share/licenses/freedoom/COPYING.txt"
    wad = "share/freedoom/freedoom1.wad"
    (bundle / "freedoom-COPYING.txt").write_bytes(files[notice])
    (bundle / "freedoom1.wad").write_bytes(files[wad])
    write_data(bundle / "freedoom-0.13.0-data.tar.gz", files)

    engine, platform, build = (work / name for name in ("engine", "platform", "build"))
    subprocess.run(["git", "clone", "--quiet", "--shared", "--no-checkout",
                    str(args.doom_repo), str(engine)], check=True)
    git(engine, "checkout", "--quiet", "--detach", ADAPTER)
    verify(engine / "assets/freedoom1.wad", FREEDOOM_WAD, "adapter IWAD")
    git(engine, "apply", str(args.foreground_patch))
    subprocess.run(["git", "clone", "--quiet", "--shared", "--no-checkout",
                    str(args.runtime_repo), str(platform)], check=True)
    git(platform, "checkout", "--quiet", "--detach", RUNTIME)
    subprocess.run([sys.executable, "-B", str(engine / "absd/build.py"),
                    "--platform", str(platform), "--kit-build", str(args.kit_build),
                    "--cports-build", str(args.cports_build), "--output", str(build),
                    "--console", "--no-audio"], check=True)

    elf = bundle / "doom.elf"
    shutil.copyfile(build / "doomgeneric", elf)
    elf.chmod(0o755)
    for name in ("build.log", "build.json", "elf.log", "foreground_bridge.o.json", "doomgeneric.map"):
        shutil.copyfile(build / name, bundle / name)

    engine_hash, adapter_hash = corresponding_source(args, work, bundle, build, platform)
    source_hash = digest(bundle / "doom-source.tar.gz")
    licence_dir = bundle / "doom-notices"
    licence_dir.mkdir()
    (licence_dir / "LINKAGE.txt").write_text(linkage_notice(source_hash, engine_hash, adapter_hash))
    shutil.copyfile(engine / "LICENSE", licence_dir / "COPYING.GPL-2.0")
    shutil.copyfile(args.gpl3, licence_dir / "COPYING.GPL-3.0")
    shutil.copyfile(platform / "LICENSE", licence_dir / "ABSD-APACHE-2.0.txt")
    shutil.copyfile(platform / "c/picolibc/NOTICES.txt", licence_dir / "PICOLIBC-NOTICES.txt")
    # The base-port notice subset is keyed to a different link map.
    with tarfile.open(args.picolibc) as source:
        notice = source.extractfile("picolibc-1.8.12/COPYING.picolibc")
        (licence_dir / "PICOLIBC-COPYING.txt").write_bytes(notice.read())
    linked = platform / "provenance/linked-notices/native-c-197/rust"
    with (licence_dir / "LINKED-NOTICES.txt").open("wb") as notices:
        for path in sorted(linked.rglob("*")):
            if path.is_file():
                notices.write(b"\n" + str(path.relative_to(linked)).encode() + b"\n")
                notices.write(path.read_bytes())
                notices.write(b"\n")

    receipt = bundle / "ARTIFACT.json"
    receipt.write_text(json.dumps({
        "engine": ENGINE, "engine_tarball_sha256": engine_hash,
        "adapter": ADAPTER, "adapter_patch_sha256": adapter_hash,
        "foreground_patch_sha256": FOREGROUND, "runtime": RUNTIME,
        "executable_sha256": digest(elf), "source_archive_sha256": source_hash,
        "linked": KIT | {"libabsd-posix.a": POSIX},
        "license": "GPL-3.0", "startup_authority": "graphical foreground with an explicit read-only IWAD binding",
        "required_for_play": "managed local graphical foreground",
    }, sort_keys=True, indent=2) + "\n")
    package_media(bundle, args.release)

    overlay = {
        "/bin/doom": "doom.elf",
        "/share/freedoom/freedoom1.wad": "freedoom1.wad",
        "/share/licenses/freedoom/COPYING.txt": "freedoom-COPYING.txt",
    }
    overlay.update({f"/share/licenses/doom/{path.name}": str(path.relative_to(bundle))
                    for path in licence_dir.iterdir()})
    (bundle / "BUNDLE.tsv").write_text("".join(
        f"{name}\t{source}\n" for name, source in sorted(overlay.items())))
    paths = sorted(path for path in bundle.rglob("*") if path.is_file())
    (bundle / "SHA256SUMS").write_text("".join(
        f"{digest(path)}  {path.relative_to(bundle)}\n" for path in paths))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("doom-repo", "runtime-repo", "utils-repo", "foreground-patch", "kit-build",
                 "cports-build", "picolibc", "freedoom-zip", "rust-toolchain", "cargo-cache",
                 "gpl3", "output"):
        parser.add_argument(f"--{flag}", type=lambda value: Path(value).resolve(), required=True)
    parser.add_argument("--release", required=True)
    args = parser.parse_args()
    try:
        if args.output.exists():
            raise ValueError("output already exists")
        with tempfile.TemporaryDirectory(prefix=".doom-media-", dir=args.output.parent) as temporary:
            work = Path(temporary)
            bundle = work / "media"
            bundle.mkdir()
            assemble(args, work, bundle)
            bundle.rename(args.output)
    except (OSError, ValueError, subprocess.CalledProcessError, zipfile.BadZipFile) as error:
        sys.exit(f"doom-media: {error}")


if __name__ == "__main__":
    main()
