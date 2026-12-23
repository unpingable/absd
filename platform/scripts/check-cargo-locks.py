#!/usr/bin/env python3
"""Resolve every maintained Cargo lock offline/locked in disposable source stages.

Full-profile host gate: requires the same external sources and registry archives
as the consumers, including the opt-in TLS/QUIC and Markdown fixtures. No builds,
fetches or source-owned lock writes. Unknown pins and missing inputs refuse.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import absd_inputs

STAGED = {
    "pins/ag-absd.Cargo.lock": ("ag-loopctl", "absd-std-staged-ag-loopctl/absd-ag"),
    "pins/nq-absd.Cargo.lock": ("nq", "absd-std-staged-nq/absd-nq"),
    "pins/nightshift-absd.Cargo.lock": ("nightshift", "absd-std-staged-nightshift"),
    "pins/pulse-absd.Cargo.lock": ("pulse", "absd-std-staged-pulse"),
    "pins/pulse-observe-absd.Cargo.lock": ("pulse-observe", "absd-std-staged-pulse-observe"),
}
# These are not standalone platform Cargo contexts. The imported tempfile lock
# is upstream test data; its patched manifest belongs to integration's graph.
# The std pin is used by Cargo's selected build-std graph, not by rust-src's
# entire tests/profiler workspace (which metadata would incorrectly resolve).
# Their real consumers are checked here and by prepare-and-build's locked
# build-std. Report them explicitly, never count them as metadata passes.
NONCONTEXT = {
    "vendor/tempfile/Cargo.lock": "upstream test lock; consumed through integration/Cargo.lock",
    "pins/library.Cargo.lock": "selected build-std lock; checked by prepare-and-build --locked",
}


class Refused(Exception):
    pass


def source_files(root):
    if (root / ".git").exists():
        data = subprocess.check_output(
            ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=root)
        return sorted(set(os.fsdecode(p) for p in data.split(b"\0") if p))
    # A source snapshot has no ignored build products when the entry gate runs.
    files = []
    for directory, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = [d for d in dirs if d != "target" and not d.startswith((".git", ".staged", ".host-target"))]
        for name in names:
            files.append((Path(directory) / name).relative_to(root).as_posix())
    return sorted(files)


def contexts(files):
    locks = [p for p in files if Path(p).name.endswith("Cargo.lock")]
    if not locks:
        raise Refused("no Cargo locks found")
    for lock in locks:
        if lock in NONCONTEXT or lock in STAGED:
            continue
        if lock.startswith(("pins/compat/", "pins/native-app/")):
            # Only pins with existing staging recipes are admitted.
            if lock.startswith("pins/compat/") or lock == "pins/native-app/pulldown-cmark-0.13.4.Cargo.lock":
                continue
        if Path(lock).name != "Cargo.lock":
            raise Refused(f"unmapped lock: {lock}")
        manifest = str(Path(lock).with_name("Cargo.toml"))
        if manifest not in files:
            raise Refused(f"missing manifest: {manifest}")
    return locks


def run(command, cwd, env):
    result = subprocess.run(command, cwd=cwd, env=env, capture_output=True, text=True)
    if result.returncode:
        raise Refused(f"command failed ({result.returncode}): {' '.join(map(str, command))}\n{result.stderr}{result.stdout}")
    return result.stdout


def check(root):
    files = source_files(root)
    locks = contexts(files)
    with tempfile.TemporaryDirectory(prefix="absd-cargo-locks-") as temporary:
        work = Path(temporary)
        staged = work / "platform"
        for name in files:
            src, dst = root / name, staged / name
            dst.parent.mkdir(parents=True, exist_ok=True)
            if src.is_symlink():
                dst.symlink_to(src.readlink())
            else:
                shutil.copy2(src, dst)
        env = dict(os.environ)
        for name in ("RUSTC", "RUSTDOC", "RUSTFLAGS", "RUSTDOCFLAGS", "CARGO_ENCODED_RUSTFLAGS",
                     "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "CARGO_BUILD_TARGET", "ABSD_AG_SEED_LOCK"):
            env.pop(name, None)
        for name in absd_inputs.NAMES:
            value = absd_inputs.source(name)
            if value:
                env[f"ABSD_{name}_SOURCE"] = str(value)
        toolchain = Path(env.get("ABSD_RUST_TOOLCHAIN", Path.home() / ".rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu"))
        env.update(RUSTC_BOOTSTRAP="1", RUST_TARGET_PATH=str(staged / "targets"), CARGO_TARGET_DIR=str(work / "target"),
                   RUSTC=str(staged / "scripts/rustc-staged.sh") if (staged / "scripts/rustc-staged.sh").exists() else str(toolchain / "bin/rustc"),
                   ABSD_REAL_RUSTC=str(toolchain / "bin/rustc"), ABSD_STAGED_SYSROOT=str(toolchain))
        done = set()

        def stage(step):
            if step not in done:
                run(["sh", str(staged / f"scripts/stage-{step}.sh")], work, env)
                done.add(step)

        if "scripts/stage-utils.sh" in files:
            stage("utils")
        manifests = {}
        for lock in locks:
            if lock in NONCONTEXT:
                print(f"ABSD CARGO LOCK NONCONTEXT {lock} reason={NONCONTEXT[lock]}", flush=True)
                continue
            if lock in STAGED:
                step, directory = STAGED[lock]
                stage(step)
                manifest = work / directory / "Cargo.toml"
            elif lock.startswith("pins/compat/"):
                stage("compat")
                manifest = work / "platform.staged-compat/absd" / Path(lock).name.removesuffix(".Cargo.lock") / "Cargo.toml"
            elif lock.startswith("pins/native-app/"):
                run(["python3", str(staged / "compat/native-markdown/prepare.py"), "--stage", str(work / "markdown")], work, env)
                manifest = work / "markdown/absd/pulldown-cmark-0.13.4/Cargo.toml"
            elif lock == "examples/linux-personality/Cargo.lock":
                kernel = absd_inputs.source("KERNEL")
                if not kernel:
                    raise Refused("Linux personality: missing the paired ABSD_KERNEL_SOURCE")
                destination = work / "linux-personality"
                run(["sh", str(staged / "scripts/build-linux-personality.sh"),
                     "--stage-only", str(kernel), str(destination)], work, env)
                manifest = destination / "app/Cargo.toml"
            else:
                manifest = staged / Path(lock).with_name("Cargo.toml")
                if lock == "integration/Cargo.lock":
                    stage("ag")
                    stage("pulse-source")
                if lock in ("served-core/Cargo.lock", "served/Cargo.lock", "ssh/Cargo.lock"):
                    # All three use ../tree. The served stage also stages SSH.
                    stage("served")
                if lock.startswith("tools/pulse-"):
                    stage("pulse-observe" if "frame-pressure" in lock else "pulse")
                if lock in ("tools/nightshift-fixture/Cargo.lock", "fixtures/nightshift-pipeline/tools/request-builder/Cargo.lock"):
                    destination = (work / "absd-std-nightshift-linux" if lock.startswith("tools/") else
                                   staged / "fixtures/nightshift-pipeline/src/nightshift")
                    destination.mkdir(parents=True)
                    script = ('root=$1; . "$root/scripts/inputs.sh"; absd_stage_input Nightshift '
                              '"$(absd_source NIGHTSHIFT)" e2675dd854dbfe633bf14456595d722e88bf92bc '
                              'bd7afe042251fc4f007413871589a01d26e0583f "$2"')
                    run(["sh", "-c", script, "sh", str(staged), str(destination)], work, env)
                if lock == "c/absd-c/Cargo.lock":
                    tree = manifest.parent / "tree"
                    tree.mkdir(exist_ok=True)
                    for crate in ("runtime", "broker", "fs", "fsd", "release"):
                        (tree / crate).symlink_to(staged / crate, target_is_directory=True)
                if lock in ("tls/Cargo.lock", "quic/Cargo.lock"):
                    if "ring" not in done:
                        cargo_home = Path(env.get("CARGO_HOME", Path.home() / ".cargo"))
                        run(["python3", str(staged / "scripts/stage-native-tls-fixture.py"),
                             "--stage", str(work / "tls-ring"), "--cargo-home", str(cargo_home)], work, env)
                        done.add("ring")
                    if lock.startswith("quic/"):
                        (staged / "quic/tree").mkdir(exist_ok=True)
                        (staged / "quic/tree/ring").symlink_to(work / "tls-ring/ring", target_is_directory=True)
            if not manifest.is_file():
                raise Refused(f"missing staged manifest for {lock}: {manifest}")
            if manifest.with_name("Cargo.lock").read_bytes() != (root / lock).read_bytes():
                raise Refused(f"staged lock differs from source: {lock}")
            manifests[lock] = manifest
        if not manifests:
            raise Refused("no maintained Cargo contexts")
        passed = 0
        failures = []
        for lock, manifest in manifests.items():
            host = lock.startswith(("tools/", "fixtures/", "tests/", "sh/"))
            target = "x86_64-unknown-linux-gnu" if host else "x86_64-unknown-absd"
            # Independent fixtures used by the regression suite need no custom target.
            if not (staged / "targets").is_dir():
                target = "x86_64-unknown-linux-gnu"
            try:
                output = run(["cargo", "+1.95.0", "metadata", "--offline", "--locked", "--format-version", "1",
                              "--manifest-path", str(manifest), "--filter-platform", target], work, env)
                resolved_lock = Path(json.loads(output)["workspace_root"]) / "Cargo.lock"
                if resolved_lock.resolve() != manifest.with_name("Cargo.lock").resolve():
                    raise Refused(f"metadata uses another lock: {lock} -> {resolved_lock}")
                if manifest.with_name("Cargo.lock").read_bytes() != (root / lock).read_bytes():
                    raise Refused(f"metadata changed lock: {lock}")
            except Refused as error:
                failures.append(f"{lock}: {error}")
                print(f"ABSD CARGO LOCK FAIL {lock}", flush=True)
            else:
                passed += 1
                print(f"ABSD CARGO LOCK OK {lock}", flush=True)
        if failures:
            raise Refused("\n".join(failures))
        print(f"ABSD CARGO LOCKS OK contexts={passed} noncontexts={len(locks) - passed}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=HERE.parent)
    args = parser.parse_args()
    try:
        check(args.root.resolve())
    except (Refused, OSError, subprocess.SubprocessError) as error:
        print(f"ABSD CARGO LOCKS REFUSED {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
