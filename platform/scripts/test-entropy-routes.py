#!/usr/bin/env python3
"""Negative controls for the Q15 inventory, source and artifact checks."""
import argparse
import importlib.util
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("q15", ROOT / "scripts/check-entropy-routes.py")
Q15 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(Q15)


def refused(reason, fn, *args):
    try:
        fn(*args)
    except (ValueError, FileNotFoundError) as error:
        assert reason in str(error), error
        print(f"Q15 control DETECTED {reason}")
    else:
        raise AssertionError(f"Q15 control escaped: {reason}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--kernel", type=Path)
    args = parser.parse_args()
    if args.kernel is not None:
        if args.kernel.resolve() == ROOT:
            parser.error("--kernel must name the paired kernel checkout")
        if (ROOT / ".git").exists():
            subprocess.run([sys.executable, "-B", "-I", str(ROOT / "scripts/check-entropy-routes.py"),
                            "--kernel", str(args.kernel), "--source-only"], check=True)
        elif (ROOT.parent / "SOURCE-MANIFEST.toml").is_file():
            print("Q15 source inventory requires the full Git source trees")
        else:
            raise ValueError("missing Git source tree for Q15")
    args.work.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.work) as instance:
        work = Path(instance)
        vetted = []
        for kind, name in Q15.APPROVED:
            if kind == "platform":
                path = work / name
                path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / name, path)
                vetted.append(Path(name))

        consumer = Path("consumer.rs")
        (work / consumer).write_text('fn raw() { unsafe { core::arch::asm!("rdseed {reg}", reg = out(reg) _); } }')
        refused("unapproved raw entropy instruction", Q15.check_source, work, "platform", [*vetted, consumer])
        config = Path(".cargo/config.toml")
        (work / config).parent.mkdir()
        (work / config).write_text(
            '[build]\nrustflags = ["--cfg", \'getrandom_backend="custom"\']\n'
        )
        refused("unapproved getrandom backend selector", Q15.check_source,
                work, "platform", [*vetted, config])
        provider = work / "vendor/getrandom-rdrand/backends/rdrand.rs"
        provider.write_text(provider.read_text() + (work / consumer).read_text())
        refused("changed approved source", Q15.check_source, work, "platform", vetted)

        lock = work / "Cargo.lock"
        lock.write_text('[[package]]\nname = "getrandom"\nversion = "0.2.17"\n')
        expected = Q15.lock_rows(work, "platform", [lock.relative_to(work)])
        for version in ("0.2.18", "0.5.0"):
            lock.write_text(lock.read_text().replace('"0.2.17"', f'"{version}"'))
            changed = Q15.lock_rows(work, "platform", [lock.relative_to(work)])
            refused(f"\t{version}\t", Q15.compare_lock_rows, changed, expected)
            lock.write_text(lock.read_text().replace(f'"{version}"', '"0.2.17"'))
        lock.write_text(lock.read_text() + '[[package]]\nname="unrouted"\nversion="1.0.0"\ndependencies=["getrandom"]\n')
        refused("unrouted@1.0.0", Q15.compare_lock_rows,
                Q15.lock_rows(work, "platform", [lock.relative_to(work)]), expected)

        def artifact(name, code, marker=""):
            asm = work / "fixture.S"
            asm.write_text(f".text\n.global {name}\n.type {name}, @function\n{name}:\n{code}\n{marker}\n")
            out = work / "fixture.elf"
            subprocess.run(["cc", "-nostdlib", "-static", "-Wl,-e," + name, str(asm), "-o", str(out)], check=True)
            return out

        Q15.check_artifact("platform", artifact("__absd_random_fill", "rdrand %rax\nsetc %al\nret"))
        refused("unapproved rdrand", Q15.check_artifact, "platform", artifact("_start", "rdrand %rax\nret"))
        src, line = Q15.KERNEL_DRAW
        def inlined_kernel_draw(source, source_line):
            return artifact("_start", f'.file 1 "{source}"\n.loc 1 {source_line} 0\nrdrand %rax\nsetc %al\nret')

        Q15.check_artifact("kernel", inlined_kernel_draw(src, line))
        refused("unapproved rdrand", Q15.check_artifact, "kernel", inlined_kernel_draw(src, "1"))
        refused("unapproved rdrand", Q15.check_artifact, "kernel", artifact("_start", "rdrand %rax\nret"))
        refused("unapproved rdseed", Q15.check_artifact, "platform", artifact("__absd_random_fill", "rdseed %rax\nret"))
        refused("test entropy marker", Q15.check_artifact, "platform",
                artifact("_start", "ret", '.section .rodata\n.asciz "Q15_FORCED_ENTROPY"'))
        refused("expected x86-64 ELF", Q15.check_artifact, "platform", lock)
        refused("No such file", Q15.check_artifact, "platform", work / "missing.elf")


if __name__ == "__main__":
    main()
