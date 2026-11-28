#!/usr/bin/env python3
"""Exercise the pinned getrandom backend and actual std adapter with test-only CPU inputs."""
import argparse
import hashlib
import json
import os
import re
from pathlib import Path
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE_SHA = "300e883d756b2e4ec94e02791f39b04b522276138852cfc41d9fb7e904106099"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--archive", type=Path, required=True)
    args = parser.parse_args()
    assert hashlib.sha256(args.archive.read_bytes()).hexdigest() == ARCHIVE_SHA
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    with tarfile.open(args.archive) as archive:
        for member in archive:
            path = Path(member.name)
            assert path.parts[0] == "getrandom-0.4.3" and ".." not in path.parts
            if member.isfile():
                destination = work / path
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(archive.extractfile(member).read())
            else:
                assert member.isdir()
    upstream = work / "getrandom-0.4.3/src/backends/rdrand.rs"
    original = upstream.read_text()
    # Check all production backend source against the pinned archive. Only
    # module placement and expansion of cfg_if into cfg attributes may differ.
    expected = original.replace("use crate::{Error, util::slice_as_uninit};", "use super::{Error, util::slice_as_uninit};").replace("crate::util::truncate", "super::util::truncate")
    a = expected.index("cfg_if! {")
    b = expected.index("\n// Recommendation", a)
    arch = ""
    for target, bits in (("x86_64", 64), ("x86", 32)):
        for item in (f"use core::arch::{target} as arch;", f"use arch::_rdrand{bits}_step as rdrand_step;", f"type Word = u{bits};"):
            arch += f'#[cfg(target_arch = "{target}")]\n{item}\n'
    expected = expected[:a] + arch + expected[b:]
    vendored = ROOT / "vendor/getrandom-rdrand"
    assert (vendored / "backends/rdrand.rs").read_text() == expected
    lazy = (vendored / "utils/lazy_bool.rs").read_bytes()
    assert lazy == (upstream.parent.parent / "utils/lazy_bool.rs").read_bytes()
    for name in ("LICENSE-APACHE", "LICENSE-MIT"):
        assert (vendored / name).read_bytes() == (work / "getrandom-0.4.3" / name).read_bytes()
    backend = work / "backends/rdrand.rs"
    backend.parent.mkdir(exist_ok=True)
    backend.write_text(expected.replace("use core::arch::x86_64 as arch;", "use crate::test_arch as arch;"))
    (work / "utils").mkdir(exist_ok=True)
    (work / "utils/lazy_bool.rs").write_bytes(lazy)
    (work / "test_arch.rs").write_bytes((ROOT / "tests/fixtures/rdrand_arch.rs").read_bytes())
    patch = (ROOT / "patches/rust-1.95.0-absd-std.patch").read_text()
    marker = "+++ b/library/std/src/sys/random/absd.rs\n"
    if marker in patch:
        section = patch.split(marker, 1)[1].split("\ndiff --git ", 1)[0]
        pal = "\n".join(line[1:] for line in section.splitlines() if line.startswith("+"))
    else:
        sysroot = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
        pal = (Path(sysroot) / "lib/rustlib/src/rust/library/std/src/sys/random/unsupported.rs").read_text()
    (work / "pal.rs").write_text(pal)
    bridge = (ROOT / "runtime/src/random.rs").read_text()
    upstream_util = (upstream.parent.parent / "util.rs").read_text()
    for name in ("slice_as_uninit", "truncate"):
        def function(source, closing_indent):
            start = source.index("fn " + name + "(") if name == "truncate" else source.index("fn " + name + "<")
            end = source.index("\n" + closing_indent + "}", start)
            return re.sub(r"\s+", " ", source[start:end]).strip()
        assert function(bridge, "    ") == function(upstream_util, ""), name
    print("production backend/archive source correspondence PASS", flush=True)
    bridge = bridge.replace('../../vendor/getrandom-rdrand/backends/rdrand.rs', 'backends/rdrand.rs')
    (work / "runtime_random.rs").write_text(bridge)
    runtime_module = 'mod runtime_random; mod test_arch;'
    (work / "main.rs").write_text((ROOT / "tests/fixtures/std_random_driver.rs").read_text().replace("/* RUNTIME_MODULE */", runtime_module))
    env = dict(os.environ)
    def build():
        subprocess.run(["rustc", "+1.95.0", "--edition=2024", "main.rs", "-o", "controls"], cwd=work, env=env, check=True)
    build()
    exe = work / "controls"
    results = []
    for consumer in ("backend", "adapter"):
        for mode, length in [(0, 1), (0, 17), (1, 8), (2, 17), (3, 8), (4, 17), (5, 17), (1, 0)]:
            result = subprocess.run([str(exe), str(mode), str(length), consumer], capture_output=True, text=True, timeout=10)
            abort = consumer == "adapter" and mode in (1, 3, 4) and length != 0
            good = (result.returncode == 101 and "ABSD std random:" in result.stderr and "ADAPTER RETURNED" not in result.stdout) if abort else result.returncode == 0
            if abort:
                reason = "unavailable or initialization self-test failed" if mode == 1 else "output retries exhausted"
                good = good and reason in result.stderr
            results.append(dict(consumer=consumer, mode=mode, length=length, status=result.returncode, stderr=result.stderr, passed=good))
            print(consumer, mode, length, "PASS" if good else "FAIL", flush=True)
    (work / "RESULTS.json").write_text(json.dumps(results, indent=2) + "\n")
    if not all(row["passed"] for row in results):
        raise SystemExit("random controls failed")
    # Deliberately broken upstream return handling must be detected by partial-fill test.
    code = backend.read_text()
    needle = "unsafe { rdrand_exact(dest) }.ok_or(Error::FAILED_RDRAND)"
    assert code.count(needle) == 1
    backend.write_text(code.replace(needle, "{ let _ = unsafe { rdrand_exact(dest) }; Ok(()) }"))
    try:
        build()
        result = subprocess.run([str(exe), "4", "17", "backend"], capture_output=True, text=True, timeout=10)
        assert result.returncode != 0 and "partial fill falsely reported success" in result.stderr
        print("broken partial-fill success control DETECTED", flush=True)
    finally:
        backend.write_text(code)
        build()


if __name__ == "__main__":
    main()
