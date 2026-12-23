#!/usr/bin/env python3
"""Exercise the version-owned custom backends together in one host executable."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shlex
import subprocess

ROOT = Path(__file__).resolve().parents[1]
ADAPTER_SPEC = importlib.util.spec_from_file_location(
    "rustc_getrandom", ROOT / "scripts/rustc-getrandom.py"
)
ADAPTER = importlib.util.module_from_spec(ADAPTER_SPEC)
ADAPTER_SPEC.loader.exec_module(ADAPTER)

DRIVER = r"""
use std::mem::MaybeUninit;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};

static FAIL: AtomicBool = AtomicBool::new(false);
static CALLS: AtomicUsize = AtomicUsize::new(0);
static AMBIENT: AtomicUsize = AtomicUsize::new(0);

#[unsafe(no_mangle)]
unsafe extern "C" fn __absd_random_fill(out: *mut u8, n: usize) -> i32 {
    CALLS.fetch_add(1, Relaxed);
    if FAIL.load(Relaxed) {
        if n > 0 {
            unsafe { out.write(1) };
        }
        return 10;
    }
    unsafe { out.write_bytes(1, n) };
    0
}

#[unsafe(no_mangle)]
unsafe extern "Rust" fn __getrandom_v03_custom(
    _: *mut u8, _: usize,
) -> Result<(), gr04::Error> {
    AMBIENT.fetch_add(1, Relaxed);
    Err(gr04::Error::UNSUPPORTED)
}

fn main() {
    let mut dest = [MaybeUninit::uninit(); 17];
    assert_eq!(gr02::getrandom_uninit(&mut dest).unwrap(), &[1; 17]);
    assert_eq!(gr03::fill_uninit(&mut dest).unwrap(), &[1; 17]);
    let guard = std::env::args().any(|arg| arg == "guard");
    if guard {
        assert_eq!(gr04::fill_uninit(&mut dest), Err(gr04::Error::UNSUPPORTED));
    } else {
        assert_eq!(gr04::fill_uninit(&mut dest).unwrap(), &[1; 17]);
        assert_eq!(gr04::u64().unwrap(), u64::from_ne_bytes([1; 8]));
    }

    FAIL.store(true, Relaxed);
    assert_eq!(gr02::getrandom_uninit(&mut dest).unwrap_err().code().get(), gr02::Error::CUSTOM_START);
    assert_eq!(gr03::fill_uninit(&mut dest), Err(gr03::Error::new_custom(0)));
    if guard {
        assert_eq!(gr04::fill_uninit(&mut dest), Err(gr04::Error::UNSUPPORTED));
        assert_eq!(AMBIENT.load(Relaxed), 2);
        assert_eq!(CALLS.load(Relaxed), 4);
    } else {
        assert_eq!(gr04::fill_uninit(&mut dest), Err(gr04::Error::new_custom(0)));
        assert_eq!(gr04::u32(), Err(gr04::Error::new_custom(0)));
        assert_eq!(AMBIENT.load(Relaxed), 0);
        assert_eq!(CALLS.load(Relaxed), 8);
    }
    assert!(gr02::getrandom(&mut []).is_ok());
    assert!(gr03::fill(&mut []).is_ok());
    assert!(gr04::fill(&mut []).is_ok());
    assert_eq!(CALLS.load(Relaxed), if guard { 4 } else { 8 });
    println!("GETRANDOM ALL FAMILIES PASS guard={guard}");
}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--primary-only", action="store_true")
    parser.add_argument("--mutant", action="store_true")
    args = parser.parse_args()
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    adapter = Path(ADAPTER.__file__)
    if args.mutant:
        original = 'let status = unsafe {{ __absd_random_fill(dest.as_mut_ptr().cast(), dest.len()) }};'
        source = adapter.read_text()
        assert source.count(original) == 1
        adapter = work / "unrouted.py"
        adapter.write_text(source.replace(original, "dest.fill(MaybeUninit::new(1)); let status = 0;"))
    wrapper = work / "rustc-host-wrapper.sh"
    wrapper.write_text(f"""#!/bin/sh
case " $* " in
    *" --crate-name getrandom "*)
        case "${{ABSD_TEST_GUARD:-}}:$CARGO_PKG_VERSION" in
            1:0.4.3) set -- "$@" --cfg 'getrandom_backend="custom"' ;;
        esac
        export ABSD_LINK_DRIVER={shlex.quote(str(ROOT / "scripts/base_link.py"))}
        export ABSD_LINK_NATIVE={shlex.quote(str(work / "native"))}
        export RUSTC_BOOTSTRAP=1
        exec python3 -I {shlex.quote(str(adapter))} "$@" \\
            --cfg 'target_os="absd"' -Aexplicit_builtin_cfgs_in_flags
        ;;
esac
exec "$@"
""")
    wrapper.chmod(0o755)
    versions = [
        ("0.2.17", "0.3.4", "0.4.3", False),
        ("0.2.16", "0.3.3", "0.4.2", False),
        ("0.2.10", "0.3.4", "0.4.3", True),
    ]
    # Every admitted selector must appear in the full host link matrix.
    assert {version for trio in versions for version in trio[:3]} == ADAPTER.SELECTORS.keys()
    if args.primary_only or args.mutant:
        versions = versions[:1]
    for v02, v03, v04, guard in versions:
        project = work / f"routes-{v02}-{v03}-{v04}"
        (project / "src").mkdir(parents=True, exist_ok=True)
        (project / "src/main.rs").write_text(DRIVER)
        manifest = '[package]\nname = "getrandom-routes"\nversion = "0.0.0"\nedition = "2024"\n[dependencies]\n'
        for alias, version in zip(("gr02", "gr03", "gr04"), (v02, v03, v04)):
            manifest += f'{alias} = {{ package = "getrandom", version = "={version}" }}\n'
        # Receipt scratch can be inside the platform's unrelated Cargo workspace.
        (project / "Cargo.toml").write_text(manifest + "\n[workspace]\n")
        env = dict(os.environ, RUSTC_WRAPPER=str(wrapper), CARGO_TARGET_DIR=str(project / "target"),
                   ABSD_TEST_GUARD=str(int(guard)))
        command = ["cargo", "+1.95.0", "run", "--offline", "--jobs", "3",
                   "--target", "x86_64-unknown-linux-gnu"]
        if guard:
            command += ["--", "guard"]
        print(v02, v03, v04, flush=True)
        if args.mutant:
            run = subprocess.run(command, cwd=project, env=env, capture_output=True, text=True)
            assert run.returncode == 101 and "called `Result::unwrap_err()` on an `Ok` value" in run.stderr, run
            assert "GETRANDOM ALL FAMILIES PASS" not in run.stdout, run
            print("unrouted getrandom control DETECTED")
        else:
            subprocess.run(command, cwd=project, env=env, check=True)
            # The guarded QUIC crate also needs a recorder, but no overlay.
            deps = project / "target/x86_64-unknown-linux-gnu/debug/deps"
            seen = set()
            for rlib in deps.glob("libgetrandom-*.rlib"):
                record = json.loads(rlib.with_suffix(".link-crate.json").read_bytes())
                assert record["sha256"] == hashlib.sha256(rlib.read_bytes()).hexdigest()
                package = Path(record["manifest"]).parent
                version = package.name.removeprefix("getrandom-")
                seen.add(version)
                bridges = [Path(p) for p in record["sources"] if Path(p).name == "absd_entropy.rs"]
                if guard and version == v04:
                    assert not bridges
                    continue
                bridge, = bridges
                assert record["sources"][str(bridge)] == hashlib.sha256(bridge.read_bytes()).hexdigest()
                overlay = bridge.parent.parent
                ADAPTER.verify_overlay(package, version, overlay)
                # A stale non-selector file must not acquire the registry's identity.
                other = overlay / "src/error.rs"
                original = other.read_bytes()
                try:
                    other.write_bytes(original + b"// changed")
                    try:
                        ADAPTER.verify_overlay(package, version, overlay)
                    except ValueError as error:
                        assert "edited ABSD getrandom overlay" in str(error)
                    else:
                        raise AssertionError("accepted an edited getrandom source")
                finally:
                    other.write_bytes(original)
            assert seen == {v02, v03, v04}, seen
            print("getrandom compiler records PASS", sorted(seen))


if __name__ == "__main__":
    main()
