#!/usr/bin/env python3
"""Select the ABSD custom backend inside each source-pinned getrandom crate."""
import hashlib
import os
from pathlib import Path
import shutil
import sys
import tempfile

# SHA-256 of the upstream source file containing the platform dispatch.
# 0.4.1 is present only in the standalone tempfile host lock.
SELECTORS = {
    "0.2.10": "be7d74e035960cbea4b3a73afad8dec80449a50bf9d53895321e1ef04d064b45",
    "0.2.16": "c324eb53fd84375513c89d4beb1b01c85394fbcd2fa8f85b8d480e3e33a947b2",
    "0.2.17": "50dbe3913bc42b354bfedd773b54540d569215cc4615140f549fd6be7266f24d",
    "0.3.3": "1c43868fdb6b1bfd0f6b6ac1e4f8195ad0045fa472e366821be2249ef5aa6da6",
    "0.3.4": "61f8d982cd502f3229f49bef2f9b40e181c7c16fb41d029aa2e77f32b10c10a6",
    "0.4.2": "b918d1ccebc13d484129b05638346f5f3de489b357f12aca92f6070b94d0f1e7",
    "0.4.3": "4eeedf166b675594c32254a2ee99bf93ff8bc4e7f37f5bdfc33fb56e666fc17d",
}


def adapted(source, version, quic_guard):
    """Return the selector path, selector bytes and version-owned adapter."""
    if version not in SELECTORS:
        raise ValueError(f"unclassified ABSD getrandom {version}")
    old_api = version.startswith("0.2.")
    selector = Path("src/lib.rs" if old_api else "src/backends.rs")
    original = (source / selector).read_bytes()
    if hashlib.sha256(original).hexdigest() != SELECTORS[version]:
        raise ValueError(f"getrandom {version} selector differs from its pinned source")

    if old_api:
        anchor = 'if #[cfg(any(target_os = "haiku", target_os = "redox", target_os = "nto", target_os = "aix"))] {'
        module = '#[path = "absd_entropy.rs"] mod imp;'
        function = "getrandom_inner"
        error = "Error::from(core::num::NonZeroU32::new(Error::CUSTOM_START).unwrap())"
        visibility = "pub(super)"
    else:
        anchor = 'if #[cfg(getrandom_backend = "custom")] {'
        module = '#[path = "absd_entropy.rs"] mod absd_entropy;\n        pub use absd_entropy::*;'
        function = "fill_inner"
        error = "Error::new_custom(0)"
        visibility = "pub"

    # Only the admitted QUIC 0.4 crate uses the upstream ambient refusal hook.
    if quic_guard and version == "0.4.3":
        return selector, original, None

    if original.count(anchor.encode()) != 1:
        raise ValueError(f"getrandom {version} has no unique platform selector")
    selection = f'if #[cfg(target_os = "absd")] {{\n        {module}\n    }} else {anchor}'
    integer_helpers = "pub use crate::util::{inner_u32, inner_u64};" if not old_api else ""
    bridge = f"""// ABSD's custom backend converts the status using this crate's own Error type.
use core::mem::MaybeUninit;
use crate::Error;
{integer_helpers}

unsafe extern "C" {{
    fn __absd_random_fill(bytes: *mut u8, length: usize) -> i32;
}}

{visibility} fn {function}(dest: &mut [MaybeUninit<u8>]) -> Result<(), Error> {{
    // SAFETY: dest grants exclusive access to writable, possibly uninitialized storage.
    let status = unsafe {{ __absd_random_fill(dest.as_mut_ptr().cast(), dest.len()) }};
    if status == 0 {{
        Ok(())
    }} else {{
        Err({error})
    }}
}}
"""
    return selector, original.replace(anchor.encode(), selection.encode()), bridge


def overlay_name(source, version, selection, bridge):
    recipe = hashlib.sha256(os.fsencode(source) + selection + bridge.encode()).hexdigest()
    return f"{version}-{recipe}"


def verify_overlay(source, version, target):
    """Reconstruct the approved edit and check the entire compiler input tree."""
    selector, selection, bridge = adapted(source, version, False)
    if (target.parent.name != ".absd-getrandom" or
            target.name != overlay_name(source, version, selection, bridge)):
        raise ValueError("wrong ABSD getrandom overlay identity")
    expected = {selector: selection, selector.with_name("absd_entropy.rs"): bridge.encode()}
    for original in source.rglob("*"):
        if original.is_file() and original.relative_to(source) not in expected:
            expected[original.relative_to(source)] = original.read_bytes()
    for path in target.rglob("*"):
        if path.is_symlink() or (not path.is_dir() and
                expected.pop(path.relative_to(target), None) != path.read_bytes()):
            raise ValueError(f"edited ABSD getrandom overlay: {path}")
    if expected:
        raise ValueError(f"incomplete ABSD getrandom overlay: {next(iter(expected))}")


def compile_crate(compiler, args):
    if os.environ.get("ABSD_LINK_NATIVE"):
        driver = os.environ["ABSD_LINK_DRIVER"]
        os.execv(driver, [driver, "rustc", compiler, *args])
    os.execv(compiler, [compiler, *args])


def main():
    compiler, *args = sys.argv[1:]
    version = os.environ["CARGO_PKG_VERSION"]
    if os.environ["CARGO_PKG_NAME"] != "getrandom":
        raise ValueError("the ABSD getrandom adapter requires the registry package")
    source = Path(os.environ["CARGO_MANIFEST_DIR"]).resolve()
    source_args = [i for i, arg in enumerate(args) if arg.endswith("/src/lib.rs") and
                   Path(arg).resolve() == source / "src/lib.rs"]
    if len(source_args) != 1 or source.name != f"getrandom-{version}":
        raise ValueError("getrandom crate source does not match its package identity")
    backends = {a for a in args if a.startswith("getrandom_backend=")}
    if backends - {'getrandom_backend="custom"'}:
        raise ValueError(f"unexpected getrandom backend selector: {sorted(backends)}")
    guarded = bool(backends)
    selector, selection, bridge = adapted(source, version, guarded)
    if bridge is None:
        compile_crate(compiler, args)

    # Keep dep-info valid and avoid modifying the registry or shared sources.
    # Cargo serializes compilation for the output directory. Content-address
    # the overlay by the original source location and replacement bytes.
    overlays = Path(args[args.index("--out-dir") + 1]).resolve() / ".absd-getrandom"
    overlays.mkdir(exist_ok=True)
    target = overlays / overlay_name(source, version, selection, bridge)
    if not target.is_dir():
        with tempfile.TemporaryDirectory(dir=overlays) as directory:
            work = Path(directory) / "crate"
            shutil.copytree(source, work)
            (work / selector).write_bytes(selection)
            (work / selector.with_name("absd_entropy.rs")).write_text(bridge)
            work.rename(target)

    verify_overlay(source, version, target)
    original_arg = args[source_args[0]]
    args[source_args[0]] = str(target / "src/lib.rs")
    original_dir = str(Path(original_arg).parent.parent)
    remapped = original_dir
    for arg in args:
        if arg.startswith("--remap-path-prefix="):
            prefix, replacement = arg.removeprefix("--remap-path-prefix=").split("=", 1)
            if original_dir == prefix or original_dir.startswith(prefix + "/"):
                remapped = replacement + original_dir[len(prefix):]
    args.append(f"--remap-path-prefix={target}={remapped}")
    # 0.3/0.4 build scripts know the supported target_os list. The staged
    # target extends it without silencing other unexpected cfg diagnostics.
    args.extend(["--check-cfg", 'cfg(target_os, values("absd"))'])
    compile_crate(compiler, args)


if __name__ == "__main__":
    try:
        main()
    except (OSError, KeyError, ValueError) as error:
        sys.exit(f"rustc-getrandom: {error}")
