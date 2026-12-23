#!/usr/bin/env python3
"""Exercise SQLite PRNG seeding and reset through the native callbacks."""
import argparse
import hashlib
from pathlib import Path
import re
import resource
import signal
import subprocess

ROOT = Path(__file__).resolve().parents[1]
AMALGAMATIONS = {
    "0.30.1": "c01235302fe80da901fb70c7622c39147e29d9f29b7f6eb746b23517f320c90d",
    "0.34.0": "a891421dc9eb944bfa696458fa55e2676d6187378632563126b0d98c34c7ad07",
    "3.54.0": "2da161e310ef0aba3465f22a4d12b8a43723236f0942fa76e8aac523c3317243",
}

DRIVER = r"""
#include <stdlib.h>
#include "sqlite3.h"

static int mode;
int32_t __absd_random_fill(unsigned char *out, size_t n) {
    if (mode == 'f') return -1;
    if (mode == 'p') {
        if (n) out[0] = 42;
        return -1;
    }
    for (size_t i = 0; i < n; i++) out[i] = i + 1;
    return 0;
}
int sqlite_entropy_stub(void *out, int n) {
    return __absd_random_fill(out, n) == 0 ? 0 : -1;
}
#ifndef TEST_UNIX_VFS
extern int x_randomness(sqlite3_vfs *, int, char *);
#endif

int main(int argc, char **argv) {
    if (argc != 2) return 20;
    unsigned char bytes[16];
    if (sqlite3_initialize() != SQLITE_OK) return 21;
#ifndef TEST_UNIX_VFS
    sqlite3_vfs *vfs = sqlite3_vfs_find(0);
    if (!vfs) return 22;
    vfs->xRandomness = x_randomness;
#endif
    if (argv[1][0] == 'r') {
        sqlite3_randomness(sizeof(bytes), bytes);
        puts("FIRST SEED RETURNED");
        sqlite3_randomness(0, 0);
    }
    mode = argv[1][1];
    puts("CALLING PRNG");
    fflush(stdout);
    sqlite3_randomness(sizeof(bytes), bytes);
    puts("PRNG RETURNED");
    return 0;
}
"""


def verify(exe):
    for mode in ("is", "rs", "if", "ip", "rf", "rp"):
        run = subprocess.run([exe, mode], capture_output=True, text=True, timeout=5)
        expected = "FIRST SEED RETURNED\n" if mode.startswith("r") else ""
        expected += "CALLING PRNG\n"
        if mode.endswith("s"):
            assert run.returncode == 0 and run.stdout == expected + "PRNG RETURNED\n", run
        else:
            assert run.returncode == -signal.SIGABRT and run.stdout == expected, run
        print(exe.name, mode, "PASS", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--registry", type=Path, required=True)
    parser.add_argument("--c-amalgamation", type=Path)
    parser.add_argument("--bundled-version", choices=("0.30.1", "0.34.0"), action="append")
    args = parser.parse_args()
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    args.work.mkdir(parents=True, exist_ok=True)
    work = args.work.resolve()
    vfs = (ROOT / "sqlite/src/vfs.rs").read_text()
    match = re.search(r'unsafe extern "C" fn x_randomness\(.*?\n}', vfs, re.S)
    assert match, "missing actual SQLite xRandomness callback"
    callback = match[0].replace('unsafe extern "C" fn', '#[unsafe(no_mangle)]\npub unsafe extern "C" fn', 1)
    driver = work / "driver.c"
    driver.write_text("#include <stdint.h>\n#include <stdio.h>\n" + DRIVER)
    rust = work / "callback.rs"
    rust.write_text(
        'use std::ffi::{c_char, c_int};\n'
        'mod ffi { #[repr(C)] pub struct sqlite3_vfs { _opaque: [u8; 0] } }\n'
        'mod absd_runtime { unsafe extern "C" { pub fn __absd_random_fill(out: *mut u8, n: usize) -> i32; } }\n'
        + callback + "\n"
    )
    lib = work / "libcallback.a"
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", "--crate-type=staticlib", str(rust), "-o", str(lib)], check=True)

    def compile_sqlite(src, version, *args, rust_link=False):
        exe = work / version
        flags = ["-O0", "-D_GNU_SOURCE", "-DSQLITE_THREADSAFE=0", "-DSQLITE_OMIT_LOAD_EXTENSION"]
        subprocess.run(["cc", *flags, *args, "-I", str(src.parent), str(src), str(driver),
                        *([str(lib)] if rust_link else []), "-lm", "-lpthread", "-ldl", "-o", str(exe)], check=True)
        verify(exe)

    for version in args.bundled_version or ("0.30.1", "0.34.0"):
        src = args.registry / f"libsqlite3-sys-{version}/sqlite3/sqlite3.c"
        assert hashlib.sha256(src.read_bytes()).hexdigest() == AMALGAMATIONS[version], src
        compile_sqlite(src, version, rust_link=True)
    if args.c_amalgamation is None:
        return
    assert hashlib.sha256(args.c_amalgamation.read_bytes()).hexdigest() == AMALGAMATIONS["3.54.0"]
    adapted = work / "sqlite3.c"
    subprocess.run(["patch", "--batch", "--fuzz=0", "-o", str(adapted), str(args.c_amalgamation)],
                   input=(ROOT / "patches/sqlite-3.54.0-clock.patch").read_bytes(), check=True)
    # The ABSD compile selects the same callback without changing the test OS.
    (work / "sqlite3.h").write_bytes(args.c_amalgamation.with_name("sqlite3.h").read_bytes())
    compile_sqlite(adapted, "3.54.0", "-DTEST_UNIX_VFS",
                   "-Dgetentropy=sqlite_entropy_stub")


if __name__ == "__main__":
    main()
