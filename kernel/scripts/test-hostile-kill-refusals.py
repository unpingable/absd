#!/usr/bin/env python3
"""Compile the actual probe predicate against the actual ABI mode decoder."""
from pathlib import Path
import re
import subprocess
import sys

root = Path(__file__).resolve().parents[1]
out = Path(sys.argv[1]); out.mkdir(parents=True, exist_ok=True)
text = (root / "user/src/test_init/hostile_probe.rs").read_text()
start = text.find("fn kill_argument_refusals()")
if start >= 0:
    opening = text.index("{", start); depth = 1; end = opening + 1
    while depth:
        depth += (text[end] == "{") - (text[end] == "}"); end += 1
    predicate = text[start:end]
else:
    # Legacy battery has this one stale expectation inline. Exercise that
    # real predicate on RED rather than inventing a separate expected value.
    check = re.search(r"if unsafe \{ syscall3\(SYS_KILL,.*?\n    \}", text, re.S).group()
    predicate = "fn kill_argument_refusals() -> bool {" + check.replace("return 92", "return false") + " true }"
fixture = r'''#[allow(dead_code)]
#[path = "ABI_PATH"] mod abi;
#[allow(unused_imports)]
use abi::{SYS_KILL, ERROR_BAD_HANDLE, ERROR_INVALID};
static mut CALLS: usize = 0;
static mut HANDLES: usize = 0;
unsafe fn syscall3(number:u64, handle:u64, mode:u64, reserved:u64) -> i64 {
    assert_eq!(number, SYS_KILL); assert_eq!(handle, u64::MAX);
    unsafe { CALLS += 1; }
    match abi::KillMode::decode(mode, reserved) {
        Err(code) => code,
        Ok(_) => { unsafe { HANDLES += 1; } ERROR_BAD_HANDLE }
    }
}
PREDICATE
fn main() {
    assert!(kill_argument_refusals());
    assert_eq!(unsafe {CALLS},4);
    assert_eq!(unsafe {HANDLES},1);
}
'''.replace("ABI_PATH", str(root / "abi/src/syscall.rs"))
def run(name, body):
    source = out / (name + ".rs"); binary = out / name
    source.write_text(fixture.replace("PREDICATE", body))
    subprocess.run(["rustc", "--edition=2024", "-D", "warnings", str(source), "-o", str(binary)], check=True)
    return subprocess.run([str(binary)], capture_output=True, text=True)
good = run("actual", predicate)
assert good.returncode == 0, good.stderr
bad = run("stale-expectation", predicate.replace("!= ERROR_INVALID", "!= ERROR_BAD_HANDLE"))
assert bad.returncode != 0, "stale refusal expectation was accepted"
print("HOSTILE KILL: actual predicate PASS; stale expectation rejected; handle coverage retained")
