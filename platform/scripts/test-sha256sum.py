#!/usr/bin/env python3
"""Check the real command's manifest handling with a host digest adapter."""
import hashlib
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
STUB = r'''
extern crate self as absd_runtime;
extern crate self as sha2;
pub fn link_anchor() {}

pub trait Digest {
    fn new() -> Self;
    fn update(&mut self, data: &[u8]);
    fn finalize(self) -> Vec<u8>;
}

pub struct Sha256(Vec<u8>);
impl Digest for Sha256 {
    fn new() -> Self { Self(Vec::new()) }
    fn update(&mut self, data: &[u8]) { self.0.extend_from_slice(data); }
    fn finalize(self) -> Vec<u8> {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let mut command = Command::new("/usr/bin/sha256sum")
            .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        command.stdin.take().unwrap().write_all(&self.0).unwrap();
        let output = command.wait_with_output().unwrap();
        assert!(output.status.success());
        let hex = std::str::from_utf8(&output.stdout[..64]).unwrap();
        (0..32).map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap()).collect()
    }
}
'''

with tempfile.TemporaryDirectory(prefix="absd-sha256sum-host-") as temporary:
    work = Path(temporary)
    source = (ROOT / "src/bin/sha256sum.rs").read_text()
    source = "\n".join(line for line in source.splitlines()
                       if not line.startswith(("//!", "#![feature(restricted_std)]")))
    path = work / "main.rs"
    path.write_text(STUB + source.replace("use sha2::{Digest, Sha256};", ""))
    binary = work / "sha256sum"
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", str(path), "-o", str(binary)], check=True)
    (work / "-sample").write_bytes(b"sample\n")
    digest = hashlib.sha256(b"sample\n").hexdigest()

    def run(*args, data=b""):
        return subprocess.run([binary, *args], input=data, capture_output=True, cwd=work, timeout=10)

    result = run("--", "-sample")
    assert (result.returncode, result.stdout) == (0, f"{digest}  -sample\n".encode()), result
    for marker in (" ", "*"):
        result = run("-c", "-", data=f"{digest.upper()} {marker}-sample\r\n".encode())
        assert (result.returncode, result.stdout, result.stderr) == (0, b"-sample: OK\n", b""), result
    result = run("-c", "-", data=b"\n")
    assert result.returncode == 1 and b"no checksum entries" in result.stderr, result
    result = run("-c", "-", data=("g" * 64 + f"  -sample\n{digest}  -sample\n").encode())
    assert result.returncode == 1 and b"line 1" in result.stderr and result.stdout == b"-sample: OK\n", result
    result = run("-c", "-", data=f"{digest}  -\n".encode())
    assert result.returncode == 1 and b"standard input" in result.stderr, result
    (work / "-").write_bytes(b"sample\n")
    (work / "named-list").write_text(f"{digest}  -\n{digest}  ./-\n")
    result = run("-c", "named-list", data=b"sample\n")
    assert (result.returncode, result.stdout, result.stderr) == (
        0, b"-: OK\n./-: OK\n", b""), result
    (work / "empty-list").touch()
    assert run("-c", "empty-list").returncode == 1
print("sha256sum host manifest controls passed")
