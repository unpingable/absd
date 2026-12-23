"""Start the FSD inspection entry on a host disk with private stdin/stdout."""
import base64
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
HOST = "x86_64-unknown-linux-gnu"


def main():
    server = (ROOT / "ssh/src/fsd_server.rs").read_text()
    # Entry through the first competing startup mode. Falling through even
    # as far as --check-local is a failure on this grant.
    start = server.index("fn main() {")
    end = server.index('    if std::env::args().any(|arg| arg == "--check-local")', start)
    entry = 'fn repair_profile(_: bool) -> ! { panic!("unexpected profile rescue") }\n' + server[start:end] + "    std::process::exit(2);\n}\n"
    reader = (ROOT / "ssh/src/readonly.rs").read_text().replace(
        '#[cfg(target_os = "absd")]\npub fn run()', 'pub fn run()'
    )
    with tempfile.TemporaryDirectory(prefix="fsd-inspection-") as tmp:
        work = Path(tmp)
        manifest = """[package]
name = "inspection"
version = "0.1.0"
edition = "2024"
[workspace]
[features]
no-ssh = []
[dependencies]
zeroize = "1.9"
sha2 = "0.11"
base64 = "0.22"
"""
        for name in ("fs", "fsd", "served-core"):
            path = ROOT / ("served-core" if name == "served-core" else "tree/" + name)
            manifest += f'absd-{name} = {{ path = {json.dumps(str(path))} }}\n'
        (work / "Cargo.toml").write_text(manifest)
        shutil.copyfile(ROOT / "served-core/Cargo.lock", work / "Cargo.lock")
        src = work / "src"
        src.mkdir()
        (src / "readonly.rs").write_text(reader)
        shutil.copyfile(ROOT / "ssh/src/local_auth.rs", src / "local_auth.rs")
        fixture = (ROOT / "tests/fixtures/fsd_readonly.rs.in").read_text()
        common = json.dumps(str(ROOT / "fsd/tests/common/mod.rs"))
        (src / "main.rs").write_text(fixture.replace("@COMMON@", common) + "\n" + entry)
        # The text operator record from the native installer.
        password = b"inspection fixture"
        salt = bytes(16)
        key = hashlib.pbkdf2_hmac("sha256", password, salt, 600_000)
        (src / "login").write_bytes(b"ABSD-LOCAL-2 operator " + base64.b64encode(salt + key) + b"\n")
        changed = b"replacement fixture"
        new_salt = bytes(range(16))
        (src / "changed").write_bytes(
            new_salt + hashlib.pbkdf2_hmac("sha256", changed, new_salt, 600_000)
        )
        subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--release", "--target", HOST,
                        "--manifest-path", work / "Cargo.toml", "--target-dir", work / "target"],
                       check=True)
        binary = work / "target" / HOST / "release/inspection"
        ordinary = subprocess.run([binary], input=b"", stdout=subprocess.PIPE, timeout=15)
        if ordinary.returncode != 2 or ordinary.stdout:
            raise SystemExit("ordinary startup entered inspection")
        prompt = b"Operator password (hidden)> "
        for label, extra, wrong, right in [
            ("installer", [], b"bad", password),
            ("password changed", ["--fixture-changed"], password, changed),
        ]:
            run = subprocess.run([binary, "--local-read-only", *extra],
                                 input=wrong + b"\n" + right + b"\nshutdown\n",
                                 stdout=subprocess.PIPE, timeout=15)
            if (run.returncode != 94 or not run.stdout.startswith(
                    prompt + b"\nLogin refused. Retry in 2s.\n" + prompt + b"\nRead-only inspection.")
                    or b"read-only> " not in run.stdout or wrong in run.stdout or right in run.stdout):
                raise SystemExit(f"{label}: read-only login failed (status {run.returncode})")
            print(f"FSD --local-read-only ({label}): hidden login, retry, inspection, shutdown OK")


if __name__ == "__main__":
    main()
