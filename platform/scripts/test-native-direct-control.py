#!/usr/bin/env python3
"""Exercise exact native direct-child methods through the real SSH protocol.

Only primitive pipe, clock and child-status operations are substituted. Native
source blocks are extracted without branch edits; the sole textual replacement
maps Instant::now() to the deterministic primitive clock. The actual OpenSSH
client talks only to an ephemeral loopback listener; no remote host or VM.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import stat
import sys
import datetime

ROOT = Path(__file__).resolve().parents[1]


def methods(text, names):
    result = []
    for name in names:
        match = re.search(r"^    fn " + name + r"\(", text, re.M)
        if match is None:
            raise ValueError(f"missing native method {name}")
        tail = text[match.start():]
        following = re.search(r"^    fn |^}\n", tail[1:], re.M)
        if following is None:
            raise ValueError(f"unterminated native method {name}")
        result.append(tail[:following.start() + 1])
    return "\n".join(result)


def prepare(work):
    source = ROOT / "served/src/absd.rs"
    native = source.read_text()
    trait = native.split("impl SessionChild for AbsdChild {", 1)[1].split("impl AbsdChild {", 1)[0]
    inherent = native.split("impl AbsdChild {", 1)[1].split("impl Drop for AbsdChild {", 1)[0]
    blocks = {
        "direct": native[native.index("struct DirectControl {"):native.index("/// How long a shell gets")],
        "control": native[native.index("struct Control {"):native.index("/// The file server slots")],
        "trait": methods(trait, ["read_stdout", "read_stderr", "write_stdin", "close_stdin", "try_wait", "final_wait", "terminate", "interrupt", "pump_control", "control_request", "control_reply", "foreground_provenance", "terminal_fifo_empty", "foreground_outstanding", "foreground_event"]),
        "inherent": methods(inherent, ["control_ended", "read_request"]),
        "read_pipe": native[native.index("fn read_pipe<P:"):native.index("impl SessionChild for AbsdChild {")],
    }
    fixture = (ROOT / "ssh/tests/fixtures/native_direct_control.rs").read_text()
    for label, block in blocks.items():
        fixture = fixture.replace("// EXTRACT_" + label.upper(), block.replace("Instant::now()", "clock_now()"))
    stage = work / "source"
    stage.mkdir(parents=True, exist_ok=True)
    ssh = stage / "ssh"
    (ssh / "src").mkdir(parents=True, exist_ok=True)
    tracked = subprocess.check_output(["git", "ls-files", "-z", "--", "ssh"], cwd=ROOT).split(b"\0")
    tracked_paths = [Path(os.fsdecode(entry)) for entry in tracked if entry]
    crate_inputs = {}
    for relative in tracked_paths:
        path = ROOT / relative
        destination = stage / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        if path.is_symlink():
            destination.symlink_to(os.readlink(path))
            crate_inputs[str(relative)] = {"symlink": os.readlink(path)}
        else:
            shutil.copyfile(path, destination)
            crate_inputs[str(relative)] = hashlib.sha256(path.read_bytes()).hexdigest()
    # Explicitly include this fixture even before its first commit; all other
    # crate inputs come from Git, including public enrollment vectors.
    fixture_source = ROOT / "ssh/tests/fixtures/native_direct_control.rs"
    fixture_destination = ssh / "tests/fixtures/native_direct_control.rs"
    fixture_destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(fixture_source, fixture_destination)
    # sshd's service-request tests include the shared svc golden frames (ssh/src/service_request.rs).
    golden = Path("tests/fixtures/service-control-v1.hex")
    (stage / golden).parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(ROOT / golden, stage / golden)
    crate_inputs[str(golden)] = hashlib.sha256((ROOT / golden).read_bytes()).hexdigest()
    links = {}
    for destination, target in [(ssh / "tree", ROOT / "ssh/tree"), *[(stage / name, ROOT / name) for name in ["sh", "served-core", "src", "tree", "runtime", "fs", "fsd", "broker", "release", "net", "vendor", "operator", "target"]]]:
        destination.symlink_to(target, target_is_directory=True)
        links[str(destination.relative_to(stage))] = {"target": str(target), "sha256_link_text": hashlib.sha256(os.fsencode(str(target))).hexdigest(), "resolved_target": str(target.resolve())}
    # Record each generated dependency alias as well as its containing tree.
    for link in sorted((ROOT / "ssh/tree").iterdir()):
        if link.is_symlink():
            text = os.readlink(link)
            links["ssh/tree/" + link.name] = {"target": text, "sha256_link_text": hashlib.sha256(os.fsencode(text)).hexdigest(), "resolved_target": str(link.resolve())}
    (ssh / "src/native_direct_control_fixture.rs").write_text(fixture)
    conn = ssh / "src/conn.rs"
    conn.write_text(conn.read_text() + '\n#[cfg(test)]\n#[path="native_direct_control_fixture.rs"]\nmod native_direct_control_fixture;\n')
    hashes = {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
              for p in [source, ROOT / "ssh/src/conn.rs", ROOT / "served-core/src/child_wait.rs", ROOT / "served-core/src/pipe_write.rs", ROOT / "served-core/src/pipe_read.rs", ROOT / "served-core/src/foreground.rs", ROOT / "ssh/tests/fixtures/native_direct_control.rs", ROOT / "scripts/check-all.sh", ROOT / "docs/FOREGROUND-KEYBOARD.md", Path(__file__).resolve()]}
    (work / "SOURCE.json").write_text(json.dumps({
        "source_revision": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
        "source_sha256": hashes,
        "tracked_ssh_crate_inputs_sha256": crate_inputs,
        "explicit_fixture": str(fixture_source.relative_to(ROOT)),
        "generated_dependency_links": links,
        "extracted_blocks_sha256": {k: hashlib.sha256(v.encode()).hexdigest() for k, v in blocks.items()},
        "generated_fixture_sha256": hashlib.sha256(fixture.encode()).hexdigest(),
        "substitutions": ["native Instant::now() -> clock_now(), std Instant type/cadence unchanged", "primitive pipe_info/read/write/close plus kernel child wait/kill/status", "session_exit: host ExitStatus has no fault facts, so exit_of(code, None)", "document and shell END paths are panic-only because no document/shell child is instantiated", "native AbsdChild storage facade keeps fields used by extracted consumers; no native branch rewritten", "actual /usr/bin/ssh loopback-only client, ephemeral127.0.0.1 port and canonical Connection; fixture key/pinned known_hosts, no remote SSH"],
    }, indent=2) + "\n")
    return ssh


def retire_identity(work, cargo_finished):
    """Retire only this fresh run's known key; ambiguity retains it and fails."""
    key = work / "identity/client"
    record = {"owner": "native direct-control host occurrence", "time": datetime.datetime.now(datetime.timezone.utc).isoformat(), "private_path": str(key), "agent_loaded": False, "destination": "ephemeral 127.0.0.1 fixture listeners only", "recovery_dependency": None}
    try:
        if key.exists() or key.is_symlink():
            info, directory = key.lstat(), key.parent.lstat()
            if not cargo_finished or not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600 or not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.getuid() or stat.S_IMODE(directory.st_mode) != 0o700:
                raise RuntimeError("key ownership or producer termination is ambiguous")
            record["public_fingerprint"] = subprocess.check_output(["/usr/bin/ssh-keygen", "-lf", str(key.with_suffix(".pub"))], text=True).strip()
            for process in Path("/proc").iterdir():
                if not process.name.isdigit():
                    continue
                try:
                    if process.stat().st_uid != os.getuid():
                        continue
                    if os.fsencode(str(key)) in (process / "cmdline").read_bytes().split(b"\0"):
                        raise RuntimeError(f"key still has process consumer {process.name}")
                    for fd in (process / "fd").iterdir():
                        try:
                            if os.readlink(fd) == str(key):
                                raise RuntimeError(f"key still has open descriptor in {process.name}")
                        except FileNotFoundError:
                            pass
                except (FileNotFoundError, ProcessLookupError, PermissionError):
                    continue
            key.unlink()
            fd = os.open(key.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            record["private_retired"] = not key.exists()
        else:
            record["private_not_created"] = True
        record["cleanup_ok"] = True
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        record["cleanup_ok"] = False
        record["error"] = str(error)
        print(f"native direct-control key retained: {error}; custody {key}", file=sys.stderr)
    (work / "KEY-RETIREMENT.json").write_text(json.dumps(record, indent=2) + "\n")
    return record["cleanup_ok"]



def native_tests_executed(output, selected, full_suite):
    if any("test " + name + " ..." not in output for name in selected):
        return False
    if re.search(r"^test conn::native_direct_control_fixture::\S+ \.\.\. ignored\b", output, re.M):
        return False
    if not full_suite:
        ignored = re.findall(r"^test result: ok\. \d+ passed; \d+ failed; (\d+) ignored;", output, re.M)
        if not ignored or any(int(count) for count in ignored):
            return False
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--prepare-only", action="store_true")
    parser.add_argument("--filter", default="native_direct_control_fixture")
    parser.add_argument("--target-dir", type=Path)
    parser.add_argument("--full-suite", action="store_true", help="run the full SSH workspace tests, including the native fixture")
    args = parser.parse_args()
    args.work = args.work.resolve()
    if args.work.exists():
        parser.error("--work must name a fresh output directory")
    if args.work == ROOT or ROOT in args.work.parents:
        parser.error("--work must be outside the platform configuration ancestry")
    args.work.mkdir(parents=True)
    ssh = prepare(args.work)
    if args.prepare_only:
        return
    target = (args.target_dir or Path(os.environ.get("CARGO_TARGET_DIR", args.work / "target"))).resolve()
    env = dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_INCREMENTAL="0", CARGO_BUILD_JOBS="1",
               ABSD_NATIVE_TEST_IDENTITY_DIR=str(args.work / "identity"), CARGO_PROFILE_RELEASE_LTO="false", CARGO_PROFILE_RELEASE_DEBUG="0", CARGO_PROFILE_RELEASE_OPT_LEVEL="1")
    command = ["cargo", "test", "--offline", "--locked", "--manifest-path", str(ssh / "Cargo.toml"), "--release", "--target", "x86_64-unknown-linux-gnu"]
    if not args.full_suite:
        command += ["--bin", "sshd", args.filter]
    command += ["--", "--test-threads=1", "--nocapture"]
    receipt = json.loads((args.work / "SOURCE.json").read_text())
    receipt["invocation"] = {"command": command, "cwd": str(args.work), "target_dir": str(target), "identity_dir": env["ABSD_NATIVE_TEST_IDENTITY_DIR"], "jobs": 1, "std_bootstrap": False}
    (args.work / "SOURCE.json").write_text(json.dumps(receipt, indent=2) + "\n")
    selected = ["conn::native_direct_control_fixture::" + name for name in re.findall(r"^#\[test\]\s+fn (\w+)", (ROOT / "ssh/tests/fixtures/native_direct_control.rs").read_text(), re.M)]
    if not args.full_suite:
        selected = [name for name in selected if args.filter in name]
    if not selected:
        parser.error("filter must select at least one native consumer test")
    cargo_finished = False
    cleanup_ok = False
    try:
        result = subprocess.run(command, cwd=args.work, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        cargo_finished = True
        print(result.stdout, end="", flush=True)
        status = result.returncode
        if status == 0 and not native_tests_executed(result.stdout, selected, args.full_suite):
            print("native consumer tests did not all execute", file=sys.stderr)
            status = 1
    finally:
        cleanup_ok = retire_identity(args.work, cargo_finished)
        print("NATIVE_DIRECT_SOURCE " + json.dumps({"source_json_sha256": hashlib.sha256((args.work / "SOURCE.json").read_bytes()).hexdigest(), "source_revision": receipt["source_revision"], "source_sha256": receipt["source_sha256"], "tracked_crate_inputs_sha256": hashlib.sha256(json.dumps(receipt["tracked_ssh_crate_inputs_sha256"], sort_keys=True).encode()).hexdigest(), "generated_fixture_sha256": receipt["generated_fixture_sha256"], "key_cleanup_ok": cleanup_ok, "key_custody": json.loads((args.work / "KEY-RETIREMENT.json").read_text())}, sort_keys=True), flush=True)
    raise SystemExit(status if cleanup_ok else 1)


if __name__ == "__main__":
    main()
