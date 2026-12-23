#!/usr/bin/env python3
"""Actual sshd ^C resume for a session child without an input controller (#236).

A shell with no session-control channel (the Linux reference's /bin/sh) can
never send the pause/prompt acknowledgement that clears the terminal's
cancellation latch, so the connection resumes input itself. With --mutants,
each altered copy of ssh/src/conn.rs must be rejected by a named host test:
dropping the resume is the deaf terminal of #236 (5a2794a7), and widening it
would let a controlled shell resume without its own acknowledgement.
Not a mutant: dropping the branch's stdin.clear(). The discipline already
flushed the queue on ^C, and only a controller's mode 1 arms the paste
records whose padding could refill it, so the clear is defensive here.
"""
import argparse, hashlib, json, os, shutil, subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BRANCH = "} else if !input_controller && !tty.input_refused() {"
TESTS = "conn::proposed_typeahead_control_tests::"
MUTANTS = [
    ("deaf-after-cancel", BRANCH, "} else if false && !input_controller && !tty.input_refused() {",
     "uncontrolled_shell_cancel_resumes_without_a_missing_controller_ack"),
    ("resume-ignores-controller", BRANCH, "} else if !tty.input_refused() {",
     "controlled_shell_interrupt_failure_does_not_grant_local_resume"),
    ("controller-from-interrupt-result",
     "let input_controller = child.has_input_controller();",
     "let input_controller = false;",
     "controlled_shell_interrupt_failure_does_not_grant_local_resume"),
]
PRODUCTION = sorted({m[3] for m in MUTANTS} | {
    "controlled_shell_cancel_still_waits_for_its_real_pause_and_prompt_ack",
    "uncontrolled_shell_cancel_flushes_queued_lines_like_a_tty_and_keeps_listening",
    "uncontrolled_cancel_keeps_partial_tail_and_paste_refusal_fenced"})

p = argparse.ArgumentParser(description=__doc__)
p.add_argument("--work", type=Path, required=True)
p.add_argument("--mutants", action="store_true")
a = p.parse_args()
work = a.work.resolve()
shutil.rmtree(work / "src", ignore_errors=True)
work.mkdir(parents=True, exist_ok=True)

# A private copy of the ssh workspace; its tree/ links resolve to this
# repository's (staged) sources, so the checkout itself is never altered.
copy = work / "src/ssh"
shutil.copytree(ROOT / "ssh", copy, symlinks=True,
                ignore=shutil.ignore_patterns("target"))
for link in (copy / "tree").iterdir():
    if link.is_symlink():
        target = (ROOT / "ssh/tree" / os.readlink(link)).resolve()
        link.unlink()
        link.symlink_to(target)
tree_target = copy / "tree/target"
if tree_target.exists():
    shutil.rmtree(tree_target)
tree_target.mkdir()
(tree_target / "absd-utils-source").symlink_to((ROOT / "target/absd-utils-source").resolve())
# Every other top-level input (sh, vendor, staged target/...) is this
# repository's own, linked read-only by path.
for entry in ROOT.iterdir():
    if entry.name not in ("ssh", ".git"):
        (work / "src" / entry.name).symlink_to(entry.resolve())

conn = copy / "src/conn.rs"
production = conn.read_text()
(work / "SOURCE.json").write_text(json.dumps({
    "scope": __doc__.splitlines()[0],
    "revision": subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True).strip(),
    "sources": {str(f.relative_to(ROOT)): hashlib.sha256(f.read_bytes()).hexdigest()
                for f in [ROOT / "ssh/src/conn.rs", Path(__file__).resolve()]},
}, indent=2) + "\n")

env = {k: v for k, v in os.environ.items() if k != "RUSTFLAGS"}
variants = [None] + (MUTANTS if a.mutants else [])
for variant in variants:
    name = variant[0] if variant else "production"
    code = production
    if variant:
        assert code.count(variant[1]) == 1, name
        code = code.replace(variant[1], variant[2], 1)
    conn.write_text(code)
    # 51ef7ac3e packages sshd. The library uses frontend/conn.rs
    # (44cf2e91d), so it never sees the edits to src/conn.rs above.
    command = ["cargo", "+1.95.0", "test", "--offline", "--locked", "--release",
               "--target", "x86_64-unknown-linux-gnu", "--target-dir", str(work / "target" / name),
               "--bin", "sshd", "--", "--exact", "--test-threads=1"]
    command += [TESTS + variant[3]] if variant else [TESTS + t for t in PRODUCTION]
    run = subprocess.run(command, cwd=copy, env=env, capture_output=True, text=True, timeout=1800)
    (work / (name + ".log")).write_text(run.stdout + run.stderr)
    output = run.stdout + run.stderr
    if variant:
        if run.returncode != 101 or "panicked at" not in output or "1 failed" not in output:
            raise SystemExit(name + " was not assertion-rejected")
        print("RED " + name + ": " + variant[3], flush=True)
    else:
        if run.returncode or f"{len(PRODUCTION)} passed" not in output:
            raise SystemExit("production uncontrolled-cancel tests failed")
        print("PASS actual sshd resume after ^C without an input controller", flush=True)
conn.write_text(production)
