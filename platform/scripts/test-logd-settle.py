#!/usr/bin/env python3
"""logd settles a reply that a busy boot-time FSD sends late, and still reattaches on a stall.

Runs the absd-fsd host tests that drive the actual dispatcher through the
actual private exact-exchange client (fsd/src/tests.rs, `logd_*`). With
--mutants, each altered copy of fsd/src/journal_rpc.rs must be rejected by a
named test. `abandon-late-reply` is the behaviour before the fix: every
served boot's logd generation 1 exited 75 that way.
"""
import argparse, hashlib, json, os, shutil, subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TESTS = "tests::"
RPC = "src/journal_rpc.rs"
EXCHANGE = "src/exact_exchange.rs"
RECONCILE = "    let result = reconcile(end - now);"
END = "    let end = sent.saturating_add(SETTLE_TICKS).min(deadline);"
MUTANTS = [
    ("abandon-late-reply", RPC, RECONCILE,
     "    let result: Result<(i64, Vec<u8>), i64> = { let _ = reconcile; Err(-110) };",
     "logd_settles_an_open_answered_late_by_a_busy_boot_fsd"),
    ("settle-past-deadline", RPC, END, "    let end = sent.saturating_add(SETTLE_TICKS);",
     "logd_settle_stops_at_the_pass_deadline"),
    ("settle-without-bound", RPC, END, "    let end = deadline;",
     "logd_still_reattaches_after_the_settle_bound_when_fsd_is_stalled"),
    ("settle-any-error", RPC, "        Err(-110) => {}", "        Err(_) => {}",
     "logd_settles_only_timeouts"),
    # The sequence check that also guards reconciliation (exact_exchange.rs).
    ("reconcile-accepts-any-sequence", EXCHANGE,
     "if seq!=pending.seq || body.len()<8{return Err(MALFORMED);}",
     "if body.len()<8{let _=seq;return Err(MALFORMED);}",
     "logd_refuses_a_late_wrong_sequence_reply_during_settle"),
]
PRODUCTION = sorted({m[4] for m in MUTANTS} | {
    "logd_settles_a_late_write_so_the_next_open_is_sent",
    "legacy_log_open_returns_its_handle_when_fstat_fails",
    "logger_recovery_scan_of_a_rotated_journal_fits_each_request_allowance"})

p = argparse.ArgumentParser(description=__doc__)
p.add_argument("--work", type=Path, required=True)
p.add_argument("--mutants", action="store_true")
a = p.parse_args()
work = a.work.resolve()
shutil.rmtree(work / "src", ignore_errors=True)
work.mkdir(parents=True, exist_ok=True)

# A private copy of the fsd package as its own workspace; the checkout is
# never altered. Every other top-level entry (fs, release, fixtures, docs,
# tests) is this repository's own, linked by path, so the package's path
# dependencies and fixture includes resolve unchanged.
copy = work / "src/fsd"
shutil.copytree(ROOT / "fsd", copy, ignore=shutil.ignore_patterns("target"))
for entry in ROOT.iterdir():
    if entry.name not in ("fsd", ".git", "target", "Cargo.toml"):
        (work / "src" / entry.name).symlink_to(entry.resolve())
(copy / "Cargo.toml").write_text((copy / "Cargo.toml").read_text() + "\n[workspace]\n")
shutil.copyfile(ROOT / "Cargo.lock", copy / "Cargo.lock")

production = {f: (copy / f).read_text() for f in (RPC, EXCHANGE)}
(work / "SOURCE.json").write_text(json.dumps({
    "scope": __doc__.splitlines()[0],
    "revision": subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True).strip(),
    "sources": {str(f.relative_to(ROOT)): hashlib.sha256(f.read_bytes()).hexdigest()
                for f in [ROOT / "fsd/src/journal_rpc.rs", ROOT / "fsd/src/tests.rs",
                          ROOT / "fsd/src/exact_exchange.rs", Path(__file__).resolve()]},
}, indent=2) + "\n")

env = {k: v for k, v in os.environ.items() if k not in ("RUSTFLAGS", "CARGO_TARGET_DIR")}
variants = [None] + (MUTANTS if a.mutants else [])
for variant in variants:
    name = variant[0] if variant else "production"
    for f, text in production.items():
        (copy / f).write_text(text)
    if variant:
        code = production[variant[1]]
        assert code.count(variant[2]) == 1, name
        (copy / variant[1]).write_text(code.replace(variant[2], variant[3], 1))
    with tempfile.TemporaryDirectory(prefix=f"target-{name}-", dir=work) as target:
        command = ["cargo", "+1.95.0", "test", "--offline", "--release",
                   "--target", "x86_64-unknown-linux-gnu", "--target-dir", target,
                   "--lib", "--", "--exact", "--test-threads=1"]
        command += [TESTS + variant[4]] if variant else [TESTS + t for t in PRODUCTION]
        run = subprocess.run(command, cwd=copy, env=env, capture_output=True, text=True, timeout=1800)
    output = run.stdout + run.stderr
    (work / (name + ".log")).write_text(output)
    if variant:
        if run.returncode != 101 or "panicked at" not in output or "1 failed" not in output:
            raise SystemExit(name + " was not assertion-rejected")
        print("RED " + name + ": " + variant[4], flush=True)
    else:
        if run.returncode or f"{len(PRODUCTION)} passed" not in output:
            raise SystemExit("production logd settle tests failed")
        print("PASS logd settles a late boot-time FSD reply and reattaches on a stall", flush=True)
for f, text in production.items():
    (copy / f).write_text(text)
