#!/usr/bin/env python3
"""FSD reports each request that held it at least SLOW_TICKS, rate-limited per window.

Runs the absd-fsd host tests of fsd/src/slow.rs. With --mutants, each altered
copy of slow.rs must be rejected by a named test. The loop's wiring of the
reporter (client, opcode, commit, printed) is proven separately by
scripts/test-fsd-serving-turn.py over the actual serving turn.
"""
import argparse, hashlib, json, os, shutil, subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SLOW = "src/slow.rs"
THRESHOLD = "only_requests_at_or_over_the_threshold_are_reported"
BURST = "a_burst_is_bounded_per_window_and_counted_on_the_next_line"
MUTANTS = [
    ("threshold-ignored", "        if ticks < self.threshold {", "        if false {", THRESHOLD),
    ("unbounded-flood", "        if self.printed >= WINDOW_RECORDS {", "        if false {", BURST),
    ("suppressed-count-lost", "        let suppressed = core::mem::take(&mut self.suppressed);",
     "        let suppressed = 0u64;", BURST),
    ("window-never-reopens", "            Some(start) if now.saturating_sub(start) < WINDOW_TICKS => {}",
     "            Some(_) => {}", BURST),
]
PRODUCTION = [THRESHOLD, BURST]

p = argparse.ArgumentParser(description=__doc__)
p.add_argument("--work", type=Path, required=True)
p.add_argument("--mutants", action="store_true")
a = p.parse_args()
work = a.work.resolve()
shutil.rmtree(work / "src", ignore_errors=True)
work.mkdir(parents=True, exist_ok=True)

# A private copy of the fsd package as its own workspace; the checkout is
# never altered. Its siblings are linked so path dependencies resolve.
copy = work / "src/fsd"
shutil.copytree(ROOT / "fsd", copy, ignore=shutil.ignore_patterns("target"), copy_function=shutil.copy)
for entry in ROOT.iterdir():
    if entry.name not in ("fsd", ".git", "target", "Cargo.toml"):
        (work / "src" / entry.name).symlink_to(entry.resolve())
(copy / "Cargo.toml").write_text((copy / "Cargo.toml").read_text() + "\n[workspace]\n")
shutil.copyfile(ROOT / "Cargo.lock", copy / "Cargo.lock")

production = (copy / SLOW).read_text()
(work / "SOURCE.json").write_text(json.dumps({
    "scope": __doc__.splitlines()[0],
    "sources": {str(f.relative_to(ROOT)): hashlib.sha256(f.read_bytes()).hexdigest()
                for f in [ROOT / "fsd" / SLOW, Path(__file__).resolve()]},
}, indent=2) + "\n")

env = {k: v for k, v in os.environ.items() if k not in ("RUSTFLAGS", "CARGO_TARGET_DIR")}
for variant in [None] + (MUTANTS if a.mutants else []):
    name = variant[0] if variant else "production"
    text = production
    if variant:
        assert production.count(variant[1]) == 1, name
        text = production.replace(variant[1], variant[2], 1)
    (copy / SLOW).write_text(text)
    tests = [variant[3]] if variant else PRODUCTION
    with tempfile.TemporaryDirectory(prefix=f"target-{name}-", dir=work) as target:
        command = ["cargo", "+1.95.0", "test", "--offline", "--release",
                   "--target", "x86_64-unknown-linux-gnu", "--target-dir", target,
                   "--lib", "--", "--exact", "--test-threads=1"] + ["slow::tests::" + t for t in tests]
        run = subprocess.run(command, cwd=copy, env=env, capture_output=True, text=True, timeout=1800)
    output = run.stdout + run.stderr
    (work / (name + ".log")).write_text(output)
    if variant:
        if run.returncode != 101 or "panicked at" not in output or "1 failed" not in output:
            raise SystemExit(name + " was not assertion-rejected")
        print("RED " + name + ": " + variant[3], flush=True)
    elif run.returncode or f"{len(PRODUCTION)} passed" not in output:
        raise SystemExit("production slow-request tests failed")
    else:
        print("PASS slow requests are reported over the threshold, bounded per window, with the held-back count", flush=True)
(copy / SLOW).write_text(production)
