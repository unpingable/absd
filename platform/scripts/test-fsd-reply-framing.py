#!/usr/bin/env python3
"""A logd generation starts cleanly on what its predecessor left of a partly read reply or partly written request.

Runs the absd-fsd host tests of the delimited logger channel
(fsd/src/delimit.rs) and of the private exact-exchange client's read-ahead
(fsd/src/exact_exchange.rs). With --mutants, each altered copy must be
rejected by a named test; a copy that does not build rejects nothing.
`parses-the-leftover` and `drops-read-ahead` are the behaviour before the
fix: the successor refused with -74 and exited 104.
"""
import argparse, hashlib, json, os, shutil, subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DELIMIT = "src/delimit.rs"
EXCHANGE = "src/exact_exchange.rs"
SUCCESSOR = "exact_exchange::tests::delimited_successor_starts_cleanly_after_a_predecessor_died_mid_reply"
MUTANTS = [
    ("rebind-keeps-old-buffer", EXCHANGE, "self.rest=Inbox::new();", "",
     "exact_exchange::tests::rebind_discards_buffered_old_transport_bytes_before_a_new_conversation"),
    ("parses-the-leftover", DELIMIT, "Self { synced: false,", "Self { synced: true,", SUCCESSOR),
    ("leftover-uncounted", DELIMIT, "                    self.tail += 1;", "                    self.tail += 0;",
     "exact_exchange::tests::delimited_client_reports_the_discarded_tail_from_the_discarding_call"),
    ("skips-damage-after-the-boundary", DELIMIT,
     "            if matches!(self.step(byte, inbox), Step::Damage(_)) || self.damaged {",
     "            if matches!(self.step(byte, inbox), Step::Damage(_)) && self.damaged {",
     "exact_exchange::tests::delimited_client_refuses_damage_after_its_first_boundary"),
    # The request direction: the server's reader and the client's writer.
    ("damage-refuses-the-next-sender", DELIMIT, "                Step::Frame(seq) => self.claimed = Some(seq >> 32),",
     "                Step::Frame(seq) => { if self.damage.2 == Some(seq >> 32) { let _ = inbox.take_exact(); } self.claimed = Some(seq >> 32) }",
     "delimit::tests::a_claimed_pid_before_damage_refuses_nobody"),
    ("damage-uncounted", DELIMIT, "                    self.damage.0 += 1;", "                    self.damage.0 += 0;",
     "delimit::tests::a_dead_holders_cut_request_is_dropped_and_its_successor_served"),
    ("damaged-run-kept", DELIMIT, "        if !whole {\n            return Step::Damage(stuffed);\n        }",
     "        if !whole {\n            self.frame = frame;\n            return Step::Damage(stuffed);\n        }",
     "delimit::tests::a_dead_holders_cut_request_is_dropped_and_its_successor_served"),
    ("client-requests-undelimited", EXCHANGE, "if self.framing.is_some(){frame=crate::delimit::encode(&frame);}", "",
     "exact_exchange::tests::delimited_client_writes_its_request_delimited_and_resumes_it_at_its_offset"),
    ("delimiter-inside-a-frame", DELIMIT, "        if byte != 0 {\n            out.push(byte);", "        if byte != 0 || out.len() == 20 {\n            out.push(byte);",
     "delimit::tests::stuffed_frames_hold_no_delimiter_and_round_trip"),
    ("stale-behind-own-uncounted", EXCHANGE,
     "while pending.inbox.head_seq().is_some_and(|next|next>>32!=pending.seq>>32){",
     "while pending.inbox.head_seq().is_some_and(|next|next>>32!=pending.seq>>32 && next==0){",
     "exact_exchange::tests::exact_client_counts_a_predecessors_reply_read_behind_its_own"),
    ("drops-read-ahead", EXCHANGE, "inbox:core::mem::take(&mut self.rest),", "inbox:{self.rest=Inbox::new();Inbox::new()},",
     "exact_exchange::tests::exact_client_keeps_a_frame_cut_by_its_own_read_for_the_next_conversation"),
    ("sweeps-own-pid-frames", EXCHANGE,
     "while pending.inbox.head_seq().is_some_and(|next|next>>32!=pending.seq>>32){",
     "while pending.inbox.head_seq().is_some(){",
     "exact_exchange::tests::exact_client_keeps_an_unasked_own_pid_frame_and_refuses_on_it_next"),
]
PRODUCTION = sorted({m[4] for m in MUTANTS} | {
    "delimit::tests::a_new_reader_discards_only_what_precedes_its_first_boundary",
    "delimit::tests::after_its_first_boundary_a_reader_refuses_anything_but_whole_frames",
    "exact_exchange::tests::delimited_successor_drops_a_tail_and_then_a_whole_late_reply",
    "exact_exchange::tests::delimited_client_on_a_clean_pipe_discards_nothing",
    # Plain framing is unchanged: a leftover there still refuses.
    "exact_exchange::tests::exact_client_never_drops_a_partial_or_malformed_predecessor_frame",
    "exact_exchange::tests::exact_client_drops_a_predecessors_complete_reply_and_takes_its_own"})

p = argparse.ArgumentParser(description=__doc__)
p.add_argument("--work", type=Path, required=True)
p.add_argument("--mutants", action="store_true")
a = p.parse_args()
work = a.work.resolve()
shutil.rmtree(work / "src", ignore_errors=True)
work.mkdir(parents=True, exist_ok=True)

# A private copy of the fsd package as its own workspace (as
# scripts/test-logd-settle.py); the checkout is never altered.
copy = work / "src/fsd"
shutil.copytree(ROOT / "fsd", copy, ignore=shutil.ignore_patterns("target"))
for entry in ROOT.iterdir():
    if entry.name not in ("fsd", ".git", "target", "Cargo.toml"):
        (work / "src" / entry.name).symlink_to(entry.resolve())
(copy / "Cargo.toml").write_text((copy / "Cargo.toml").read_text() + "\n[workspace]\n")
shutil.copyfile(ROOT / "Cargo.lock", copy / "Cargo.lock")

production = {f: (copy / f).read_text() for f in (DELIMIT, EXCHANGE)}
(work / "SOURCE.json").write_text(json.dumps({
    "scope": __doc__.splitlines()[0],
    "revision": subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True).strip(),
    "sources": {str(f.relative_to(ROOT)): hashlib.sha256(f.read_bytes()).hexdigest()
                for f in [ROOT / "fsd/src/delimit.rs", ROOT / "fsd/src/delimit_tests.rs",
                          ROOT / "fsd/src/exact_exchange.rs", ROOT / "fsd/src/exact_exchange_tests.rs",
                          ROOT / "fsd/src/inbox.rs", Path(__file__).resolve()]},
}, indent=2) + "\n")

env = {k: v for k, v in os.environ.items() if k != "RUSTFLAGS"}
variants = [None] + (MUTANTS if a.mutants else [])
for variant in variants:
    name = variant[0] if variant else "production"
    for f, text in production.items():
        (copy / f).write_text(text)
    if variant:
        code = production[variant[1]]
        assert code.count(variant[2]) == 1, name
        (copy / variant[1]).write_text(code.replace(variant[2], variant[3], 1))
    command = ["cargo", "+1.95.0", "test", "--offline", "--release",
               "--target", "x86_64-unknown-linux-gnu", "--target-dir", str(work / "target" / name),
               "--lib", "--", "--exact", "--test-threads=1"]
    command += [variant[4]] if variant else PRODUCTION
    run = subprocess.run(command, cwd=copy, env=env, capture_output=True, text=True, timeout=1800)
    output = run.stdout + run.stderr
    (work / (name + ".log")).write_text(output)
    if variant:
        if run.returncode != 101 or "panicked at" not in output or "1 failed" not in output:
            raise SystemExit(name + " was not assertion-rejected")
        print("RED " + name + ": " + variant[4], flush=True)
    else:
        if run.returncode or f"{len(PRODUCTION)} passed" not in output:
            raise SystemExit("production reply framing tests failed")
        print("PASS a logd generation starts cleanly on a predecessor's partly read reply", flush=True)
for f, text in production.items():
    (copy / f).write_text(text)
