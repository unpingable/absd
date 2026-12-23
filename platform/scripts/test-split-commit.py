#!/usr/bin/env python3
"""The split commit keeps truthful replies, custody and bounds (docs/fsd-split-commit-20261120/CONTRACT.md).

Runs the absd-fs cycle tests (fs/src/tests.rs) and the absd-fsd held-reply
tests (fsd/src/split_commit_tests.rs) on a private copy of both packages.
With --mutants, each altered copy must be rejected by its named test. Also
pins that only the file server's dispatcher defers commits. The loop's
stepping (invariant 2) and parking are proven by
scripts/test-fsd-serving-turn.py over the actual serving turn.
"""
import argparse, hashlib, json, os, re, shutil, subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FS = "fs/src/lib.rs"
SERVER = "fsd/src/server.rs"
LEASE = "fsd/src/lease_service.rs"
FS_TESTS = [
    "tests::a_cycle_steps_in_bounded_pieces_and_completes_only_after_its_last_flush",
    "tests::namespace_changes_commit_inline_unless_deferred",
    "tests::in_flight_image_blocks_stay_out_of_the_allocator_until_a_later_image",
    "tests::space_reports_which_install_frees_enough",
    "tests::a_torn_superblock_is_refused_never_selected",
    "tests::a_device_error_at_any_step_poisons_and_never_completes",
    "tests::a_flush_failure_at_any_flush_step_poisons_and_never_completes",
    "tests::every_inline_namespace_method_commits_before_it_returns",
    "tests::split_cycles_recover_a_serial_prefix_under_unflushed_loss",
]
FSD_TESTS = [
    "split_commit_tests::every_durability_reply_follows_its_covering_commit",
    "split_commit_tests::a_no_op_success_over_uncommitted_state_is_held",
    "split_commit_tests::requests_held_during_one_cycle_share_the_next_image",
    "split_commit_tests::a_failed_cycle_releases_no_held_reply",
    "split_commit_tests::held_entries_belong_to_their_channel_and_control_keeps_its_reply",
    "split_commit_tests::a_block_shortfall_changes_nothing",
    "split_commit_tests::a_shortfall_is_served_again_after_the_cycle_that_frees_enough",
    # Phase 2 (lease effects wait on management-path tickets) and the
    # composition-audit regressions D2, D4, D5.
    "tests::lease_publication_waits_for_its_durable_scratch_without_a_synchronous_commit",
    "tests::lease_retirement_waits_for_its_durable_settlement_without_a_synchronous_commit",
    "tests::fence_settles_a_dead_lease_only_once_its_deferred_effects_are_durable",
    "split_commit_tests::underive_drops_the_ended_spare_holders_held_reply",
    "split_commit_tests::logger_begin_that_drops_a_written_file_waits_for_its_flush",
    # Kimi phase-1 tests review.
    "split_commit_tests::bind_commit_and_close_replies_follow_their_covering_commit",
    "split_commit_tests::open_create_and_bind_no_ops_are_held_only_over_uncommitted_state",
    "split_commit_tests::a_retry_runs_once_right_after_the_named_cycle_and_never_twice",
    # Kimi r2.
    "tests::a_replay_of_a_pending_reserve_waits_for_the_same_completion",
    "split_commit_tests::bind_over_an_uncommitted_target_directory_is_held",
    "server::authority_tests::a_bind_target_reset_clears_the_target_entry_and_keeps_controls",
    # Kimi r3.
    "tests::a_replay_parked_on_a_reserve_that_fails_completion_fails_too",
    # Composition audit #2 D1: the effects ledger's ticket rule.
    "tests::the_ledger_commits_an_op_only_from_a_cycle_begun_after_it",
    "tests::a_deferred_fence_settles_pending_effects_on_its_cycle_not_the_pass_bound",
    "tests::a_deferred_fence_wants_a_cycle_for_pending_effects_even_with_nothing_dirty",
]
MUTANTS = [
    # (name, file, old, new, package, test)
    ("allocator-ignores-inflight", FS,
     "!self.durable.get(block) && !self.live.get(block) && !self.inflight.get(block)",
     "!self.durable.get(block) && !self.live.get(block)",
     "fs", FS_TESTS[2]),
    ("install-from-current-objects", FS,
     "        self.durable.copy_from(&self.inflight);\n",
     "        self.durable.clear();\n        for object in self.objects.values().filter(|object| object.linked) {\n            for block in &object.blocks {\n                self.durable.set(*block, true);\n            }\n        }\n",
     "fs", FS_TESTS[2]),
    ("whole-image-per-step", FS,
     "let end = (*next_run + RUNS_PER_STEP).min(runs);", "let end = runs;",
     "fs", FS_TESTS[0]),
    ("complete-without-final-flush", FS,
     "Phase::Flush2 => self.device.flush().map(|()| Step::Completed { cycle: 0, seq: 0 }),",
     "Phase::Flush2 => Ok(Step::Completed { cycle: 0, seq: 0 }),",
     "fsd", FSD_TESTS[0]),
    ("reply-at-dispatch", SERVER,
     "let hold = status >= 0 && match durability {", "let hold = false && match durability {",
     "fsd", FSD_TESTS[0]),
    ("release-when-begun", SERVER,
     "let completed = self.fs.cycles_completed();\n        let sequence = self.fs.sequence();",
     "let completed = self.fs.cycles_begun();\n        let sequence = self.fs.sequence();",
     "fsd", FSD_TESTS[0]),
    ("ticket-joins-inflight", SERVER,
     "let ticket = self.fs.cycles_begun() + 1;",
     "let ticket = self.fs.cycle_in_flight().unwrap_or(self.fs.cycles_begun() + 1);",
     "fsd", FSD_TESTS[2]),
    ("cycle-per-request", SERVER,
     "        if hold {\n            let ticket",
     "        if hold && { let _ = self.fs.sync(); false } {\n            let ticket",
     "fsd", FSD_TESTS[2]),
    ("release-on-error", SERVER,
     "if let Some(Held::Reply { ticket, .. }) = &target.held && *ticket <= completed {",
     "if let Some(Held::Reply { ticket, .. }) = &target.held && (*ticket <= completed || self.fs.poisoned()) {",
     "fsd", FSD_TESTS[3]),
    ("held-survives-release", SERVER,
     "            target.draining = true;\n            // The session is over: a reply held for its holder has no\n            // reader. RELEASE's own reply rides CONTROL, not this slot.\n            target.held = None;\n",
     "            target.draining = true;\n",
     "fsd", FSD_TESTS[4]),
    ("noop-replies-immediately", SERVER,
     "Durability::WhilePending => self.fs.pending(),",
     "Durability::WhilePending => self.fs.cycle_in_flight().is_some(),",
     "fsd", FSD_TESTS[1]),
    ("redispatch-after-inflight-only", SERVER,
     "Space::AfterNext => Some(self.fs.cycles_begun() + 1),",
     "Space::AfterNext => self.fs.cycle_in_flight(),",
     "fsd", FSD_TESTS[6]),
    ("nospace-without-defer", SERVER,
     "if status == errno(Error::NoSpace) && !retry",
     "if false && status == errno(Error::NoSpace) && !retry",
     "fsd", FSD_TESTS[6]),
    ("defer-unbounded", SERVER,
     "Space::Now | Space::Never => None,",
     "Space::Now => None,\n                Space::Never => Some(self.fs.cycles_begun() + 1),",
     "fsd", FSD_TESTS[6]),
    ("finish-before-ticket", LEASE,
     "        if ticket.is_some(){\n            server.hold_external(",
     "        if false && ticket.is_some(){\n            server.hold_external(",
     "fsd", FSD_TESTS[7]),
    ("prepare-synchronous", SERVER,
     "        self.deferred(|server| server.prepare_lease(reference))",
     "        (self.prepare_lease(reference), None)",
     "fsd", FSD_TESTS[7]),
    ("retire-before-ticket", LEASE,
     "if self.rows[row].as_ref().unwrap().ticket.is_some_and(|ticket|server.fs.cycles_completed()<ticket){",
     "if false {",
     "fsd", FSD_TESTS[8]),
    ("ticket-lost-across-passes", LEASE,
     "entry.ticket=entry.ticket.max(ticket);", "entry.ticket=ticket;",
     "fsd", FSD_TESTS[8]),
    ("fence-synchronous", SERVER,
     "        let (result, mut ticket) = self.deferred(|server| server.fence_lease(reference));",
     "        let (result, mut ticket) = (self.fence_lease(reference), None::<u64>);",
     "fsd", FSD_TESTS[8]),
    ("fence-ignores-pending-effects", SERVER,
     "if wrote || self.fs.pending(){failed|=(self.settle_commit)(self).is_err();}",
     "if wrote{failed|=(self.settle_commit)(self).is_err();}",
     "fsd", FSD_TESTS[9]),
    ("underive-keeps-held", SERVER,
     "        self.drop_held(spare);\n", "",
     "fsd", FSD_TESTS[10]),
    ("flush-cycle-ignores-flush-error", FS,
     "                if writable {\n                    let result = self.device.flush();\n                    self.device_result(result)?;\n                }",
     "                if writable {\n                    let _ = self.device.flush();\n                }",
     "fs", FS_TESTS[6]),
    ("unlink-left-uncommitted", FS,
     "    pub fn unlink(&mut self, path: &[u8]) -> Result<(), Error> {",
     "    pub fn unlink(&mut self, path: &[u8]) -> Result<(), Error> {\n        let defer = self.defer;\n        self.defer = true;\n        let result = self.unlink_inner(path);\n        self.defer = defer;\n        result\n    }\n    fn unlink_inner(&mut self, path: &[u8]) -> Result<(), Error> {",
     "fs", FS_TESTS[7]),
    ("replay-answers-pending-early", LEASE,
     "if let Some(Some(Entry{pending:Some(pending),reference,..}))=self.rows.get_mut(row)",
     "if false && let Some(Some(Entry{pending:Some(pending),reference,..}))=self.rows.get_mut(row)",
     "fsd", FSD_TESTS[15]),
    ("bind-noop-immediate", SERVER,
     "                | op::BIND | op::RELEASE | op::LOGGER_BEGIN) => Durability::WhilePending,",
     "                | op::RELEASE | op::LOGGER_BEGIN) => Durability::WhilePending,",
     "fsd", FSD_TESTS[16]),
    ("reset-keeps-target-held", SERVER,
     "        // The target slot's previous holder is gone. CONTROL, which\n        // carries this BIND's own (possibly held) reply, is never a target.\n        self.drop_held(channel);\n", "",
     "fsd", FSD_TESTS[17]),
    ("replay-ignores-failed-completion", LEASE,
     "let answer=match &result{Ok(_)=>self.observe(reference),Err(code)=>Err(*code)};",
     "let answer={let _=&result;self.observe(reference)};",
     "fsd", FSD_TESTS[18]),
    ("logger-begin-while-pending", SERVER,
     "            Some(op::LOGGER_BEGIN) if self.channels[channel].opens.values().any(|open| open.wrote) => Durability::Always,\n", "",
     "fsd", FSD_TESTS[11]),
    # D1: an op settles on its ticket's cycle; a tuple edits several sites.
    ("ledger-sequence-comparison", SERVER,
     ("let begun = self.fs.cycles_begun();", "let (completed, poisoned) = (self.fs.cycles_completed(), self.fs.poisoned());"),
     ("let begun = self.fs.sequence();", "let (completed, poisoned) = (self.fs.sequence(), self.fs.poisoned());"),
     "fsd", FSD_TESTS[19]),
    ("ledger-commits-when-begun", SERVER,
     "let (completed, poisoned) = (self.fs.cycles_completed(), self.fs.poisoned());",
     "let (completed, poisoned) = (self.fs.cycles_begun(), self.fs.poisoned());",
     "fsd", FSD_TESTS[19]),
    ("ledger-ticket-joins-inflight", SERVER,
     "let begun = self.fs.cycles_begun();",
     "let begun = self.fs.cycle_in_flight().map_or(self.fs.cycles_begun(), |cycle| cycle - 1);",
     "fsd", FSD_TESTS[19]),
    # D1 with D3: a deferred fence waits for its cycle, never the pass bound,
    # and wants a cycle for pending ops even with nothing dirty.
    ("deferred-fence-counts-passes", SERVER,
     "            if pending(self) && self.defer {return Ok(false);}\n", "",
     "fsd", FSD_TESTS[20]),
    ("deferred-fence-wants-no-cycle", SERVER,
     "            self.want_cycle(covering);\n", "",
     "fsd", FSD_TESTS[21]),
]

p = argparse.ArgumentParser(description=__doc__)
p.add_argument("--work", type=Path, required=True)
p.add_argument("--mutants", action="store_true")
# Each package's tests and mutants fit the per-row gate budget on their own.
p.add_argument("--package", choices=("fs", "fsd"), action="append")
a = p.parse_args()
work = a.work.resolve()

# Only the dispatcher defers commits (contract invariant 12).
def production_deferral(path):
    text = path.read_text()
    for call in re.finditer(r"set_deferred_commits\(", text):
        head = text.rfind("fn ", 0, call.start())
        declaration = text.rfind("\n", 0, head) + 1
        if not re.search(r"#\[cfg\(test\)\]\s*$", text[:declaration]):
            return True
    return False


callers = sorted(str(path.relative_to(ROOT)) for path in list((ROOT / "fsd/src").glob("*.rs")) + list((ROOT / "ssh/src").rglob("*.rs"))
                 + list((ROOT / "src").rglob("*.rs"))
                 if not path.name.endswith("tests.rs") and production_deferral(path))
if callers != ["fsd/src/server.rs"]:
    raise SystemExit("set_deferred_commits called outside the dispatcher: " + repr(callers))
# And within it, only `serve_once` (requests) and `deferred` (lease effects)
# switch it, each on and off once.
server_src = (ROOT / SERVER).read_text()
uses = [m.start() for m in re.finditer(r"set_deferred_commits\(", server_src)]
owners = []
for at in uses:
    head = server_src.rfind("fn ", 0, at)
    owners.append(re.match(r"fn (\w+)", server_src[head:]).group(1))
if sorted(owners) != ["deferred", "deferred", "serve_once", "serve_once"]:
    raise SystemExit("deferred commits switched outside serve_once/deferred: " + repr(owners))
# The library side: the deferral flag is written only by
# `set_deferred_commits`, and only `commit` (every namespace method's commit
# point) reads it, so the switch above is the only entry to deferral.
fs_src = (ROOT / FS).read_text()
writes = [fs_src[fs_src.rfind("fn ", 0, m.start()):][3:].split("(")[0] for m in re.finditer(r"self\.defer = ", fs_src)]
# Every mention of the field, not only `if` reads (Kimi r3).
mentions = sorted({fs_src[fs_src.rfind("fn ", 0, m.start()):][3:].split("(")[0] for m in re.finditer(r"self\.defer\b", fs_src)})
reads = [m for m in mentions if m != "set_deferred_commits"]
if writes != ["set_deferred_commits"] or reads != ["commit"]:
    raise SystemExit("deferral entry points changed: writes=%r reads=%r" % (writes, reads))
print("PASS only the file server's dispatcher defers commits (serve_once, deferred; Fs::commit)", flush=True)

shutil.rmtree(work / "src", ignore_errors=True)
work.mkdir(parents=True, exist_ok=True)
# Private copies of fs and fsd as one workspace; the checkout is never altered.
for package in ("fs", "fsd"):
    # Fresh mtimes (no copy2): a reused target dir must never take a
    # previous run's mutant build as up to date.
    shutil.copytree(ROOT / package, work / "src" / package, ignore=shutil.ignore_patterns("target"), copy_function=shutil.copy)
for entry in ROOT.iterdir():
    if entry.name not in ("fs", "fsd", ".git", "target", "Cargo.toml", "Cargo.lock"):
        (work / "src" / entry.name).symlink_to(entry.resolve())
(work / "src/Cargo.toml").write_text('[workspace]\nmembers = ["fs", "fsd"]\nresolver = "2"\n')
shutil.copyfile(ROOT / "Cargo.lock", work / "src/Cargo.lock")
production = {f: (work / "src" / f).read_text() for f in (FS, SERVER, LEASE)}
(work / "SOURCE.json").write_text(json.dumps({
    "scope": __doc__.splitlines()[0],
    "sources": {f: hashlib.sha256((ROOT / f).read_bytes()).hexdigest()
                for f in (FS, SERVER, LEASE, "fs/src/tests.rs", "fsd/src/tests.rs", "fsd/src/split_commit_tests.rs", "scripts/test-split-commit.py")},
}, indent=2) + "\n")

env = {k: v for k, v in os.environ.items() if k not in ("RUSTFLAGS", "CARGO_TARGET_DIR")}

def run(package, tests, log):
    # fs's crash enumerations want an optimized build; fsd's tests are
    # short, so its many mutant rebuilds use the faster unoptimized one.
    profile = ["--release"] if package == "fs" else []
    with tempfile.TemporaryDirectory(prefix=f"target-{Path(log).stem}-", dir=work) as target:
        command = ["cargo", "+1.95.0", "test", "--offline", *profile, "-p", "absd-" + package,
                   "--target", "x86_64-unknown-linux-gnu", "--target-dir", target,
                   "--lib", "--", "--exact", "--test-threads=1"] + tests
        result = subprocess.run(command, cwd=work / "src", env=env, capture_output=True, text=True, timeout=1800)
    (work / log).write_text(result.stdout + result.stderr)
    return result.returncode, result.stdout + result.stderr

packages = a.package or ["fs", "fsd"]
for package, tests in (("fs", FS_TESTS), ("fsd", FSD_TESTS)):
    if package not in packages:
        continue
    code, output = run(package, tests, "production-" + package + ".log")
    if code or f"{len(tests)} passed" not in output:
        raise SystemExit("production split-commit tests failed: absd-" + package)
print("PASS split commit: bounded steps, custody, truthful held replies, bounded retries", flush=True)
if a.mutants:
    for name, path, old, new, package, test in MUTANTS:
        if package not in packages:
            continue
        for f, text in production.items():
            (work / "src" / f).write_text(text)
        mutated = production[path]
        for site, edit in zip(*((old, new) if isinstance(old, tuple) else ((old,), (new,)))):
            assert mutated.count(site) == 1, name
            mutated = mutated.replace(site, edit, 1)
        (work / "src" / path).write_text(mutated)
        code, output = run(package, [test], name + ".log")
        if code != 101 or "panicked at" not in output or "1 failed" not in output:
            raise SystemExit(name + " was not assertion-rejected")
        print("RED " + name + ": " + test, flush=True)
    for f, text in production.items():
        (work / "src" / f).write_text(text)
