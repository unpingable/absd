#!/usr/bin/env python3
"""Host tests of the authpath reader (tests/authpath-shell.rs).

--mutants: each named change to the paged reader (runtime/src/authority_trace.rs)
or to the staged utils model it reads through must make its named test fail.
A change that does not compile does not count.
"""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENV = {**{k: v for k, v in os.environ.items() if k not in ("RUSTFLAGS", "CARGO_TARGET_DIR")}, "RUSTC_BOOTSTRAP": "1"}
READER = "runtime/src/authority_trace.rs"
MODEL = "target/absd-utils-source/src/authpath.rs"
MUTANTS = [
    ("single-page", READER, "for page in 0..MAX_PAGES as u64 {", "for page in 0..1u64 {",
     "a_paged_window_is_read_whole_at_every_boundary_count"),
    ("join-unchecked", READER, "match prepend_page(&mut events, held) {",
     "match { let full = held.len() == MAX_EVENTS; held.append(&mut events); events = held; Ok::<bool, ()>(full) } {",
     "pages_that_are_not_one_ascending_window_fail_the_read"),
    ("join-refusal-ignored", READER, "    if !joined {\n        return Err(-22);", "    if false {\n        return Err(-22);",
     "pages_that_are_not_one_ascending_window_fail_the_read"),
    ("window-unbounded", READER, "events.len() < MAX_WINDOW_EVENTS ||", "true ||",
     "an_answer_longer_than_the_reader_bound_is_incomplete_not_truncated"),
    ("window-one-page", READER, "events.len() < MAX_WINDOW_EVENTS ||", "events.len() < MAX_EVENTS ||",
     "a_baseline_window_longer_than_a_page_with_gaps_is_complete"),
    # authpath-answer-start: the kernel's answer floor proves where a
    # window without a baseline begins.
    ("floor-unchecked", READER, "    end.dropped < end.answer_floor\n        && ", "    ",
     "an_overwrite_inside_the_transfer_run_is_never_a_complete_window"),
    ("floor-bound-ignored", READER, "        && events.len() < MAX_WINDOW_EVENTS\n        && events.first()",
     "        && events.first()", "a_full_window_is_never_complete_on_an_anchor_inside_it"),
    ("below-floor-admitted", READER, "events.first().is_none_or(|first| first.sequence >= end.answer_floor)", "true",
     "an_event_below_the_answer_floor_is_a_contradiction"),
    ("unchanged-not-rejudged", READER,
     "self.observed_complete = held && self.complete_for(&first, &self.observation.events);",
     "self.observed_complete = held;",
     "an_overwrite_after_the_answer_was_read_is_caught_without_a_new_event"),
    # authpath-loss-observation (review F1): the fixture's own first event.
    ("loss-on-any-drop", READER, "Ok(*fixture_first != 0 && now.dropped >= *fixture_first)",
     "Ok(now.dropped > 0)", "loss_capture_ignores_overwrite_of_events_older_than_the_fixture"),
    ("loss-without-first", READER, "Ok(*fixture_first != 0 && now.dropped", "Ok(now.dropped",
     "loss_capture_ignores_overwrite_of_events_older_than_the_fixture"),
    ("loss-first-not-kept", READER, "        if *fixture_first == 0 {\n            *fixture_first = now.latest_sequence;",
     "        {\n            *fixture_first = now.latest_sequence;", "loss_capture_ignores_overwrite_of_events_older_than_the_fixture"),
    # authpath-child-settlement: only the kernel's end settles a child capture.
    ("end-ignored", READER, "        if reported && end.ended {\n            self.settled = true;",
     "        if false {\n            self.settled = true;", "a_child_capture_settles_only_on_the_kernels_end"),
    ("end-without-floor", READER, "        let reported = end.answer_floor != 0;", "        let reported = true;",
     "a_kernel_without_the_end_and_floor_words_fails_closed"),
    ("end-from-leading-summary", READER, "                self.note_end(&summary);", "                self.note_end(&first);",
     "the_end_is_taken_from_the_trailing_summary_of_a_stable_read"),
    ("never-awaiting", READER, "!self.finished && self.ended == Some(false)", "false",
     "a_child_capture_settles_only_on_the_kernels_end"),
    ("failure-keeps-waiting", READER, "        self.answered = false;\n        self.ended = None;\n",
     "        self.answered = false;\n", "a_failed_capture_or_the_query_cap_stops_waiting_for_the_end"),
    ("shortcut-after-failure", READER, "                self.answered\n", "                true\n",
     "a_failed_capture_or_the_query_cap_stops_waiting_for_the_end"),
    ("any-error-ends-a-page", READER, "Err(EVENT_EXHAUSTED) => break,", "Err(_) => break,",
     "a_kernel_that_refuses_pages_fails_the_read_and_keeps_the_evidence"),
    ("evidence-in-read-order", READER, "evidence.insert(at, event);", "evidence.push(event);",
     "the_twenty_one_events_of_an_ordinary_child_are_a_complete_window"),
    ("page-not-queried", READER, "query_word(pid, page, ordinal).ok_or(-22)", "query_word(pid, 0, ordinal).ok_or(-22)",
     "query_encoding_is_checked_and_pid_direct"),
    ("page-order-unchecked", MODEL, "    if !ascending || !older {", "    if false {",
     "pages_that_are_not_one_ascending_window_fail_the_read"),
    ("page-not-encoded", MODEL, "Some(page << QUERY_PAGE_SHIFT | target)", "Some(target)",
     "query_encoding_is_checked_and_pid_direct"),
    ("summary-on-any-page", MODEL, " || (ordinal == 0 && page != 0)", "",
     "query_encoding_is_checked_and_pid_direct"),
    ("pid-spills-into-page", MODEL, "    if target >> QUERY_PAGE_SHIFT != 0 {", "    if false {",
     "query_encoding_is_checked_and_pid_direct"),
    ("page-unbounded", MODEL, " || page >= QUERY_PAGES", "",
     "query_encoding_is_checked_and_pid_direct"),
    ("floor-not-decoded", MODEL, "let answer_floor = word(frame, 7);", "let answer_floor = 0;",
     "shared_kernel_event_and_summary_vectors_decode"),
    ("end-not-decoded", MODEL, "            1 => true,\n            _ => return Err(\"authority_summary_ended\"),",
     "            1 => false,\n            _ => return Err(\"authority_summary_ended\"),",
     "shared_kernel_event_and_summary_vectors_decode"),
]
MANIFEST = """[package]
name = "authpath-reader-mutants"
version = "0.1.0"
edition = "2024"
publish = false

[workspace]

[lib]
path = "lib.rs"

[dependencies]
absd-utils = { path = "../target/absd-utils-source" }

[[test]]
name = "authpath_shell"
path = "authpath-shell.rs"
"""


def cargo(manifest, target, **kwargs):
    return subprocess.run([
        "cargo", "+1.95.0", "test", "--manifest-path", str(manifest),
        "--test", "authpath_shell", "--offline", "--release",
        "--target", "x86_64-unknown-linux-gnu", "--target-dir", str(target),
    ], cwd=manifest.parent.parent, env=ENV, **kwargs)


def mutants():
    failed = False
    with tempfile.TemporaryDirectory(prefix="absd-authpath-mutants-") as work:
        tree = Path(work) / "tree"
        for relative in ("tests/authpath-shell.rs", "tests/fixtures/authority-event-v1.hex",
                         "tests/fixtures/authority-summary-v1.hex",
                         "tests/fixtures/authority-summary-v1-ended.hex", READER, "src/authpath.rs"):
            (tree / relative).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / relative, tree / relative)
        staged = ROOT / "target/absd-utils-source"
        shutil.copytree(staged / "src", tree / "target/absd-utils-source/src")
        shutil.copy(staged / "Cargo.toml", tree / "target/absd-utils-source/Cargo.toml")
        (tree / "tests/Cargo.toml").write_text(MANIFEST)
        (tree / "tests/lib.rs").write_text("")
        def run(name):
            with tempfile.TemporaryDirectory(prefix=f"target-{name}-", dir=work) as target:
                return cargo(tree / "tests/Cargo.toml", target, capture_output=True, text=True, timeout=1200)

        control = run("production")
        if control.returncode != 0 or "test result: ok." not in control.stdout:
            print(control.stdout[-2000:] + control.stderr[-2000:], file=sys.stderr)
            print("AUTHPATH READER MUTANTS FAILED: the unchanged copy does not pass")
            return 1
        for name, path, old, new, test in MUTANTS:
            source = tree / path
            text = source.read_text()
            assert text.count(old) == 1, (name, text.count(old))
            source.write_text(text.replace(old, new))
            try:
                result = run(name)
            finally:
                source.write_text(text)
            ran = "test result: FAILED" in result.stdout
            named = f"test {test} ... FAILED" in result.stdout
            red = result.returncode != 0 and ran and named
            failed |= not red
            reason = "" if red else (" did not run" if not ran else f" escaped {test}")
            print(("RED " if red else "SURVIVED ") + name + reason, flush=True)
    print("AUTHPATH READER MUTANTS " + ("FAILED" if failed else f"OK mutants={len(MUTANTS)}"))
    return 1 if failed else 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--mutants"]:
        sys.exit(mutants())
    cargo(ROOT / "tests/Cargo.toml", ROOT / ".host-target", check=True)
