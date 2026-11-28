#!/usr/bin/env python3
"""#234 resumable spawn: every startup-record refusal happens in `prepare`, before construction (structural).

runtime/src/pending_spawn.rs builds only for ABSD (process.rs includes it under cfg(not(target_os = "linux"))),
so this is a source oracle over the actual file; the behaviour of the pure part it calls is host-tested by
scripts/test-startup-layout.py (runtime/src/startup_layout.rs). It requires:
  - `prepare` returns its KernelOps only through startup_layout::begin_job, whose layout (every request-decided
    refusal) precedes the job, so a refused request leaves no job, Created or pipe;
  - `construct` builds its copies only through startup_layout::copies from the stored layout, calls no
    encode_startup, re-reads no live terminal or diagnostics handle, and never replaces the stored layout;
  - startup_layout::layout encodes with `?` and startup_layout::copies checks the encoded vector;
  - prepare runs the synchronous spawn's own preflight_stdio and validate_child_cwd (merge74 audit #3), and
    begin_job refuses on their verdicts before anything else.
--mutants: each mutant must be refused by the oracle."""
import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "runtime/src/pending_spawn.rs"
LAYOUT = ROOT / "runtime/src/startup_layout.rs"


def body(text, marker):
    start = text.index(marker)
    at = text.index("{", start)
    depth, end = 1, at + 1
    while depth:
        depth += (text[end] == "{") - (text[end] == "}")
        end += 1
    return text[start:end]


def check(text, layout_text):
    problems = []
    prepare = body(text, "fn prepare(request: &RawSpawn)")
    construct = body(text, "fn construct(&mut self, header: &[u8], length: u64)")
    if "crate::startup_layout::begin_job(&captured, |layout| KernelOps {" not in prepare or "Ok(KernelOps" in prepare:
        problems.append("prepare does not make its KernelOps through begin_job after the layout")
    if "stdio_verdict: preflight_stdio(request)," not in prepare:
        problems.append("prepare does not run the synchronous spawn's stream preflight (preflight_stdio)")
    if "cwd_verdict: validate_child_cwd(Some(&plan), &child_cwd," not in prepare:
        problems.append("prepare does not run the synchronous spawn's cwd check (validate_child_cwd)")
    if "captured.stdio_verdict?;" not in body(layout_text, "pub(crate) fn begin_job") \
            or "captured.cwd_verdict?;" not in body(layout_text, "pub(crate) fn begin_job"):
        problems.append("begin_job does not refuse on the shared stream and cwd verdicts")
    if "encode_startup(" in construct or "encode_startup(" in prepare:
        problems.append("pending_spawn encodes the record itself instead of through startup_layout")
    if "crate::startup_layout::copies(&self.layout," not in construct:
        problems.append("construct does not build its copies through startup_layout::copies")
    if "crate::terminal::handle()" in construct or "crate::diagnostics_handle()" in construct:
        problems.append("construct re-reads a live handle instead of the one prepare encoded for")
    if "self.layout =" in construct or "copies.push(" in construct:
        problems.append("construct replaces the stored layout or builds copies outside startup_layout")
    layout = body(layout_text, "pub(crate) fn layout(captured")
    if not re.search(r"encode_startup\([^;]*\)\.map_err\(startup_error\)\?;", layout, re.S):
        problems.append("startup_layout::layout does not refuse on the encode")
    if "!= layout.vector { return Err(SPAWN_INVALID); }" not in body(layout_text, "pub(crate) fn copies(layout"):
        problems.append("startup_layout::copies does not check the encoded vector")
    if "let layout = layout(captured)?;\n    Ok(job(layout))" not in body(layout_text, "pub(crate) fn begin_job"):
        problems.append("begin_job does not refuse before the job")
    return problems


MUTANTS = (
    ("cwd-check-skipped", "pending",
     "            cwd_verdict: validate_child_cwd(Some(&plan), &child_cwd,\n                request.cwd_length != 0 && !matches!(plan, crate::fsd::Plan::Escrow(_))),\n",
     "            cwd_verdict: Ok(()),\n"),
    ("stdio-preflight-skipped", "pending", "            stdio_verdict: preflight_stdio(request),\n",
     "            stdio_verdict: Ok(()),\n"),
    ("encode-after-construction", "pending",
     "        // In the layout's role order, from the handles prepare captured (startup_layout::copies).\n",
     "        let mut record = alloc::vec![0u8; MAX_STARTUP];\n"
     "        let _ = encode_startup(&[], core::iter::empty(), core::iter::empty(), b\"/\", &self.path, self.layout.vector, &mut record).map_err(startup_error)?;\n"
     "        // In the layout's role order, from the handles prepare captured (startup_layout::copies).\n"),
    ("vector-check-dropped", "layout",
     "    if copies.len() + if made.escrow { 2 } else { 0 } != layout.vector { return Err(SPAWN_INVALID); }\n", ""),
    ("live-terminal-reread", "pending",
     "unwrap_or(self.layout.inherited_terminal);",
     "unwrap_or_else(|| crate::terminal::handle());"),
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mutants", action="store_true")
    args = parser.parse_args()
    text, layout_text = SOURCE.read_text(), LAYOUT.read_text()
    problems = check(text, layout_text)
    if problems:
        print("PENDING SPAWN PREFLIGHT FAIL: " + "; ".join(problems))
        return 1
    print("PENDING SPAWN PREFLIGHT OK: prepare refuses through startup_layout before the job; construct copies the stored layout")
    if args.mutants:
        survived = []
        for name, where, anchor, replacement in MUTANTS:
            target = text if where == "pending" else layout_text
            if target.count(anchor) != 1:
                print(f"PENDING SPAWN PREFLIGHT FAIL: mutant {name}: anchor not found exactly once")
                return 1
            mutated = target.replace(anchor, replacement, 1)
            found = check(mutated, layout_text) if where == "pending" else check(text, mutated)
            if found:
                print(f"RED {name}: {found[0]}")
            else:
                survived.append(name)
                print(f"SURVIVED {name}")
        if survived:
            print("PENDING SPAWN PREFLIGHT FAIL: mutants survived: " + ", ".join(survived))
            return 1
        print(f"PENDING SPAWN PREFLIGHT MUTANTS OK {len(MUTANTS)}/{len(MUTANTS)} rejected")
    return 0


if __name__ == "__main__":
    sys.exit(main())
