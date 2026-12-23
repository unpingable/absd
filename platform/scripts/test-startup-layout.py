#!/usr/bin/env python3
"""#234 resumable spawn on the host: runtime/src/startup_layout.rs (prepare's layout, construct's copy list,
begin_job's order) under tests/fixtures/startup_layout.rs.in, with absd_broker's real encoder and parser.
The constants come from runtime/src/process.rs and lib.rs. --mutants: each mutant must be KILLED by its named
test (scripts/mutant_verdict.py cargo: a build error is INVALID, another failing test WRONG)."""
import argparse, re, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LAYOUT = ROOT / "runtime/src/startup_layout.rs"
FIXTURE = ROOT / "tests/fixtures/startup_layout.rs.in"
NAMES = {ROOT / "runtime/src/process.rs": ["COPY_CONSOLE", "SPAWN_INVALID", "SPAWN_NOT_A_DIRECTORY", "SPAWN_TOO_LARGE", "STDIO_INHERIT",
                                           "STDIO_PARENT_STDOUT", "STDIO_PARENT_STDERR"],
         ROOT / "runtime/src/lib.rs": ["RIGHT_READ", "RIGHT_WRITE"]}
MUTANTS = (
    # The terminal and network copies swapped, count kept: roles then name the wrong handles.
    ("terminal-net-swapped",
     [("    if terminal != 0 { copies.push([terminal, RIGHT_READ, 0]); }\n    for &(requests, replies) in made.nets {\n"
       "        copies.push([requests, RIGHT_WRITE, 0]);\n        copies.push([replies, RIGHT_READ, 0]);\n    }\n",
       "    for &(requests, replies) in made.nets {\n        copies.push([requests, RIGHT_WRITE, 0]);\n"
       "        copies.push([replies, RIGHT_READ, 0]);\n    }\n    if terminal != 0 { copies.push([terminal, RIGHT_READ, 0]); }\n")],
     "construct_uses_the_captured_handles_at_the_encoded_roles_after_the_live_handles_change"),
    # construct re-reads a live handle instead of the captured one (modelled: a different handle value).
    ("live-terminal-reread",
     [("let terminal = made.terminal_intent.unwrap_or(layout.inherited_terminal);",
       "let terminal = made.terminal_intent.unwrap_or(0x9901);")],
     "construct_uses_the_captured_handles_at_the_encoded_roles_after_the_live_handles_change"),
    # The job made before the layout's refusal.
    ("job-before-layout",
     [("    let layout = layout(captured)?;\n    Ok(job(layout))\n",
       "    let made = job(Layout { record: Vec::new(), vector: 0, inherited_terminal: 0, diagnostics: 0 });\n"
       "    let _ = layout(captured)?;\n    Ok(made)\n")],
     "over_limit_or_malformed_requests_are_refused_before_any_create_pipe_or_fsd_step"),
    # The shared synchronous-spawn verdicts ignored (merge74 audit #3).
    ("stdio-verdict-ignored", [("    captured.stdio_verdict?;\n", "")],
     "shared_stdio_and_cwd_refusals_end_begin_before_the_job"),
    ("cwd-verdict-ignored", [("    captured.cwd_verdict?;\n", "")],
     "shared_stdio_and_cwd_refusals_end_begin_before_the_job"),
    # The vector-vs-copies invariant dropped.
    ("vector-check-dropped",
     [("    if copies.len() + if made.escrow { 2 } else { 0 } != layout.vector { return Err(SPAWN_INVALID); }\n", "")],
     "an_escrow_vector_counts_its_two_reserved_positions"),
    ("diagnostic-suppression-ignored",
     [("diagnostics: captured.live_diagnostics != 0", "diagnostics: true")],
     "diagnostic_suppression_leaves_only_stdio_terminal_and_console_roles"),
)


def constants():
    """process.rs's as `mod process`, lib.rs's at the crate root: the paths startup_layout.rs names."""
    blocks = {}
    for path, names in NAMES.items():
        text = path.read_text()
        for name in names:
            found = re.findall(rf"^(?:pub(?:\(crate\))? )?const {name}: [^=]+= [^;]+;", text, re.M)
            if len(found) != 1:
                raise SystemExit(f"STARTUP LAYOUT FAIL: constant {name} not found exactly once in {path.name}")
            blocks.setdefault(path.name, []).append("pub const " + found[0].split("const ", 1)[1])
    return ("mod process {\n    " + "\n    ".join(blocks["process.rs"]) + "\n}\n" + "\n".join(blocks["lib.rs"]))


def build_and_run(work, layout_source, tag):
    work.mkdir(parents=True, exist_ok=True)
    src = work / f"startup_layout-{tag}.rs"
    src.write_text(layout_source)
    fixture = work / f"fixture-{tag}.rs"
    fixture.write_text(FIXTURE.read_text().replace("@CONSTANTS@", constants()).replace("@STARTUP_LAYOUT@", str(src)))
    binary = work / f"fixture-{tag}"
    log = work / f"{tag}.log"
    build = subprocess.run(["rustc", "+1.95.0", "--edition=2024", "--test", str(fixture), "--extern",
                            f"absd_broker={work / 'libabsd_broker.rlib'}", "-o", str(binary)], capture_output=True, text=True)
    if build.returncode:
        log.write_text(build.stdout + build.stderr + "\nerror: could not compile `startup_layout` fixture\n")
        return build.returncode, log
    run = subprocess.run([str(binary), "--test-threads=1"], capture_output=True, text=True)
    log.write_text(run.stdout + run.stderr)
    return run.returncode, log


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--mutants", action="store_true")
    a = parser.parse_args()
    a.work.mkdir(parents=True, exist_ok=True)
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", "--crate-type=rlib", "--crate-name", "absd_broker",
                    str(ROOT / "broker/src/lib.rs"), "-o", str(a.work / "libabsd_broker.rlib")], check=True)
    production = LAYOUT.read_text()
    rc, log = build_and_run(a.work, production, "production")
    text = log.read_text()
    if rc or "test result: ok." not in text:
        print(text[-3000:])
        print("STARTUP LAYOUT FAIL: production")
        return 1
    print("STARTUP LAYOUT OK " + re.search(r"test result: ok\. (\d+) passed", text).group(1) + " host tests", flush=True)
    if a.mutants:
        bad = []
        for name, pairs, expect in MUTANTS:
            source = production
            for old, new in pairs:
                if source.count(old) != 1:
                    print(f"STARTUP LAYOUT FAIL: mutant {name}: anchor not found exactly once")
                    return 1
                source = source.replace(old, new, 1)
            rc, log = build_and_run(a.work, source, name)
            verdict = subprocess.run([sys.executable, "-I", str(ROOT / "scripts/mutant_verdict.py"), "cargo", "--log", str(log),
                                      "--rc", str(rc), "--expect", expect], capture_output=True, text=True)
            print(f"{name}: {verdict.stdout.strip()}", flush=True)
            if verdict.returncode != 0:
                bad.append(name)
        if bad:
            print("STARTUP LAYOUT FAIL: mutants not KILLED: " + ", ".join(bad))
            return 1
        print(f"STARTUP LAYOUT MUTANTS OK {len(MUTANTS)}/{len(MUTANTS)} killed by their named tests")
    return 0


if __name__ == "__main__":
    sys.exit(main())
