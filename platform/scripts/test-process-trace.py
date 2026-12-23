#!/usr/bin/env python3
"""make's process adapter against its trace oracle (SPAWN-UNIT-DESIGN P1, P2).

P1: cports/pdpmake/tests/process.c, built with and without ASan/UBSan, passes
all 24 process-controls.py scenarios. P2: cports/pdpmake/tests/process-trace.c,
built under ASan/UBSan, writes every runtime ABI call and both results for
each scenario; the concatenation must equal process-trace.expected byte for
byte. --record rewrites the expected file (only from an adapter whose
behaviour is the reference)."""
import argparse
import difflib
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PORT = ROOT / "cports/pdpmake"
EXPECTED = PORT / "tests/process-trace.expected"
# The 24 process-controls.py scenarios, then the 13 the mock never reached,
# then the request and environment edges.
SCENARIOS = (
    "exit7", "fault", "killed", "ignored", "account0", "closing", "begin-refusal",
    "start-refusal", "failed-intent", "failed-wait", "finish-refusal", "wait-refusal",
    "capture", "eof-before-exit", "exit-before-eof", "limit", "over-limit", "nul",
    "read-error", "close-error", "empty", "no-eof", "unexpected-outcome",
    "bit63-clear", "ends2", "ends4", "recipe-output-handle", "eval-no-handle",
    "intent-timeout", "failed-start-timeout", "failed-start-zero", "failed-start-negative",
    "reap-kind0", "reap-kind4", "account2", "einval-bare", "einval-relative",
    "einval-command", "env33", "env-dup", "env-empty", "arg4000",
    # Every recipe inherits stdin, stdout and stderr; make-null-stdin must change it.
    "stdio-inherit",
    # Two errors compete: the first cleanup error and the spawn error must win.
    "eval-wait-refusal", "failed-start-negative-finish",
    # A finish refusal after a refused start with no child: the cleanup error.
    "failed-start-zero-finish",
)
# SPAWN-UNIT-DESIGN P2 mutants, applied to cports/spawn/absd_spawn.c. Each must
# change the trace (or crash, or run away); the first scenario that differs is
# recorded. Mutant 6 is split: the first-error guard in fail() is unreachable
# with a different error, so the reachable "first wins" rules are mutated.
MUTANTS = (
    ("failed-start-not-owned",
     "owned.token = failed[0];\n            owned.failed_start = 1;",
     "owned.token = failed[0];"),
    ("cleanup-start-reread",
     "uint64_t start = __absd_std_ticks();\n            for (;;) {",
     "for (;;) {\n                uint64_t start = __absd_std_ticks();"),
    ("no-poison-after-clean-cleanup",
     "owned.poisoned = 1;",
     "owned.poisoned = owned.token != 0 || owned.output != 0;"),
    ("ends-unchecked",
     "if (!(owned.token & (1ull << 63)) || ends[2] || ends[4] ||",
     "if (!(owned.token & (1ull << 63)) ||"),
    # The bounds are checked before any runtime call (ABI audit mismatch 2):
    # without the check, env33 and env-dup reach construction and poison.
    ("bounds-unchecked",
     "    if ((r.error_number = absd_spawn_check(q->path, q->argv, q->argc)))\n        return r;\n"
     "    int64_t status = __absd_std_process_account_mode();",
     "    int64_t status = __absd_std_process_account_mode();"),
    # argv[0] is the runtime's to deliver (the path): passing the whole argv
    # gives the shell its own path as $0's script (test host, outbox 2215).
    ("whole-argv",
     "    const char *const *arg = q->argv + 1;\n    size_t argc = q->argc - 1;",
     "    const char *const *arg = q->argv;\n    size_t argc = q->argc;"),
    # Crash-record INHERIT (#231): every make child asks for it, in scope.
    ("inherit-dropped",
     "    if (q->crash_record == ABSD_SPAWN_CRASH_INHERIT) {\n        int64_t inherit",
     "    if (0) {\n        int64_t inherit"),
    ("close-error-overwrites-cleanup-error",
     "            if (!r.cleanup_error)\n                runtime_cleanup(&r, status);",
     "            runtime_cleanup(&r, status);"),
    ("finish-error-overwrites-start-cleanup-error",
     "if (finished < 0 && !r.cleanup_error)",
     "if (finished < 0)"),
    ("partial-output-on-failure",
     "    free(r.output);\n    r.output = NULL;\n    r.output_length = 0;\n    return r;",
     "    return r;"),
    ("nul-accepted",
     "                if (memchr(buf, 0, (size_t)count))\n                    return fail(r, EILSEQ, 0);\n",
     ""),
    ("finish-skipped-on-spawn-failure",
     "int64_t finished = __absd_std_process_construction_finish();",
     "int64_t finished = started < 0 ? 0 : __absd_std_process_construction_finish();"),
    ("intent-after-reap",
     "                owned.token = 0;\n                reaped = 1;",
     "                __absd_std_process_end_intent(owned.token);\n"
     "                owned.token = 0;\n                reaped = 1;"),
    # Outbox 2345: every hook error goes through absd_spawn_errno. These
    # return paths the real runtime cannot reach from the unit
    # (scripts/test-spawn-runtime.py covers the rest), so the trace's native
    # and translated fields catch a bypass here.
    ("begin-untranslated", "        free(args);\n        runtime_error(&r, status);",
     "        free(args);\n        r.error_number = (int)-status;"),
    ("failed-start-untranslated", "        if (status < 0 || status > 1)\n            runtime_cleanup(&r, status);",
     "        if (status < 0 || status > 1)\n            r.cleanup_error = (int)-status;"),
    ("start-finish-untranslated", "        if (finished < 0 && !r.cleanup_error)\n            runtime_cleanup(&r, finished);",
     "        if (finished < 0 && !r.cleanup_error)\n            r.cleanup_error = (int)-finished;"),
    ("finish-untranslated", "    if (finished < 0)\n        return fail(r, 0, finished);",
     "    if (finished < 0)\n        return fail(r, (int)-finished, 0);"),
    ("environment-reversed",
     "env[i][0] = (size_t)environ[i];\n        env[i][1] = strlen(environ[i]);",
     "env[i][0] = (size_t)environ[envc - 1 - i];\n        env[i][1] = strlen(environ[envc - 1 - i]);"),
)
# The scenario each mutant must change first, and how: "trace" (the scenario runs and its trace differs) or
# "exit" (it exits nonzero or times out). A mutant caught any other way is WRONG, not RED: a crash or a
# different scenario does not show that the mutated rule is what the trace checks.
EXPECTED_CATCH = {
    "failed-start-not-owned": ("start-refusal", "trace"),
    "cleanup-start-reread": ("start-refusal", "trace"),
    "no-poison-after-clean-cleanup": ("start-refusal", "trace"),
    "ends-unchecked": ("ends2", "trace"),
    "bounds-unchecked": ("env33", "trace"),
    "whole-argv": ("exit7", "trace"),
    "inherit-dropped": ("exit7", "trace"),
    "close-error-overwrites-cleanup-error": ("eval-wait-refusal", "trace"),
    "finish-error-overwrites-start-cleanup-error": ("failed-start-negative-finish", "trace"),
    "partial-output-on-failure": ("over-limit", "trace"),
    "nul-accepted": ("nul", "trace"),
    "finish-skipped-on-spawn-failure": ("start-refusal", "trace"),
    "intent-after-reap": ("exit7", "trace"),
    "begin-untranslated": ("begin-refusal", "trace"),
    "failed-start-untranslated": ("failed-start-negative", "trace"),
    "start-finish-untranslated": ("failed-start-zero-finish", "trace"),
    "finish-untranslated": ("finish-refusal", "trace"),
    "environment-reversed": ("exit7", "trace"),
    # PD_MUTANTS (pd_process.c), judged by the same rule. make's inherited stdin becomes null: exit7 is the first
    # scenario whose trace changes, and only in its spawn_image stdio word (stdin 2 inherit -> 0 null).
    "make-null-stdin": ("exit7", "trace"),
}
PD_MUTANTS = (
    ("make-null-stdin", ".crash_record = absd_spawn_crash_follow\n    };",
     ".crash_record = absd_spawn_crash_follow,\n        .null_stdin = 1\n    };"),
)
SANITIZE = ["-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-g"]


def adapter_sources():
    """The adapter's translation units: pd_process.c, the shared spawn unit it
    calls, and the kit's errno map the unit translates through."""
    return [PORT / "pd_process.c", ROOT / "cports/spawn/absd_spawn.c", ROOT / "c/libabs/errno_map.c"]


def build(cc, test, out, sanitize, sources):
    include = ["-I" + str(ROOT / "c/include")]
    cmd = [cc, "-std=c99", "-Wall", "-Wextra", "-Werror", *include, *(SANITIZE if sanitize else []),
           str(test), *map(str, sources), "-o", str(out)]
    subprocess.run(cmd, check=True)


def trace(binary, scenarios=SCENARIOS, timeout=20):
    env = {"ASAN_OPTIONS": "detect_leaks=1:abort_on_error=0", "UBSAN_OPTIONS": "print_stacktrace=1"}
    text = []
    for name in scenarios:
        try:
            r = subprocess.run([str(binary), name], capture_output=True, text=True, timeout=timeout, env=env)
        except subprocess.TimeoutExpired:
            return None, f"{name}: TIMEOUT"
        if r.returncode:
            return None, f"{name}: exit {r.returncode}: {r.stderr.strip()[-400:]}"
        text.append(r.stdout)
    return "".join(text), None


def first_difference(expected, actual):
    scenario = None
    for want, got in zip(expected.splitlines(), actual.splitlines()):
        if want.startswith("SCENARIO "):
            scenario = want.split()[1]
        if want != got:
            return scenario
    return scenario


def judge(name, make_binary, expected):
    """One mutant's verdict, in mutant_verdict.py's vocabulary. KILLED only when the scenario EXPECTED_CATCH
    names is the first to change, in the named way. A mutant that does not build gives no test verdict: INVALID,
    never a kill. A different scenario or catch kind (a crash where a trace difference is expected) is WRONG."""
    try:
        binary = make_binary()
    except subprocess.CalledProcessError as error:
        print(f"VERDICT INVALID {name}: build error, not a test failure (exit {error.returncode})", flush=True)
        return False
    caught = None
    for scenario in SCENARIOS:
        text, error = trace(binary, (scenario,), timeout=10)
        want = expected.split(f"SCENARIO {scenario}\n", 1)[1].split("SCENARIO ", 1)[0]
        if error or text != f"SCENARIO {scenario}\n" + want:
            caught = (scenario, "exit" if error else "trace", error)
            break
    if caught and caught[:2] == EXPECTED_CATCH[name]:
        print(f"VERDICT KILLED {name}: caught by {caught[0]} ({caught[1]}), as expected", flush=True)
        return True
    if caught:
        print(f"VERDICT WRONG {name}: caught by {caught[0]} ({caught[1]}{': ' + caught[2] if caught[2] else ''}), "
              f"expected {EXPECTED_CATCH[name][0]} ({EXPECTED_CATCH[name][1]})", flush=True)
        return False
    print(f"VERDICT SURVIVED {name}", flush=True)
    return False


def mutants(cc, work, expected):
    unit = ROOT / "cports/spawn/absd_spawn.c"
    production = unit.read_text()
    pd_production = (PORT / "pd_process.c").read_text()
    survived = []
    names = [name for name, _, _ in MUTANTS + PD_MUTANTS]
    if len(set(names)) != len(names) or set(EXPECTED_CATCH) != set(names):
        raise SystemExit("PROCESS TRACE FAIL: EXPECTED_CATCH must name exactly the MUTANTS and PD_MUTANTS")
    for name, anchor, replacement in MUTANTS:
        if production.count(anchor) != 1:
            raise SystemExit(f"PROCESS TRACE FAIL: mutant {name}: anchor not found exactly once")
        directory = work / "mutants" / name
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "absd_spawn.c").write_text(production.replace(anchor, replacement, 1))
        (directory / "absd_spawn.h").write_bytes((ROOT / "cports/spawn/absd_spawn.h").read_bytes())

        def make_binary(directory=directory):
            binary = directory / "process-trace"
            build(cc, PORT / "tests/process-trace.c", binary, True,
                  [PORT / "pd_process.c", directory / "absd_spawn.c", ROOT / "c/libabs/errno_map.c"])
            return binary
        if not judge(name, make_binary, expected):
            survived.append(name)
    for name, anchor, replacement in PD_MUTANTS:
        if pd_production.count(anchor) != 1:
            raise SystemExit(f"PROCESS TRACE FAIL: mutant {name}: anchor not found exactly once")
        directory = work / "mutants" / name
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "pd_process.h").write_bytes((PORT / "pd_process.h").read_bytes())
        (directory / "absd_spawn.h").write_bytes((ROOT / "cports/spawn/absd_spawn.h").read_bytes())
        mutant = pd_production.replace(anchor, replacement, 1).replace(
            '#include "../spawn/absd_spawn.h"', '#include "absd_spawn.h"')
        (directory / "pd_process.c").write_text(mutant)

        def make_binary(directory=directory):
            binary = directory / "process-trace"
            build(cc, PORT / "tests/process-trace.c", binary, True,
                  [directory / "pd_process.c", unit, ROOT / "c/libabs/errno_map.c"])
            return binary
        if not judge(name, make_binary, expected):
            survived.append(name)
    return survived


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--work", type=Path, required=True)
    p.add_argument("--cc", default="cc")
    p.add_argument("--record", action="store_true")
    p.add_argument("--mutants", action="store_true")
    a = p.parse_args()
    a.work.mkdir(parents=True, exist_ok=True)
    sources = adapter_sources()

    for sanitize in (False, True):
        binary = a.work / ("process-test-asan" if sanitize else "process-test")
        build(a.cc, PORT / "tests/process.c", binary, sanitize, sources)
        r = subprocess.run([sys.executable, "-I", str(PORT / "tests/process-controls.py"), str(binary)],
                           capture_output=True, text=True)
        tail = r.stdout.strip().splitlines()[-1:] or [""]
        if r.returncode:
            print(f"PROCESS TRACE FAIL: P1 mock{' (sanitized)' if sanitize else ''}: {r.stdout}{r.stderr}")
            return 1
        print(f"P1 {'asan+ubsan' if sanitize else 'plain'}: {tail[0]}", flush=True)

    binary = a.work / "process-trace"
    build(a.cc, PORT / "tests/process-trace.c", binary, True, sources)
    text, error = trace(binary)
    if error:
        print(f"PROCESS TRACE FAIL: {error}")
        return 1
    (a.work / "process-trace.actual").write_text(text)
    if a.record:
        EXPECTED.write_text(text)
        print(f"PROCESS TRACE RECORDED {len(SCENARIOS)} scenarios, {len(text.splitlines())} lines")
        return 0
    expected = EXPECTED.read_text()
    if text != expected:
        diff = difflib.unified_diff(expected.splitlines(), text.splitlines(), "expected", "actual", lineterm="", n=2)
        print("\n".join(list(diff)[:60]))
        print(f"PROCESS TRACE FAIL: trace differs from {EXPECTED.relative_to(ROOT)}")
        return 1
    print(f"PROCESS TRACE OK {len(SCENARIOS)} scenarios, {len(text.splitlines())} lines, byte-identical")
    if a.mutants:
        survived = mutants(a.cc, a.work, expected)
        if survived:
            print(f"PROCESS TRACE FAIL: mutants not KILLED (survived, wrong or invalid): {', '.join(survived)}")
            return 1
        total = len(MUTANTS) + len(PD_MUTANTS)
        print(f"PROCESS TRACE MUTANTS OK {total}/{total} rejected")
    return 0


if __name__ == "__main__":
    sys.exit(main())
