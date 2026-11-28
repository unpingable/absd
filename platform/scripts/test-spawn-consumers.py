#!/usr/bin/env python3
"""The spawn unit's consumers against a scripted runtime (SPAWN-UNIT-DESIGN
§6): sbase xargs and env with their patches applied, linked with the real
ABSD unit (cports/spawn/absd_spawn.c, absd_spawn_path.c) and the mock hooks
of cports/spawn/tests/consumer-mock.c, on the host. Each scenario checks the
tool's status, a fragment of its stderr, and the runtime calls it made: that
a refused or failed spawn stops the run with no further construction, that
xargs batches at the runtime's argument bound (32 after argv[0]), that the
child's argv[0] is the path found and never travels as an argument, that an
environment past the bounds is refused before any runtime call with the
unit's reason, that every spawn asks for crash-record INHERIT (#231) inside
its construction scope, and the status mapping (127, 126, 125, 124, 123, the child's
own status for env) on the unit's translated errno. Then mutants of the
patched sources, each of which a scenario must reject.

usage: test-spawn-consumers.py --work DIR [--cc CC]
The staged sbase tree is $ABSD_USERLAND_UPSTREAM/sbase (scripts/stage-userland.sh)."""
import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UNIT = ROOT / "cports/spawn"
CPP = ["-D_DEFAULT_SOURCE", "-D_NETBSD_SOURCE", "-D_BSD_SOURCE", "-D_XOPEN_SOURCE=700", "-D_FILE_OFFSET_BITS=64"]
NUMBERS = "".join(f"{i}\n" for i in range(1, 41))
BIG_ENV = {f"V{i:02d}": str(i) for i in range(31)}
# name, tool, argv after the tool, stdin, MOCK, environment additions,
# status, stderr fragment, expected runtime-call lines (in order; "spawn"
# lines matched by prefix).
SCENARIOS = (
    ("xargs-refused-stops", "xargs", ["-n", "1", "/bin/t"], "a b c", "refuse:8", {}, 126,
     "/bin/t: Exec format error", ["account", "begin", "inherit", "spawn /bin/t argc=1 [a]", "finish",
                                   "failed_start"]),
    ("xargs-infra-mid-batch", "xargs", ["-n", "1", "/bin/t"], "a b c", "exit:0,refuse:2003", {}, 125,
     "/bin/t: argument list or environment too large to spawn",
     ["account", "begin", "inherit", "spawn /bin/t argc=1 [a]", "finish", "wait",
      "account", "begin", "inherit", "spawn /bin/t argc=1 [b]", "finish", "failed_start"]),
    ("xargs-finish-refused", "xargs", ["/bin/t"], "a", "finish:5", {}, 125, "/bin/t: Input/output error",
     ["account", "begin", "inherit", "spawn /bin/t argc=1 [a]", "finish", "end_intent", "wait"]),
    ("xargs-faulted", "xargs", ["-n", "1", "/bin/t"], "a b", "fault:14", {}, 125, "/bin/t: terminated (fault 14)",
     ["account", "begin", "inherit", "spawn /bin/t argc=1 [a]", "finish", "wait"]),
    ("xargs-killed", "xargs", ["-n", "1", "/bin/t"], "a b", "kill:3", {}, 125, "/bin/t: terminated (killed 3)",
     ["account", "begin", "inherit", "spawn /bin/t argc=1 [a]", "finish", "wait"]),
    ("xargs-255-stops", "xargs", ["-n", "1", "/bin/t"], "a b", "exit:255", {}, 124, "",
     ["account", "begin", "inherit", "spawn /bin/t argc=1 [a]", "finish", "wait"]),
    ("xargs-child-127-counts", "xargs", ["-n", "1", "/bin/t"], "a b", "exit:127,exit:0", {}, 123, "",
     ["account", "begin", "inherit", "spawn /bin/t argc=1 [a]", "finish", "wait",
      "account", "begin", "inherit", "spawn /bin/t argc=1 [b]", "finish", "wait"]),
    ("xargs-account", "xargs", ["/bin/t"], "a", "account:0", {}, 125,
     "/bin/t: cannot run commands here: process accounting is not enabled (accounted FSD profile required)",
     ["account"]),
    # An environment past the runtime's bounds (MOCK, MOCK_LOG and 31 more):
    # refused before any runtime call, with the unit's reason, not
    # "insufficient argument space".
    ("xargs-environment-too-large", "xargs", ["/bin/t"], "a", "", BIG_ENV, 125, "/bin/t: Argument list too long",
     []),
    ("xargs-not-found", "xargs", ["no-such-tool"], "a", "", {}, 127, "no-such-tool: not found", []),
    # A search error other than not found (the name overflows the search
    # buffer): 125, named, and no runtime call.
    ("xargs-name-too-long", "xargs", ["x" * 4100], "a", "", {}, 125, ": File name too long", []),
    ("xargs-batches-at-bound", "xargs", ["/bin/t"], NUMBERS, "", {}, 0, "",
     ["account", "begin", "inherit", "spawn /bin/t argc=32 " + " ".join(f"[{i}]" for i in range(1, 33)),
      "finish", "wait", "account", "begin", "inherit",
      "spawn /bin/t argc=8 " + " ".join(f"[{i}]" for i in range(33, 41)), "finish", "wait"]),
    ("xargs-child-null-stdin", "xargs", ["-n", "1", "/bin/t"], "a b", "", {}, 0, "",
     ["account", "begin", "inherit", "spawn /bin/t argc=1 [a] stdin=0 stdout=2 stderr=2", "finish", "wait",
      "account", "begin", "inherit", "spawn /bin/t argc=1 [b] stdin=0 stdout=2 stderr=2", "finish", "wait"]),
    # A kernel without INHERIT: refused, nothing spawned, the run stops.
    ("xargs-inherit-unsupported", "xargs", ["-n", "1", "/bin/t"], "a b", "inherit:0", {}, 125,
     "/bin/t: crash-record inheritance not supported by this kernel", ["account", "begin", "inherit", "finish"]),
    ("env-inherit-unsupported", "env", ["/bin/t"], "", "inherit:0", {}, 126,
     "/bin/t: crash-record inheritance not supported by this kernel", ["account", "begin", "inherit", "finish"]),
    ("env-refused", "env", ["/bin/t", "x"], "", "refuse:2012", {}, 126, "/bin/t: not a regular file",
     ["account", "begin", "inherit", "spawn /bin/t argc=1 [x]", "finish", "failed_start"]),
    ("env-faulted", "env", ["/bin/t"], "", "fault:6", {}, 125, "/bin/t: terminated (fault 6)",
     ["account", "begin", "inherit", "spawn /bin/t argc=0", "finish", "wait"]),
    ("env-status", "env", ["/bin/t"], "", "exit:7", {}, 7, "",
     ["account", "begin", "inherit", "spawn /bin/t argc=0 stdin=2 stdout=2 stderr=2", "finish", "wait"]),
    ("env-name-too-long", "env", ["x" * 4100], "", "", {}, 126, ": File name too long", []),
    ("env-account", "env", ["/bin/t"], "", "account:2", {}, 126,
     "/bin/t: cannot run commands here: process accounting is not enabled (accounted FSD profile required)",
     ["account"]),
    ("env-environment-too-large", "env", ["/bin/t"], "", "", BIG_ENV, 126, "/bin/t: Argument list too long", []),
    # The name as given is for messages; the child's argv[0] is the path
    # found (the runtime names it), so the spawn carries only the operands.
    ("xargs-path-search", "xargs", ["t", "-x"], "a", "", {"PATH": "@BIN@"}, 0, "",
     ["account", "begin", "inherit", "spawn @BIN@/t argc=2 [-x] [a]", "finish", "wait"]),
    ("env-path-search", "env", ["t", "-x"], "", "refuse:2", {"PATH": "@BIN@"}, 127, "t: No such file or directory",
     ["account", "begin", "inherit", "spawn @BIN@/t argc=1 [-x]", "finish", "failed_start"]),
    ("env-builds-environ", "env", ["-i", "A=1", "B=2", "A=3", "/bin/t"], "", "", {"KEEP": "no"}, 0, "",
     ["account", "begin", "inherit", "spawn /bin/t argc=0 envc=2 {A=3} {B=2}", "finish", "wait"]),
    ("env-unset", "env", ["-u", "DROP", "-u", "MOCK", "-u", "MOCK_LOG", "/bin/t"], "", "", {"DROP": "x", "KEEP": "y"}, 0, "",
     ["account", "begin", "inherit", "spawn /bin/t argc=0 envc=1 {KEEP=y}", "finish", "wait"]),
)
# Mutants of the patched sources: (name, file, anchor, replacement, scenario that must reject it).
MUTANTS = (
    ("xargs-stop-rule-skipped", "xargs.c", "ABSD_SPAWN_RUNTIME_ERROR)\n\t\tstop(&r);\n",
     "ABSD_SPAWN_RUNTIME_ERROR)\n\t\t;\n", "xargs-refused-stops"),
    ("xargs-enoexec-not-126", "xargs.c", "e == ENOEXEC || ", "", "xargs-refused-stops"),
    ("xargs-account-unnamed", "xargs.c", "\tif (r->unaccounted) {", "\tif (0) {", "xargs-account"),
    ("xargs-argv0-as-given", "xargs.c", "\tcmd[0] = cmdpath;\n", "", "xargs-path-search"),
    ("xargs-oversize-environment-unexplained", "xargs.c", "if (!searcherr && !fits(i, NULL)) {", "if (0) {",
     "xargs-environment-too-large"),
    ("xargs-child-127-as-failed-start", "xargs.c", "\t\tif (r.detail == 255)\n",
     "\t\tif (r.detail == 126 || r.detail == 127)\n\t\t\texit(r.detail);\n\t\tif (r.detail == 255)\n",
     "xargs-child-127-counts"),
    ("xargs-runtime-bound-ignored", "xargs.c", "(!Iflag && !fits(i, arg))", "0", "xargs-batches-at-bound"),
    ("xargs-stdin-inherited", "xargs.c", "\tq.null_stdin = 1;\n", "", "xargs-child-null-stdin"),
    ("xargs-killed-continues", "xargs.c", "\t\texit(125);\n\t}\n}", "\t\tbreak;\n\t}\n}", "xargs-killed"),
    ("env-fault-as-status", "env.c", "\t\t\treturn 125;\n", "\t\t\treturn (int)r.detail;\n", "env-faulted"),
    ("env-error-as-127", "env.c", "\"\");\n\t\t\treturn e == ENOENT ? 127 : 126;", "\"\");\n\t\t\treturn 127;",
     "env-refused"),
    ("xargs-search-errors-all-127", "xargs.c", "exit(searcherr == ENOENT ? 127 : 125);", "exit(127);",
     "xargs-name-too-long"),
    ("env-search-errors-all-127", "env.c", "strerror(e));\n\t\t\treturn e == ENOENT ? 127 : 126;",
     "strerror(e));\n\t\t\treturn 127;", "env-name-too-long"),
    ("env-account-unnamed", "env.c", "\t\tif (r.unaccounted) {", "\t\tif (0) {", "env-account"),
    ("env-argv0-as-given", "env.c", "\t\targv[0] = path;\n", "", "env-path-search"),
    ("env-null-stdin", "env.c", "\t\tq.crash_record = absd_spawn_crash_follow;\n",
     "\t\tq.crash_record = absd_spawn_crash_follow;\n\t\tq.null_stdin = 1;\n", "env-status"),
    ("xargs-crash-record-off", "xargs.c", "q.crash_record = absd_spawn_crash_follow;",
     "q.crash_record = ABSD_SPAWN_CRASH_OFF;", "xargs-path-search"),
    ("env-crash-record-off", "env.c", "q.crash_record = absd_spawn_crash_follow;",
     "q.crash_record = ABSD_SPAWN_CRASH_OFF;", "env-path-search"),
)


def sh(cmd, **kw):
    subprocess.run([str(c) for c in cmd], check=True, **kw)


def stage(work, up):
    """The staged sbase sources, both patches applied (as build-userland.sh
    applies them), and sbase's libutil/libutf compiled once."""
    src = work / "src"
    shutil.copytree(up, src)
    for p in [src, *src.rglob("*")]:
        p.chmod(p.stat().st_mode | 0o200)
    for name in ("xargs-spawn.patch", "env-spawn.patch"):
        with open(ROOT / "userland/patches" / name, "rb") as patch:
            sh(["patch", "-d", src, "-p1", "--quiet", "--no-backup-if-mismatch"], stdin=patch)
    return src


def build(cc, src, tool, source, out):
    libs = [p for d in ("libutil", "libutf") for p in sorted((src / d).glob("*.c"))]
    sh([cc, "-O1", *CPP, f"-I{ROOT / 'userland/include'}", f"-I{src}", f"-I{UNIT}", f"-I{ROOT / 'c/include'}",
        "-w", source, *libs, UNIT / "absd_spawn.c", UNIT / "absd_spawn_path.c", ROOT / "c/libabs/errno_map.c",
        UNIT / "tests/consumer-mock.c",
        "-o", out])


def run(binary, scenario, work):
    name, tool, args, stdin, mock, extra, status, fragment, calls = scenario
    log = work / f"{name}.log"
    # @BIN@: a directory holding a regular file t, for the PATH search.
    bindir = work / "bin"
    bindir.mkdir(exist_ok=True)
    (bindir / "t").write_text("")
    extra = {k: v.replace("@BIN@", str(bindir)) for k, v in extra.items()}
    calls = [c.replace("@BIN@", str(bindir)) for c in calls]
    env = {"MOCK": mock, "MOCK_LOG": str(log), **extra}
    r = subprocess.run([f"/bin/{tool}", *args], executable=str(binary), input=stdin.encode(), env=env,
                       capture_output=True, timeout=10)
    got = log.read_text().splitlines() if log.exists() else ["(no log)"]
    # A spawn line carries the environment too; compare it in full only
    # when the expectation names it.
    def match(want, line):
        if want.startswith("spawn ") and "envc=" not in want:
            if " stdin=" in want:
                return line.split(" envc=")[0] + " stdin=" + line.rsplit(" stdin=", 1)[1] == want
            return line.split(" envc=")[0] == want
        if want.startswith("spawn ") and " stdin=" not in want:
            return line.split(" stdin=", 1)[0] == want
        return line == want
    ok = (r.returncode == status and fragment.encode() in r.stderr and len(got) == len(calls)
          and all(match(w, g) for w, g in zip(calls, got)))
    detail = f"status {r.returncode} (want {status}), stderr {r.stderr!r}, calls {got}"
    return ok, detail


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--work", type=Path, required=True)
    p.add_argument("--cc", default="cc")
    a = p.parse_args()
    up = Path(os.environ.get("ABSD_USERLAND_UPSTREAM", ROOT.parent / "upstream"))
    version = next(line.split("\t")[1] for line in (ROOT / "userland/PIN").read_text().splitlines()
                   if line.startswith("sbase\t"))
    staged = up / "sbase/src" / f"sbase-{version}"
    if not (staged / "xargs.c").is_file():
        print(f"SPAWN CONSUMERS FAIL: no staged sbase at {staged} (scripts/stage-userland.sh)")
        return 1
    if a.work.exists():
        # The staged tree is read-only; its copy is made writable before
        # patching, but a run stopped before that leaves it read-only.
        for q in [a.work, *a.work.rglob("*")]:
            if q.is_dir() and not q.is_symlink():
                q.chmod(q.stat().st_mode | 0o700)
        shutil.rmtree(a.work)
    a.work.mkdir(parents=True)
    src = stage(a.work, staged)
    binaries = {}
    for tool in ("xargs", "env"):
        binaries[tool] = a.work / tool
        build(a.cc, src, tool, src / f"{tool}.c", binaries[tool])
    failed = []
    for scenario in SCENARIOS:
        ok, detail = run(binaries[scenario[1]], scenario, a.work)
        if not ok:
            failed.append(f"{scenario[0]}: {detail}")
    if failed:
        print("SPAWN CONSUMERS FAIL:\n" + "\n".join(failed))
        return 1
    print(f"spawn consumers: {len(SCENARIOS)}/{len(SCENARIOS)} scenarios passed")
    by_name = {s[0]: s for s in SCENARIOS}
    for name, file, anchor, replacement, catcher in MUTANTS:
        text = (src / file).read_text()
        if text.count(anchor) != 1:
            print(f"SPAWN CONSUMERS FAIL: mutant {name}: anchor not found exactly once")
            return 1
        directory = a.work / "mutants" / name
        directory.mkdir(parents=True)
        (directory / file).write_text(text.replace(anchor, replacement, 1))
        binary = directory / file.removesuffix(".c")
        build(a.cc, src, file.removesuffix(".c"), directory / file, binary)
        ok, _ = run(binary, by_name[catcher], directory)
        if ok:
            print(f"SPAWN CONSUMERS FAIL: mutant {name} survived {catcher}")
            return 1
        print(f"RED {name}: caught by {catcher}", flush=True)
    print(f"SPAWN CONSUMERS OK {len(SCENARIOS)} scenarios, {len(MUTANTS)} mutants rejected")
    return 0


if __name__ == "__main__":
    sys.exit(main())
