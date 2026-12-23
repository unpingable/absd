#!/usr/bin/env python3
"""The spawn unit and its three consumers against the REAL runtime hooks
(outbox 2215, 2330, 2345; ABI audit 2026-11-17, route A).

What is real: the runtime's own process.rs, construction.rs, broker.rs,
staged_image.rs, startup_delivery.rs and outcome_pc.rs, and broker/src/lib.rs
(the startup encoder and parser), built into a static library
(tests/fixtures/spawn_runtime.rs.in) whose C hooks the real ABSD unit calls;
make (pdpmake with pd_process.c), xargs and env (sbase, both patches applied)
are the real consumer sources, every C file compiled against the kit's
Picolibc errno numbering (sys/errno.h; strerror from Picolibc's own table and
the kit's hook), as on the target, so a caller that compares a kernel number
with a libc macro fails here as it does there.

What is substituted (process_construction.rs.in's stub layer, unchanged
except as noted): every syscall, scripted per scenario with kernel numbers
(account mode, construction, attach and commit, waits and outcomes, pipe
reads and their timeouts, closes, end intent); cwd lookup and normalisation;
FSD planning, channels, publication and lifecycle callbacks; image storage
(a synthetic 128-byte image; the open can be scripted to refuse); timed
helper I/O; the runtime's internal ticks (fixed at 0) and the exported C
tick hook (one tick per call). No child executes: the argv oracle is the
startup record the runtime emits, decoded by its own parser, not a child's
reconstructed argv, and captured output is scripted bytes. This is
parent-side integration evidence, not native execution; the make-capture
userland cases' host pins are the restricted stub's refusal, and their
native outcome is a prediction (userland/divergences.tsv).

For each error class, the table below states the raw number the kernel or
runtime returns, the errno it must become, and what each consumer must show:
exit status, stderr, stdout, and the runtime calls (the startup record the
child receives, decoded by the runtime's own parser; whether any runtime
call was made at all). Then mutants, each of which some scenario must turn
RED: argv[0] passed as an argument, the timeout compared with a libc
ETIMEDOUT, the bounds left to the runtime, the unaccounted flag dropped, the
translation bypassed at each return path the real runtime can reach (the
others are the make trace oracle's: scripts/test-process-trace.py), and
crash-record INHERIT (#231) dropped, asked for outside the construction
scope, or not requested by a consumer.

Crash-record INHERIT: every spawn of make, xargs and env must reach the
kernel's construct call (SYS 52) with SPAWN_CRASH_RECORD_INHERIT and never
SPAWN_CRASH_RECORD; on a kernel whose INHERIT probe says no, the spawn is
refused (#231 decision B, item 6) and nothing is constructed; a spawn
refused before construction asks nothing. Whether the child then has capture is the kernel's decision.

The cwd invariant absd_spawn.h relies on (the runtime's current directory is
always "/" or valid_cwd, so the bound check reserves it at full length) is
checked twice: structurally in runtime/src/cwd.rs (the slot is private to
that module; get() only reads it, defaulting to "/"; set(), its only
writer, stores nothing valid_cwd refuses), and behaviourally by compiling
broker/src/lib.rs and exercising valid_cwd (non-empty, absolute, at most
MAX_CWD, no NUL, no empty, "." or ".." component). Mutants of each rule
must fail the check.

usage: test-spawn-runtime.py --work DIR [--cc CC] [--mutants]
Reads, as scripts/check-all.sh lays them out: the kit's sys/errno.h under
${ABSD_CKIT_BUILD:-../ckit-build}/kit, Picolibc's strerror.c under
${ABSD_PICOLIBC_PREFIX:-../picolibc}/src (build-picolibc.sh extracts the
pinned tarball there; else that tarball in dl/, checked against
c/picolibc/PIN), and the staged sbase under
${ABSD_USERLAND_UPSTREAM:-../upstream} (stage-userland.sh)."""
import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UNIT = ROOT / "cports/spawn"
PORT = ROOT / "cports/pdpmake"
RUNTIME = {
    'PROCESS': 'runtime/src/process.rs', 'CONSTRUCTION': 'runtime/src/construction.rs',
    'STAGED_IMAGE': 'runtime/src/staged_image.rs', 'STARTUP_DELIVERY': 'runtime/src/startup_delivery.rs',
    'CHILD_ENDPOINTS': 'runtime/src/child_endpoints.rs', 'SESSION': 'runtime/src/session.rs',
    'FOREGROUND': 'runtime/src/foreground.rs', 'KEYBOARD_WIRE': 'runtime/src/keyboard_wire.rs',
    'NETCHAN': 'runtime/src/netchan.rs', 'TERMINAL': 'runtime/src/terminal.rs',
    'DISPLAY_LABEL': 'runtime/src/display_label_wire.rs', 'OUTCOME_PC': 'runtime/src/outcome_pc.rs',
    'CRASH_RECORD': 'runtime/src/crash_record.rs',
    'PROCESS_PROFILE': 'runtime/src/process_profile.rs',
}
CPP = ["-D_GNU_SOURCE", "-D_DEFAULT_SOURCE", "-D_XOPEN_SOURCE=700", "-D_FILE_OFFSET_BITS=64"]
SHELL = "/bin/absd-sh"
BIG_ENV = {f"V{i:02d}": str(i) for i in range(31)}
# A slash-containing path one byte past the program-name bound (1024,
# parse_startup): small record, so only the name's own bound refuses it.
LONG_NAME = "/" + "a" * 1024
INHERIT_FLAG, CRASH_FLAG, INHERIT_PROBE = 1 << 39, 1 << 38, 0x43525349
MANY_MACROS = [f"M{i:02d}={i}" for i in range(33)]


def hexs(text):
    return text.encode().hex()


def braced(text, marker):
    start = text.index(marker)
    at = text.index('{', start)
    depth, end = 1, at + 1
    while depth:
        depth += (text[end] == '{') - (text[end] == '}')
        end += 1
    return text[start:end]


def sh(cmd, **kw):
    subprocess.run([str(c) for c in cmd], check=True, **kw)


def runtime_library(work):
    """The real hooks as a static library: process_construction.rs.in's stub
    layer up to its first test helper, with the real broker.rs in place of
    its stub, the kernel stub of spawn_runtime.rs.in in place of its own,
    and an image open the script can refuse."""
    layer = (ROOT / "tests/fixtures/process_construction.rs.in").read_text()
    layer = layer[:layer.index("fn run(accounted:bool)")]
    for name, path in RUNTIME.items():
        layer = layer.replace(f"@{name}@", str(ROOT / path))
    layer = layer.replace(braced(layer, "unsafe fn syscall3("), "")
    stub = "mod broker {pub const SPAWN_NO_BROKER:i64=-2000;pub fn installed()->bool{false}}"
    assert layer.count(stub) == 1
    layer = layer.replace(stub, f'#[path="{ROOT / "runtime/src/broker.rs"}"] mod broker;')
    opened = "*super::OPENED.lock().unwrap()=Some(path.to_vec());Ok(Self)}"
    assert layer.count(opened) == 1
    layer = layer.replace(opened, "*super::OPENED.lock().unwrap()=Some(path.to_vec());"
                                  "match super::knob_open(){Some(code)=>Err(code),None=>Ok(Self)}}")
    source = work / "spawn_runtime.rs"
    source.write_text(layer + (ROOT / "tests/fixtures/spawn_runtime.rs.in").read_text())
    broker = work / "libabsd_broker.rlib"
    sh(["rustc", "--edition=2024", "--crate-type=rlib", "--crate-name", "absd_broker",
        ROOT / "broker/src/lib.rs", "-o", broker])
    library = work / "libspawn_runtime.a"
    sh(["rustc", "--edition=2024", "--crate-type=staticlib", "--crate-name", "spawn_runtime", "-A", "warnings",
        "--extern", f"absd_broker={broker}", source, "-o", library])
    return library


def picolibc_errno(work):
    """-include shim: this libc's errno numbers (the kit's sys/errno.h) and
    strerror text (Picolibc's table, then the kit's hook: ESTALE, else
    "Unknown error N")."""
    header = Path(os.environ.get("ABSD_CKIT_BUILD", ROOT.parent / "ckit-build")) / "kit/include/sys/errno.h"
    defines = re.findall(r"^#define\s+(E[A-Z0-9]+)\s+(\d+)\b", header.read_text(), re.M)
    numbers = {name: int(value) for name, value in defines}
    prefix = Path(os.environ.get("ABSD_PICOLIBC_PREFIX", ROOT.parent / "picolibc"))
    source = prefix / "src/libc/string/strerror.c"
    if source.is_file():
        table = source.read_text()
    else:
        # A prefix without its extracted source: the pinned tarball itself.
        _, version, sha, url = next(line.split()[:4] for line in (ROOT / "c/picolibc/PIN").read_text().splitlines()
                                    if line.split()[:1] == ["picolibc"])
        tarball = prefix / "dl" / url.rsplit("/", 1)[1]
        if hashlib.sha256(tarball.read_bytes()).hexdigest() != sha:
            raise SystemExit(f"SPAWN RUNTIME FAIL: {tarball} is not the pinned Picolibc {version}")
        with tarfile.open(tarball) as archive:
            member = next(m for m in archive.getmembers() if m.name.endswith("/libc/string/strerror.c"))
            table = archive.extractfile(member).read().decode()
    texts = {}
    for name, text in re.findall(r'\[(E[A-Z0-9]+)\]\s*=\s*"([^"]*)"', table):
        if name in numbers and numbers[name] not in texts:
            texts[numbers[name]] = text
    texts.setdefault(numbers["ESTALE"], "Stale file handle")
    shim = work / "picolibc-errno.h"
    shim.write_text("#include <errno.h>\n" + "".join(f"#undef {n}\n#define {n} {v}\n" for n, v in defines) +
                    "char *absd_picolibc_strerror(int);\n#define strerror absd_picolibc_strerror\n")
    table_c = work / "picolibc-strerror.c"
    table_c.write_text("#include <stdio.h>\nchar *absd_picolibc_strerror(int e)\n{\n"
                       "    static char unknown[32];\n    switch (e) {\n" +
                       "".join(f'    case {v}: return (char *)"{t}";\n' for v, t in sorted(texts.items())) +
                       '    default: snprintf(unknown, sizeof(unknown), "Unknown error %d", e);\n'
                       "        return unknown;\n    }\n}\n")
    return shim, table_c, numbers


class Builder:
    def __init__(self, a, work):
        self.a, self.work = a, work
        self.objects = {}
        (work / "objects").mkdir()
        self.library = runtime_library(work)
        self.shim, self.strerror, self.errno = picolibc_errno(work)
        up = Path(os.environ.get("ABSD_USERLAND_UPSTREAM", ROOT.parent / "upstream"))
        version = next(line.split("\t")[1] for line in (ROOT / "userland/PIN").read_text().splitlines()
                       if line.startswith("sbase\t"))
        staged = up / "sbase/src" / f"sbase-{version}"
        self.sbase = work / "sbase"
        shutil.copytree(staged, self.sbase)
        for p in [self.sbase, *self.sbase.rglob("*")]:
            p.chmod(p.stat().st_mode | 0o200)
        for name in ("xargs-spawn.patch", "env-spawn.patch"):
            with open(ROOT / "userland/patches" / name, "rb") as patch:
                sh(["patch", "-d", self.sbase, "-p1", "--quiet", "--no-backup-if-mismatch"], stdin=patch)

    def link(self, out, sources, includes, unit=UNIT / "absd_spawn.c", extra_sources=()):
        common = [self.a.cc, "-O1", "-w", *CPP, "-include", self.shim, f"-I{ROOT / 'c/include'}", f"-I{UNIT}",
                  *[f"-I{i}" for i in includes]]
        inputs = [*sources, *extra_sources, unit, UNIT / "absd_spawn_path.c", ROOT / "c/libabs/errno_map.c",
                  ROOT / "tests/fixtures/spawn_runtime_init.c", self.strerror]
        objects = []
        for source in inputs:
            # Each mutant has its own source path. The shim and include
            # options must also match before reusing an unchanged object.
            key = (tuple(common), source)
            if key not in self.objects:
                obj = self.work / "objects" / f"{len(self.objects)}.o"
                sh([*common, "-c", source, "-o", obj])
                self.objects[key] = obj
            objects.append(self.objects[key])
        sh([self.a.cc, *objects, self.library, "-lpthread", "-ldl", "-lm", "-o", out])

    def tool(self, name, out, unit=UNIT / "absd_spawn.c", source=None):
        if name == "make":
            sources = sorted((PORT / "upstream").glob("*.c")) + [PORT / "pd_metadata.c", source or PORT / "pd_process.c"]
            self.link(out, sources, [PORT / "upstream", PORT], unit)
        else:
            libs = [p for d in ("libutil", "libutf") for p in sorted((self.sbase / d).glob("*.c"))]
            self.link(out, [source or self.sbase / f"{name}.c", *libs],
                      [ROOT / "userland/include", self.sbase], unit)
        return out


MAKEFILE_EVAL = "X != echo hi\nall:\n\techo $(X)\n"
MAKEFILE_RECIPE = "all:\n\techo recipe-ok\n"


def scenarios(numbers):
    """name, tool, argv, stdin, Makefile, SPAWN_RT, extra environment, status,
    stderr fragments, stdout fragment, runtime-call expectation. The runtime
    calls: "none" (no syscall at all), "unconstructed" (calls, but no
    construct), or a list of (name, args) startup records, in order."""
    n = numbers
    unaccounted = ("process accounting is not enabled (accounted FSD profile required); "
                   "run the command directly from the session shell")
    recipe = (SHELL, ["-e", "-c", "echo recipe-ok", "pdpmake"])
    rows = [
        # The read timeout (-110) is not an error: make's captured evaluation
        # gets its output through timeouts before, between and after.
        ("timeout-is-not-an-error", "make", ["-r", "all"], "", MAKEFILE_EVAL,
         "reads=T,T,D" + hexs("hi\n") + ",T,Z", {}, 0, [], "echo hi",
         [(SHELL, ["-c", "echo hi", "pdpmake"]), (SHELL, ["-e", "-c", "echo hi", "pdpmake"])]),
        # A read error: -75, EOVERFLOW.
        ("read-error", "make", ["-r", "all"], "", MAKEFILE_EVAL, "reads=E-75", {}, 2,
         [f"evaluation command unavailable (non-exit outcome: Value too large for defined data type, "
          f"error {n['EOVERFLOW']}/-75 cleanup 0/0 pending 0 child 0)"], None,
         [(SHELL, ["-c", "echo hi", "pdpmake"])]),
        # The end intent refused (-95): the cleanup error, child kept.
        ("intent-error", "make", ["-r", "all"], "", MAKEFILE_EVAL, "reads=E-75;intent=-95", {}, 2,
         [f"error {n['EOVERFLOW']}/-75 cleanup {n['ENOTSUP']}/-95 pending 1 child 9223372036854776585)"], None,
         [(SHELL, ["-c", "echo hi", "pdpmake"])]),
        # The reap after the intent refused (-116, a stale token: ESTALE, not
        # the ETIMEDOUT that Picolibc also numbers 116).
        ("reap-error", "make", ["-r", "all"], "", MAKEFILE_EVAL, "reads=E-75;waits=E-116", {}, 2,
         [f"error {n['EOVERFLOW']}/-75 cleanup {n['ESTALE']}/-116 pending 1"], None,
         [(SHELL, ["-c", "echo hi", "pdpmake"])]),
        # Closing the output after a failure refused.
        ("close-error-on-failure", "make", ["-r", "all"], "", MAKEFILE_EVAL, "reads=E-75;close=-116", {}, 2,
         [f"error {n['EOVERFLOW']}/-75 cleanup {n['ESTALE']}/-116 pending 1 child 0)"], None,
         [(SHELL, ["-c", "echo hi", "pdpmake"])]),
        # Closing the output after EOF refused: the error itself, and the
        # cleanup's own retry refused again, so the reader stays pending.
        ("close-error-after-eof", "make", ["-r", "all"], "", MAKEFILE_EVAL,
         "reads=D" + hexs("hi\n") + ",Z;close=-116", {}, 2,
         [f"evaluation command unavailable (non-exit outcome: Stale file handle, error {n['ESTALE']}/-116 "
          f"cleanup {n['ESTALE']}/-116 pending 1 child 0)"], None, [(SHELL, ["-c", "echo hi", "pdpmake"])]),
        # Not accounted: no child here, said why (outbox 2020).
        ("unaccounted-make", "make", ["-r", "all"], "", MAKEFILE_RECIPE, "account=0", {}, 2,
         [f"cannot run recipes on this kernel: {unaccounted}"], None, "unconstructed"),
        ("account-error-make", "make", ["-r", "all"], "", MAKEFILE_RECIPE, "account=-116", {}, 2,
         [f"recipe not started: Stale file handle (detail 0 error {n['ESTALE']}/-116 cleanup 0/0 pending 0"], None,
         "unconstructed"),
        ("environment-too-large-make", "make", ["-r", *MANY_MACROS, "all"], "", MAKEFILE_RECIPE, "", {}, 2,
         [f"recipe not started: Arg list too long (detail 0 error {n['E2BIG']}/0 cleanup 0/0"], None, "none"),
        ("wait-error-make", "make", ["-r", "all"], "", MAKEFILE_RECIPE, "waits=E-116", {}, 2,
         [f"recipe runtime error: Stale file handle (detail 0 error {n['ESTALE']}/-116 cleanup 0/0 pending 0"],
         None, [recipe]),
        ("construct-refused-make", "make", ["-r", "all"], "", MAKEFILE_RECIPE, "fail=52:-38", {}, 2,
         [f"recipe runtime error: Function not implemented (detail 0 error {n['ENOSYS']}/-38 cleanup 0/0"],
         None, "unconstructed"),
        ("not-a-file-make", "make", ["-r", "all"], "", MAKEFILE_RECIPE, "open=-21", {}, 2,
         [f"recipe runtime error: not a regular file (detail 0 error {n['EACCES']}/-2012 cleanup 0/0"],
         None, "unconstructed"),
        ("recipe-argv-make", "make", ["-r", "all"], "", MAKEFILE_RECIPE, "", {}, 0, [], "echo recipe-ok",
         [recipe]),
        # A kernel without INHERIT: refused, never ignored; nothing constructed.
        ("inherit-declined-make", "make", ["-r", "all"], "", MAKEFILE_RECIPE, "inherit=0", {}, 2,
         [f"recipe not started: crash-record inheritance not supported by this kernel (detail 0 error "
          f"{n['ENOTSUP']}/0 cleanup 0/0 pending 0"], None, "unconstructed"),
        # Codex review of fbf5ba74: the name's own bound, before construction.
        ("name-too-long-make", "make", ["-r", "all"], "", f"SHELL = {LONG_NAME}\n" + MAKEFILE_RECIPE, "", {}, 2,
         [f"recipe not started: File or path name too long (detail 0 error {n['ENAMETOOLONG']}/0 cleanup 0/0 pending 0"],
         None, "none"),
    ]
    for tool, refused, ok in (("xargs", 125, 0), ("env", 126, 0)):
        argv = ["t", "-x"]
        found = ("@BIN@/t", ["-x", "a"] if tool == "xargs" else ["-x"])
        stdin = "a" if tool == "xargs" else ""
        rows += [
            (f"argv-{tool}", tool, argv, stdin, None, "", {"PATH": "@BIN@"}, ok, [], None, [found]),
            (f"unaccounted-{tool}", tool, argv, stdin, None, "account=0", {"PATH": "@BIN@"}, refused,
             [f"t: cannot run commands here: {unaccounted}"], None, "unconstructed"),
            (f"account-error-{tool}", tool, argv, stdin, None, "account=-116", {"PATH": "@BIN@"}, refused,
             ["t: Stale file handle"], None, "unconstructed"),
            (f"environment-too-large-{tool}", tool, argv, stdin, None, "", {"PATH": "@BIN@", **BIG_ENV}, refused,
             ["t: Arg list too long"], None, "none"),
            (f"wait-error-{tool}", tool, argv, stdin, None, "waits=E-116", {"PATH": "@BIN@"}, refused,
             ["t: Stale file handle"], None, [found]),
            (f"construct-refused-{tool}", tool, argv, stdin, None, "fail=52:-38", {"PATH": "@BIN@"}, refused,
             ["t: Function not implemented"], None, "unconstructed"),
            (f"not-a-file-{tool}", tool, argv, stdin, None, "open=-21", {"PATH": "@BIN@"}, 126,
             ["t: not a regular file"], None, "unconstructed"),
            (f"not-an-image-{tool}", tool, argv, stdin, None, "fail=50:-8", {"PATH": "@BIN@"}, 126,
             ["t: Exec format error"], None, "unconstructed"),
            (f"exit-status-{tool}", tool, argv, stdin, None, "waits=X7", {"PATH": "@BIN@"},
             123 if tool == "xargs" else 7, [], None, [found]),
            (f"name-too-long-{tool}", tool, [LONG_NAME], stdin, None, "", {}, refused,
             [f"{LONG_NAME}: File or path name too long"], None, "none"),
            (f"inherit-declined-{tool}", tool, argv, stdin, None, "inherit=0", {"PATH": "@BIN@"}, refused,
             ["t: crash-record inheritance not supported by this kernel"], None, "unconstructed"),
        ]
    return rows


def run(binary, row, work):
    name, tool, argv, stdin, makefile, script, extra, status, fragments, stdout, calls = row
    cwd = work / "run" / name
    if cwd.exists():
        shutil.rmtree(cwd)
    (cwd / "bin").mkdir(parents=True)
    (cwd / "bin/t").write_text("")
    bindir = str(cwd / "bin")
    if makefile is not None:
        (cwd / "Makefile").write_text(makefile)
    log = cwd / "runtime.log"
    env = {"SPAWN_RT": script, "SPAWN_RT_LOG": str(log),
           **{k: v.replace("@BIN@", bindir) for k, v in extra.items()}}
    r = subprocess.run([f"/bin/{tool}", *argv], executable=str(binary), input=stdin.encode(), env=env, cwd=cwd,
                       capture_output=True, timeout=30)
    err, out = r.stderr.decode(errors="replace"), r.stdout.decode(errors="replace")
    lines = log.read_text().splitlines() if log.exists() else []
    startups = []
    for line in lines:
        m = re.fullmatch(r"startup name=(\w*) args=\[([\w,]*)\] env=\[([\w,]*)\]", line)
        if m:
            startups.append((bytes.fromhex(m[1]).decode(), [bytes.fromhex(x).decode() for x in m[2].split(",") if x]))
    problems = []
    # Crash-record INHERIT on every construct (SYS 52 with a request).
    inherit = "inherit=0" not in script.split(";")
    probes = [line for line in lines if line == f"sys 52 0 0 {INHERIT_PROBE}"]
    for line in lines:
        m = re.fullmatch(r"sys 52 (\d+) (\d+) (\d+)", line)
        if m and m[1] != "0":
            flags = int(m[2])
            if flags & CRASH_FLAG or bool(flags & INHERIT_FLAG) != inherit:
                problems.append(f"construct flags {flags:#x}: INHERIT {'missing' if inherit else 'sent'}")
            if not probes:
                problems.append("constructed without asking for INHERIT")
    if not inherit and any(re.fullmatch(r"sys 52 [1-9]\d* \d+ \d+", line) for line in lines):
        problems.append("constructed after INHERIT was declined")
    if script.startswith("account=") and probes:
        problems.append("INHERIT asked for before construction began")
    if r.returncode != status:
        problems.append(f"status {r.returncode}, want {status}")
    problems += [f"stderr lacks {f!r}" for f in fragments if f not in err]
    if stdout is not None and stdout not in out:
        problems.append(f"stdout lacks {stdout!r}")
    if calls == "none":
        if lines:
            problems.append(f"runtime called: {lines[:3]}")
    elif calls == "unconstructed":
        if not any(line.startswith("sys 58 ") for line in lines):
            problems.append("account mode never asked")
        if startups:
            problems.append(f"a child was started: {startups}")
    else:
        want = [(p.replace("@BIN@", bindir), args) for p, args in calls]
        if startups != want:
            problems.append(f"startup records {startups}, want {want}")
    return problems, f"status {r.returncode}; stderr {err.strip()[-300:]!r}; stdout {out.strip()[-120:]!r}"


# The cwd invariant (absd_spawn.h, "the cwd is not the caller's"): the
# runtime's working directory is "/" or what valid_cwd accepts. Structural,
# in runtime/src/cwd.rs: the slot (CWD, slot()) is private to that module, so
# the compiler keeps every other module out; inside it the slot is only read
# by get(), whose default is "/", and only written by set(), which stores
# nothing valid_cwd refuses. Behavioural, against broker/src/lib.rs compiled
# as the runtime compiles it: valid_cwd itself accepts only a non-empty
# absolute path of at most MAX_CWD bytes in normal form (no NUL, no empty,
# "." or ".." component).
CWD_SOURCE = "runtime/src/cwd.rs"
CWD_MUTANTS = (
    ("cwd-default-empty", 'slot().as_deref().unwrap_or(b"/")', 'slot().as_deref().unwrap_or(b"")'),
    ("set-unchecked", "    if !absd_broker::valid_cwd(&directory) {\n        return false;\n    }\n", ""),
    ("slot-public", "\nfn slot()", "\npub(crate) fn slot()"),
    ("static-public", "\nstatic CWD:", "\npub(crate) static CWD:"),
    ("second-writer", "\n/// `path` as an absolute path",
     "\npub(crate) fn clear() {\n    *slot() = None;\n}\n\n/// `path` as an absolute path"),
)
VALID_CWD_MUTANTS = (
    ("valid-cwd-empty-accepted", "if cwd.is_empty() || cwd.len()", "if cwd.len()"),
    ("valid-cwd-unbounded", "cwd.len() > MAX_CWD || ", ""),
    ("valid-cwd-relative", "cwd[0] != b'/' || ", ""),
    ("valid-cwd-nul", " || cwd.contains(&0) {", " {"),
    ("valid-cwd-empty-component", "!part.is_empty() && part", "part"),
    ("valid-cwd-dot", 'part != b"." && ', ""),
    ("valid-cwd-dotdot", ' && part != b".."', ""),
)
VALID_CWD_CASES = r"""
fn main() {
    use absd_broker::{valid_cwd, MAX_CWD};
    let long = |n: usize| { let mut v = vec![b'/']; v.extend(std::iter::repeat_n(b'a', n - 1)); v };
    assert_eq!(MAX_CWD, 1024);
    for ok in [&b"/"[..], b"/a", b"/a/b", b"/a.b/..c/...", &long(MAX_CWD)] {
        assert!(valid_cwd(ok), "refused {:?}", String::from_utf8_lossy(ok));
    }
    for bad in [&b""[..], b"a", b"ab", b"ab/c", b"/a/", b"//a", b"/a//b", b"/./a", b"/a/.", b"/../a",
                b"/a/..", b"/a\0b", &long(MAX_CWD + 1)] {
        assert!(!valid_cwd(bad), "accepted {:?}", String::from_utf8_lossy(bad));
    }
    println!("valid_cwd ok");
}
"""


def cwd_structure(cwd):
    """Problems with the structural half of the cwd invariant in cwd.rs."""
    problems = []
    if not re.search(r"^static CWD: Global = ", cwd, re.M) or not re.search(r"^struct Global\(", cwd, re.M):
        problems.append("the cwd slot is not private to cwd.rs")
    if not re.search(r"^fn slot\(\) -> &'static mut Option<Vec<u8>> \{", cwd, re.M):
        problems.append("slot() is not private to cwd.rs")
    if cwd.count("CWD.") != 1:
        problems.append("CWD is reached other than through slot()")
    get = braced(cwd, "pub fn get()")
    put = braced(cwd, "pub(crate) fn set(directory: Vec<u8>) -> bool")
    if not re.fullmatch(r"[^{]*\{\s*slot\(\)\.as_deref\(\)\.unwrap_or\(b\"/\"\)\s*\}", get):
        problems.append('get() is not a read of the slot defaulting to "/"')
    if not re.fullmatch(r"[^{]*\{\s*if !absd_broker::valid_cwd\(&directory\) \{\s*return false;\s*\}\s*"
                        r"\*slot\(\) = Some\(directory\);\s*true\s*\}", put):
        problems.append("set() stores a cwd valid_cwd has not accepted")
    if cwd.count("slot()") != 1 + get.count("slot()") + put.count("slot()"):
        problems.append("slot() is used outside its definition, get() and set()")
    return problems


def valid_cwd_behaviour(work, broker_text):
    """Problems with valid_cwd, compiled from broker_text and exercised."""
    work.mkdir(parents=True, exist_ok=True)
    source, main = work / "broker.rs", work / "valid_cwd.rs"
    source.write_text(broker_text)
    main.write_text(VALID_CWD_CASES)
    try:
        sh(["rustc", "--edition=2024", "--crate-type=rlib", "--crate-name", "absd_broker", "-A", "warnings",
            source, "-o", work / "libabsd_broker.rlib"], capture_output=True)
        sh(["rustc", "--edition=2024", "-A", "warnings", "--extern",
            f"absd_broker={work / 'libabsd_broker.rlib'}", main, "-o", work / "valid_cwd"], capture_output=True)
    except subprocess.CalledProcessError as e:
        return [f"does not compile: {e.stderr.decode(errors='replace')[-200:]}"]
    r = subprocess.run([str(work / "valid_cwd")], capture_output=True, text=True)
    return [] if r.returncode == 0 else [r.stderr.strip().splitlines()[0] if r.stderr.strip() else "failed"]

# Mutants: (name, file ("unit", or a consumer's patched source), anchor,
# replacement, the scenario that must reject it).
MUTANTS = (
    ("whole-argv", "unit", "    const char *const *arg = q->argv + 1;\n    size_t argc = q->argc - 1;",
     "    const char *const *arg = q->argv;\n    size_t argc = q->argc;", "recipe-argv-make"),
    ("timeout-as-libc-etimedout", "unit", "count != ABSD_RUNTIME_TIMEOUT", "count != -ETIMEDOUT",
     "timeout-is-not-an-error"),
    ("bounds-left-to-runtime", "unit",
     "    if ((r.error_number = absd_spawn_check(q->path, q->argv, q->argc)))\n        return r;\n"
     "    int64_t status = __absd_std_process_account_mode();",
     "    int64_t status = __absd_std_process_account_mode();", "environment-too-large-make"),
    ("unaccounted-unflagged", "unit", "        r.unaccounted = 1;\n", "", "unaccounted-make"),
    ("name-unbounded", "unit", "    if (name > ABSD_SPAWN_MAX_NAME)\n        return ENAMETOOLONG;\n", "",
     "name-too-long-make"),
    ("account-untranslated", "unit",
     "    if (status < 0) {\n        runtime_error(&r, status);\n        return r;\n    }\n    if (status != 1) {",
     "    if (status < 0) {\n        r.error_number = (int)-status;\n        return r;\n    }\n    if (status != 1) {",
     "account-error-xargs"),
    ("spawn-untranslated", "unit", "        runtime_error(&r, started);", "        r.error_number = (int)-started;",
     "construct-refused-env"),
    ("intent-untranslated", "unit", "        if (status < 0)\n            runtime_cleanup(&r, status);\n        else {",
     "        if (status < 0)\n            r.cleanup_error = (int)-status;\n        else {", "intent-error"),
    ("reap-untranslated", "unit", "                if (status < 0 || status > 1) {\n                    runtime_cleanup(&r, status);",
     "                if (status < 0 || status > 1) {\n                    r.cleanup_error = (int)-status;",
     "reap-error"),
    ("close-on-failure-untranslated", "unit", "            if (!r.cleanup_error)\n                runtime_cleanup(&r, status);",
     "            if (!r.cleanup_error)\n                r.cleanup_error = (int)-status;", "close-error-on-failure"),
    ("read-untranslated", "unit", "                return fail(r, 0, count);",
     "                return fail(r, (int)-count, 0);", "read-error"),
    ("wait-untranslated", "unit", "            } else if (status < 0 || status > 1)\n                return fail(r, 0, status);",
     "            } else if (status < 0 || status > 1)\n                return fail(r, (int)-status, 0);",
     "wait-error-xargs"),
    ("close-after-eof-untranslated", "unit", "        if (status < 0)\n            return fail(r, 0, status);\n        owned.output = 0;",
     "        if (status < 0)\n            return fail(r, (int)-status, 0);\n        owned.output = 0;",
     "close-error-after-eof"),
    # Crash-record INHERIT (#231).
    ("inherit-dropped", "unit", "    if (q->crash_record == ABSD_SPAWN_CRASH_INHERIT) {\n        int64_t inherit",
     "    if (0) {\n        int64_t inherit", "recipe-argv-make"),
    ("inherit-declined-proceeds", "unit", "        if (inherit != 1) {", "        if (inherit < 0) {",
     "inherit-declined-make"),
    ("inherit-before-account", "unit", "    int64_t status = __absd_std_process_account_mode();\n",
     "    if (q->crash_record == ABSD_SPAWN_CRASH_INHERIT)\n"
     "        (void)__absd_std_process_crash_record_inherit_next_child();\n"
     "    int64_t status = __absd_std_process_account_mode();\n", "unaccounted-make"),
    ("make-crash-record-off", "pd_process.c", ".crash_record = absd_spawn_crash_follow",
     ".crash_record = ABSD_SPAWN_CRASH_OFF", "recipe-argv-make"),
    ("xargs-crash-record-off", "xargs.c", "q.crash_record = absd_spawn_crash_follow;",
     "q.crash_record = ABSD_SPAWN_CRASH_OFF;", "argv-xargs"),
    ("env-crash-record-off", "env.c", "q.crash_record = absd_spawn_crash_follow;",
     "q.crash_record = ABSD_SPAWN_CRASH_OFF;", "argv-env"),
    ("xargs-argv0-as-given", "xargs.c", "\tcmd[0] = program.path;\n", "", "argv-xargs"),
    ("env-argv0-as-given", "env.c", "\t\targv[0] = program.path;\n", "", "argv-env"),
)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--work", type=Path, required=True)
    p.add_argument("--cc", default="cc")
    p.add_argument("--mutants", action="store_true")
    a = p.parse_args()
    if a.work.exists():
        for q in [a.work, *a.work.rglob("*")]:
            if q.is_dir() and not q.is_symlink():
                q.chmod(q.stat().st_mode | 0o700)
        shutil.rmtree(a.work)
    a.work.mkdir(parents=True)
    cwd = (ROOT / CWD_SOURCE).read_text()
    broker = (ROOT / "broker/src/lib.rs").read_text()
    problems = cwd_structure(cwd) + valid_cwd_behaviour(a.work / "cwd", broker)
    if problems:
        print("SPAWN RUNTIME FAIL: cwd invariant: " + "; ".join(problems))
        return 1
    if a.mutants:
        for name, anchor, replacement in CWD_MUTANTS:
            if cwd.count(anchor) != 1:
                print(f"SPAWN RUNTIME FAIL: cwd mutant {name}: anchor not found exactly once")
                return 1
            if not cwd_structure(cwd.replace(anchor, replacement)):
                print(f"SPAWN RUNTIME FAIL: cwd mutant {name} survived")
                return 1
        for name, anchor, replacement in VALID_CWD_MUTANTS:
            if braced(broker, "pub fn valid_cwd").count(anchor) != 1:
                print(f"SPAWN RUNTIME FAIL: valid_cwd mutant {name}: anchor not found exactly once in valid_cwd")
                return 1
            function = braced(broker, "pub fn valid_cwd")
            mutated = broker.replace(function, function.replace(anchor, replacement))
            if not valid_cwd_behaviour(a.work / "cwd" / name, mutated):
                print(f"SPAWN RUNTIME FAIL: valid_cwd mutant {name} survived")
                return 1
        print(f"spawn runtime: cwd invariant holds; {len(CWD_MUTANTS) + len(VALID_CWD_MUTANTS)} cwd mutants "
              "rejected", flush=True)
    b = Builder(a, a.work)
    binaries = {tool: b.tool(tool, a.work / tool) for tool in ("make", "xargs", "env")}
    rows = scenarios(b.errno)
    failed = []
    for row in rows:
        problems, detail = run(binaries[row[1]], row, a.work)
        if problems:
            failed.append(f"{row[0]}: {'; '.join(problems)} ({detail})")
    if failed:
        print("SPAWN RUNTIME FAIL:\n" + "\n".join(failed))
        return 1
    print(f"spawn runtime: {len(rows)}/{len(rows)} scenarios passed against the real hooks "
          f"(Picolibc numbering: ETIMEDOUT {b.errno['ETIMEDOUT']}, ESTALE {b.errno['ESTALE']})", flush=True)
    if a.mutants:
        by_name = {row[0]: row for row in rows}
        unit_text = (UNIT / "absd_spawn.c").read_text()
        for name, file, anchor, replacement, catcher in MUTANTS:
            row = by_name[catcher]
            text = (unit_text if file == "unit" else (PORT / file).read_text() if file == "pd_process.c"
                    else (b.sbase / file).read_text())
            if text.count(anchor) != 1:
                print(f"SPAWN RUNTIME FAIL: mutant {name}: anchor not found exactly once")
                return 1
            directory = a.work / "mutants" / name
            directory.mkdir(parents=True)
            changed = directory / ("absd_spawn.c" if file == "unit" else file)
            changed.write_text(text.replace(anchor, replacement, 1))
            binary = directory / row[1]
            try:
                if file == "unit":
                    b.tool(row[1], binary, unit=changed)
                else:
                    b.tool(row[1], binary, source=changed)
            except subprocess.CalledProcessError:
                print(f"SPAWN RUNTIME FAIL: mutant {name} does not compile")
                return 1
            problems, _ = run(binary, row, directory)
            if not problems:
                print(f"SPAWN RUNTIME FAIL: mutant {name} survived {catcher}")
                return 1
            print(f"RED {name}: caught by {catcher} ({problems[0][:100]})", flush=True)
        print(f"SPAWN RUNTIME MUTANTS OK {len(MUTANTS)}/{len(MUTANTS)} rejected")
    print(f"SPAWN RUNTIME OK {len(rows)} scenarios" + (f", {len(MUTANTS)} mutants rejected" if a.mutants else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
