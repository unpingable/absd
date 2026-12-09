#!/usr/bin/env python3
"""The private Linux L2 kernel ABI exists only on x86_64 with `linux-l1`.

Calls 70-77 (thread pointer, declared spawn, supervision) and the declared
LINUX child state are private development interfaces. This guard holds the
source to that: each dispatch arm and each implementing item is compiled only
on x86_64 with `linux-l1`; every other kernel answers them as unknown calls.
An ungated arm then cannot compile, because what it would call is absent.
Mutants prove that dropping any one gate is rejected here.
"""
import pathlib
import re
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
# All L2 entry points are x86_64-only, including native declared images.
X86_GATE = '#[cfg(all(feature = "linux-l1", target_arch = "x86_64"))]'
STAGED_GATE = '#[cfg(all(not(absd_host_fixture), feature = "linux-l1", target_arch = "x86_64"))]'
CALLS = {
    "SYS_THREAD_POINTER": 70,
    "SYS_SUPERVISED_THREAD_POINTER": 71,
    "SYS_SPAWN_DECLARED_BEGIN": 72,
    "SYS_SPAWN_DECLARED_LOAD": 73,
    "SYS_SPAWN_DECLARED_COMMIT": 74,
    "SYS_SPAWN_DECLARED_ABORT": 75,
    "SYS_REGION_MUTATION": 76,
    "SYS_SUPERVISED_MEMORY": 77,
}
# (file, item anchor, attribute required on the line above it)
ITEMS = [
    ("src/foreign.rs", "pub fn declared_state(", X86_GATE),
    ("src/syscalls.rs", '#[path = "syscalls/supervision.rs"]', X86_GATE),
    ("src/syscalls/staged_spawn.rs", "pub(super) unsafe fn declared_call(", STAGED_GATE),
    ("src/syscalls/staged_spawn.rs", "unsafe fn declared_inner(", STAGED_GATE),
    ("src/syscalls/staged_spawn.rs", "unsafe fn begin_declared_with_probe(", STAGED_GATE),
    ("src/sched_staged.rs", "pub(crate) struct DeclaredUnpublished {", STAGED_GATE),
    ("src/sched_staged.rs", "pub(crate) unsafe fn begin_declared(", STAGED_GATE),
    ("src/sched_staged.rs", "pub(crate) unsafe fn complete_declared(", STAGED_GATE),
    ("src/sched.rs", "pub(crate) unsafe fn construct_declared(", X86_GATE),
]


class Refused(Exception):
    pass


def numbers(abi):
    for name, number in CALLS.items():
        if not re.search(rf"^pub const {name}: u64 = {number};$", abi, re.M):
            raise Refused(f"{name} is no longer call {number}")


def dispatch_arms(source):
    """Every arm of the dispatcher that names a private call is gated."""
    lines = source.splitlines()
    pattern = re.compile(r"^\s*(\|\s*)?absd_kernel::syscall::(SYS_\w+)\b")
    seen = set()
    for index, line in enumerate(lines):
        match = pattern.match(line)
        if not match or match.group(2) not in CALLS:
            continue
        first = index
        while lines[first].lstrip().startswith("|"):
            first -= 1
        if lines[first - 1].strip() != X86_GATE:
            raise Refused(f"dispatch arm for {match.group(2)} is not gated on linux-l1")
        seen.add(match.group(2))
    if seen != set(CALLS):
        raise Refused(f"dispatch arms changed: missing {sorted(set(CALLS) - seen)}")
    # No private call may be reached by its literal number either.
    for number in CALLS.values():
        if re.search(rf"^\s*{number} =>", source, re.M):
            raise Refused(f"literal dispatch arm for call {number}")


def items(sources):
    for path, anchor, gate in ITEMS:
        lines = sources[path].splitlines()
        hits = [index for index, line in enumerate(lines) if line.strip() == anchor.strip()]
        if len(hits) != 1:
            raise Refused(f"{path}: anchor changed: {anchor}")
        if not "\n".join(lines[:hits[0]]).rstrip().endswith(gate):
            raise Refused(f"{path}: {anchor} is not gated on linux-l1")


def state(foreign):
    body = re.search(r"pub fn declared_state\([^)]*\) -> Result<ForeignState, i64> \{(.*?)\n\}\n", foreign, re.S)
    if not body:
        raise Refused("missing declared_state")
    if "if smp_enabled {\n        return Err(crate::syscall::ERROR_NOT_IMPLEMENTED);" not in body.group(1):
        raise Refused("declared_state creates a LINUX child under user SMP")


def smp(staged, dispatch):
    """Declared BEGIN and SPAWN_LINUX ask the same SMP question."""
    if "crate::syscalls::user_smp_enabled()," not in staged:
        raise Refused("declared BEGIN does not pass the live SMP state")
    if "absd_kernel::foreign::spawn_state(flags, user_smp_enabled())" not in dispatch:
        raise Refused("SPAWN_LINUX does not use the shared SMP state")


def probes(handler, supervision):
    """Test-build injections are armed per caller and cannot assert."""
    for text, name in ((handler, "DECLARED_QUOTA"), (supervision, "MUTATION_FAIL")):
        if f"static mut {name}: absd_kernel::injection::OneShot<MAX_PROCESSES>" not in text:
            raise Refused(f"{name} is not a per-caller one-shot injection")
    call = item(handler, "pub(super) unsafe fn declared_call(")
    if "assert!" in call or "armed.arm(current, caller.pid, arg0);" not in call:
        raise Refused("the allocation probe can panic or acts before its caller's next call")
    if call.index("if !caller.may_spawn {") > call.index("armed.arm(current, caller.pid, arg0);"):
        raise Refused("the allocation probe is armed before the spawn right is checked")
    if "armed.arm(current, pid, handle);" not in supervision or "armed.take(current, pid)" not in supervision:
        raise Refused("the mutation probe does not use its caller's process slot")


def guard(sources):
    numbers(sources["abi/src/syscall.rs"])
    dispatch_arms(sources["src/syscalls.rs"])
    items(sources)
    state(sources["src/foreign.rs"])
    smp(sources["src/sched_staged.rs"], sources["src/syscalls.rs"])
    probes(sources["src/syscalls/staged_spawn.rs"], sources["src/syscalls/supervision.rs"])


def mutants(sources):
    cases = []
    dispatch = sources["src/syscalls.rs"]
    for name in ("SYS_SPAWN_DECLARED_BEGIN", "SYS_THREAD_POINTER", "SYS_SUPERVISED_THREAD_POINTER",
                 "SYS_REGION_MUTATION", "SYS_SUPERVISED_MEMORY"):
        gated = f"{X86_GATE}\n                absd_kernel::syscall::{name}"
        assert dispatch.count(gated) == 1, name
        cases.append((f"ungated-{name}", "src/syscalls.rs",
                      dispatch.replace(gated, f"absd_kernel::syscall::{name}")))
    cases.append(("literal-arm", "src/syscalls.rs",
                  dispatch.replace("                SYS_YIELD => {", "                72 => 0,\n                SYS_YIELD => {", 1)))
    for path, anchor, gate in ITEMS:
        text = sources[path]
        gated = f"{gate}\n{anchor}"
        assert text.count(gated) == 1, (path, anchor)
        cases.append((f"ungated-item-{anchor.split('(')[0].split()[-1]}", path, text.replace(gated, anchor)))
    foreign = sources["src/foreign.rs"]
    assert foreign.count("    if smp_enabled {\n        return Err(crate::syscall::ERROR_NOT_IMPLEMENTED);") == 1
    cases.append(("declared-linux-under-smp", "src/foreign.rs",
                  foreign.replace("    if smp_enabled {\n        return Err(crate::syscall::ERROR_NOT_IMPLEMENTED);",
                                  "    if false && smp_enabled {\n        return Err(crate::syscall::ERROR_NOT_IMPLEMENTED);")))
    staged = sources["src/sched_staged.rs"]
    assert staged.count("crate::syscalls::user_smp_enabled(),") == 1
    cases.append(("declared-begin-assumes-one-cpu", "src/sched_staged.rs",
                  staged.replace("crate::syscalls::user_smp_enabled(),", "false,")))
    handler = sources["src/syscalls/staged_spawn.rs"]
    arm = "            armed.arm(current, caller.pid, arg0);"
    assert handler.count(arm) == 1
    cases.append(("probe-asserts-on-repeat", "src/syscalls/staged_spawn.rs",
                  handler.replace(arm, "            assert!(armed.take(current, caller.pid).is_none());\n" + arm)))
    cases.append(("probe-sets-a-global-ceiling", "src/syscalls/staged_spawn.rs",
                  handler.replace(arm, "            unsafe { crate::vm::frames() }.set_quota(Some(arg0 as usize));")))
    for name, path, text in cases:
        assert text != sources[path], name
        try:
            guard(dict(sources, **{path: text}))
        except Refused:
            continue
        raise SystemExit(f"mutant accepted: {name}")
    return len(cases)


def item(source, anchor):
    start = source.index(anchor)
    end = source.index("{", start) + 1
    depth = 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[start:end]


def probe_scope(sources):
    handler = sources["src/syscalls/staged_spawn.rs"]
    constants = re.findall(r"^pub const (?:SYS_SPAWN_DECLARED_\w+|SPAWN_DECLARED_\w+|SPAWN_INITIAL_STACK_\w+|ERROR_\w+):[^;]+;", sources["abi/src/syscall.rs"], re.M)
    begin = item(handler, "unsafe fn begin_declared_with_probe(")
    inner = item(handler, "unsafe fn declared_inner(")
    assert inner.count("begin_declared_with_probe(current, declaration)") == 1
    assert "staged::begin_declared(" not in inner
    assert "begin_declared_with_probe(" not in inner[inner.index("SYS_SPAWN_DECLARED_LOAD =>"):]
    source = (ROOT / "tests/linux-l2-probe-scope.rs.in").read_text()
    for marker, value in {
        "@INJECTION@": str(ROOT / "src/injection.rs"),
        "@CONSTANTS@": "\n".join(constants),
        "@CALL@": item(handler, "pub(super) unsafe fn declared_call("),
        "@BEGIN@": begin,
    }.items():
        source = source.replace(marker, value)
    (ROOT / "build").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="l2-probe-", dir=ROOT / "build") as temp:
        path = pathlib.Path(temp)
        (path / "probe.rs").write_text(source)
        subprocess.run(("rustc", "--edition=2024", "--test", "--cfg", 'feature="spawn-image-rollback-test"', str(path / "probe.rs"), "-o", str(path / "probe")), check=True)
        subprocess.run((str(path / "probe"),), check=True)


def main():
    paths = {"abi/src/syscall.rs", "src/syscalls.rs", "src/foreign.rs", "src/syscalls/supervision.rs"} | {
        path for path, _, _ in ITEMS
    }
    sources = {path: (ROOT / path).read_text() for path in paths}
    guard(sources)
    probe_scope(sources)
    refused = mutants(sources)
    if "--source-only" not in sys.argv:
        for features in ((), ("--features", "linux-l1")):
            subprocess.run(("cargo", "test", "--lib", "-p", "absd-kernel", *features, "foreign::tests::declared_"),
                           cwd=ROOT, check=True)
    print(f"LINUX L2 ABI GATE OK calls=70-77 opt-in=linux-l1 mutants-refused={refused}")


if __name__ == "__main__":
    main()
