#!/usr/bin/env python3
"""The shared spawn unit's own contract (cports/spawn; SPAWN-UNIT-DESIGN §1,
§2, §5, §7; absd_spawn.h), built with and without ASan/UBSan, against mocked
hooks that return the runtime's numbers literally: the path rule, argv[0] as
the path with argv[1..] verbatim, refusals before any runtime call that do not
poison (including a request past the runtime's bounds), the unaccounted flag,
poison after construction begins even with no child, crash_record
OFF/ON/INHERIT (ON refused; INHERIT armed inside the scope, immediately
before spawn_image; a kernel without it refused ENOTSUP, not poisoning; a
hook answer outside 1 or 0 a translated runtime error), and the one errno translation (absd_spawn_errno). Also C12
(the unit handles no display label) and mutants of those rules.

Then the helpers (the PATH search over a real tree in absd_spawn_path.c; the
request check and refusal text every variant shares in absd_spawn.c) and the
host REFERENCE variant (posix_spawn, real children: the same refusals and stop
rule), each with its own mutants. The unit against the REAL runtime hooks is
scripts/test-spawn-runtime.py."""
import argparse
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UNIT = ROOT / "cports/spawn"
SCENARIOS = ("relative-dot", "relative-sub", "relative-up", "argv0-is-path", "argv0-differs", "bare-name",
             "empty-path", "argc-zero", "argv-null", "argv-hole", "crash-invalid",
             "crash-on-unsupported", "crash-inherit-requested", "crash-inherit-unsupported",
             "crash-inherit-hook-error", "crash-inherit-hook-positive",
             "crash-inherit-begin-refused", "crash-inherit-refused-early", "env-bounds", "env-bad-key",
             "account-zero", "account-error", "post-begin-no-child", "post-begin-runtime-code", "session-ceiling",
             "translate")
SANITIZE = ["-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-g"]
MUTANTS = (
    ("bare-name-accepted", "!strchr(q->path, '/')", "!q->path[0]", "bare-name"),
    ("absolute-only", "!strchr(q->path, '/')", "q->path[0] != '/'", "relative-dot"),
    ("crash-on-dropped", "    if (q->crash_record == ABSD_SPAWN_CRASH_ON) {",
     "    if (0) {", "crash-on-unsupported"),
    ("crash-refusal-after-account",
     "    if (q->crash_record == ABSD_SPAWN_CRASH_ON) {\n"
     "        r.error_number = ENOTSUP;\n        return r;\n    }\n"
     "    /* A request past the runtime's bounds would fail after construction\n"
     "       begins, and poison: refuse it here instead. */\n"
     "    if ((r.error_number = absd_spawn_check(q->path, q->argv, q->argc)))\n        return r;\n"
     "    int64_t status = __absd_std_process_account_mode();\n",
     "    if ((r.error_number = absd_spawn_check(q->path, q->argv, q->argc)))\n        return r;\n"
     "    int64_t status = __absd_std_process_account_mode();\n"
     "    if (q->crash_record == ABSD_SPAWN_CRASH_ON) {\n"
     "        r.error_number = ENOTSUP;\n        return r;\n    }\n", "crash-on-unsupported"),
    # INHERIT (#231): asked for, only when asked, inside the scope, reported.
    ("inherit-dropped", "    if (q->crash_record == ABSD_SPAWN_CRASH_INHERIT) {\n        int64_t inherit",
     "    if (0) {\n        int64_t inherit", "crash-inherit-requested"),
    ("inherit-always", "    if (q->crash_record == ABSD_SPAWN_CRASH_INHERIT) {\n        int64_t inherit",
     "    if (1) {\n        int64_t inherit", "argv0-is-path"),
    ("inherit-before-begin",
     "    status = __absd_std_process_construction_begin();\n",
     "    if (q->crash_record == ABSD_SPAWN_CRASH_INHERIT)\n"
     "        (void)__absd_std_process_crash_record_inherit_next_child();\n"
     "    status = __absd_std_process_construction_begin();\n", "crash-inherit-begin-refused"),
    # Kimi on 1fec37a3: a declined INHERIT is refused, never ignored; any
    # other answer is an error, never swallowed.
    ("inherit-declined-proceeds", "        if (inherit != 1) {", "        if (inherit < 0) {",
     "crash-inherit-unsupported"),
    ("inherit-error-swallowed", "        if (inherit != 1) {", "        if (inherit == 0) {",
     "crash-inherit-hook-error"),
    ("inherit-error-as-unsupported", "            if (inherit != 0) {", "            if (inherit > 1) {",
     "crash-inherit-hook-error"),
    ("inherit-positive-accepted", "        if (inherit != 1) {", "        if (inherit <= 0) {",
     "crash-inherit-hook-positive"),
    ("inherit-scope-left-open",
     "            int64_t closed = __absd_std_process_construction_finish();\n            free(env);",
     "            int64_t closed = 0;\n            free(env);", "crash-inherit-unsupported"),
    ("inherit-refusal-poisons", "                return fail(r, 0, 0);\n            }\n            return r;",
     "                return fail(r, 0, 0);\n            }\n            return fail(r, 0, 0);",
     "crash-inherit-unsupported"),
    ("inherit-unexplained", "    if (r->crash_unsupported)\n        return", "    if (0)\n        return",
     "crash-inherit-unsupported"),
    ("argv-hole-accepted", "        if (!argv[i])\n            return EINVAL;\n", "", "argv-hole"),
    # test host 2215: the runtime names the child itself.
    ("argv0-unchecked", "        strcmp(q->argv[0], q->path) ||\n", "", "argv0-differs"),
    ("whole-argv", "    const char *const *arg = q->argv + 1;\n    size_t argc = q->argc - 1;",
     "    const char *const *arg = q->argv;\n    size_t argc = q->argc;", "argv0-is-path"),
    # ABI audit mismatch 2: the bounds before construction, not after.
    ("bounds-unchecked",
     "    if ((r.error_number = absd_spawn_check(q->path, q->argv, q->argc)))\n        return r;\n"
     "    int64_t status = __absd_std_process_account_mode();",
     "    int64_t status = __absd_std_process_account_mode();", "env-bounds"),
    ("unaccounted-unflagged", "        r.unaccounted = 1;\n", "", "account-zero"),
    # ABI audit mismatch 3 / outbox 2345: one translation, every path.
    ("account-error-raw", "    if (status < 0) {\n        runtime_error(&r, status);\n        return r;\n    }\n    if (status != 1) {",
     "    if (status < 0) {\n        r.error_number = (int)-status;\n        return r;\n    }\n    if (status != 1) {",
     "account-error"),
    ("spawn-error-raw", "        runtime_error(&r, started);", "        r.error_number = (int)-started;",
     "post-begin-runtime-code"),
    ("runtime-codes-raw", "    case ABSD_SPAWN_RT_NOT_A_FILE:\n        return EACCES;", "", "translate"),
    ("linux-codes-raw", "absd_errno_from_native((long)native)", "(int)-native", "translate"),
)
PATH_SCENARIOS = ("search-order", "search-empty-element", "search-relative-element", "search-unset",
                  "search-slash", "search-missing", "search-too-long",
                  "resolve-dash", "resolve-header-limit", "resolve-absd-sh", "resolve-flags",
                  "resolve-trim", "resolve-nonregular", "resolve-open-failure", "fits-argc", "fits-envc",
                  "fits-env-entry", "fits-bytes", "fits-invalid", "check-name", "check-env", "reason")
PATH_MUTANTS = (
    ("directory-accepted", "&& S_ISREG(st.st_mode))\n                return 0;",
     ")\n                return 0;", "search-order"),
    ("empty-element-skipped", "const char *dir = len ? p : \".\";", "const char *dir = p;", "search-empty-element"),
    ("unset-is-cwd", "        path = \"/bin\";", "        path = \"\";", "search-unset"),
    ("too-long-stops", "            too_long = 1;", "            return ENAMETOOLONG;", "search-too-long"),
    ("script-dash-unprotected", "if (path[0] == '-')", "if (0)", "resolve-dash"),
    ("script-header-limit-shrunk", "char header[128];", "char header[127];", "resolve-header-limit"),
    ("script-header-limit-grown", "char header[128];", "char header[129];", "resolve-header-limit"),
    ("script-header-limit-ignored", "if (length == (ssize_t)sizeof(header))", "if (0)", "resolve-header-limit"),
    ("script-absd-sh-unsupported", 'sizeof("/bin/absd-sh")', 'sizeof("/bin/sh")', "resolve-absd-sh"),
    ("script-flags-accepted",
     'interpreter == sizeof("/bin/sh") - 1 && !memcmp(start, "/bin/sh", interpreter)',
     'interpreter >= sizeof("/bin/sh") - 1 && !memcmp(start, "/bin/sh", sizeof("/bin/sh") - 1)',
     "resolve-flags"),
    ("script-leading-tab-untrimmed", " || *start == '\\t'", "", "resolve-trim"),
    ("script-trailing-space-untrimmed", "end[-1] == ' ' || ", "", "resolve-trim"),
    ("script-trailing-cr-untrimmed", " || end[-1] == '\\r'", "", "resolve-trim"),
    ("script-nonregular-refused", "|| !S_ISREG(st.st_mode))\n        return 0;",
     "|| !S_ISREG(st.st_mode))\n        return EINVAL;", "resolve-nonregular"),
    ("script-open-failure-refused", "if (fd < 0)\n        return 0;",
     "if (fd < 0)\n        return EINVAL;", "resolve-open-failure"),
)
# The request check and reason text, in absd_spawn.c (every variant).
BOUNDS_MUTANTS = (
    ("name-unbounded", "    if (name > ABSD_SPAWN_MAX_NAME)\n        return ENAMETOOLONG;\n", "", "check-name"),
    ("argv0-counted-in-argc", "argc - 1 > ABSD_SPAWN_MAX_ARGC", "argc > ABSD_SPAWN_MAX_ARGC", "fits-argc"),
    ("argv0-counted-in-bytes", "        if (i)\n            bytes += 2 + strlen(argv[i]);",
     "        bytes += 2 + strlen(argv[i]);", "fits-bytes"),
    ("envc-unbounded", "envc == ABSD_SPAWN_MAX_ENVC || ", "", "fits-envc"),
    ("env-entry-unbounded", " || len > ABSD_SPAWN_MAX_ENV_ENTRY", "", "fits-env-entry"),
    ("roles-not-reserved", "2 * ABSD_SPAWN_ROLE_RESERVE + ", "", "fits-bytes"),
    ("cwd-not-reserved", "(2 + ABSD_SPAWN_MAX_CWD) + ", "", "fits-bytes"),
    ("env-key-unchecked", "        if (!eq || eq == entry)\n            return EINVAL;\n", "", "check-env"),
    ("env-dup-unchecked", "            if (!strncmp(environ[j], entry, key))\n                return EINVAL;\n",
     "            (void)key;\n", "check-env"),
    ("unaccounted-unexplained", "    if (r->unaccounted)\n        return", "    if (0)\n        return", "reason"),
    ("reason-by-errno-only", "    switch (r->native_error) {", "    switch (0) {", "reason"),
)
REFERENCE_SCENARIOS = ("exited", "argv-verbatim", "killed", "argv0-differs", "env-bounds", "bare-name", "argv-hole",
                       "crash-on", "crash-inherit", "capture", "missing", "not-executable")
REFERENCE_MUTANTS = (
    ("spawn-failure-not-poisoning", "    if (error) {\n        poisoned = 1;\n", "    if (error) {\n", "missing"),
    ("signal-as-exit", "    } else {\n        r.state = ABSD_SPAWN_KILLED;",
     "    } else {\n        r.state = ABSD_SPAWN_EXITED;", "killed"),
    ("capture-accepted", " || q->capture_stdout) {", ") {", "capture"),
    ("crash-request-dropped", "    if (q->crash_record != ABSD_SPAWN_CRASH_OFF || q->capture_stdout) {",
     "    if (q->capture_stdout) {", "crash-on"),
    ("crash-inherit-ignored", "    if (q->crash_record != ABSD_SPAWN_CRASH_OFF || q->capture_stdout) {",
     "    if (q->crash_record == ABSD_SPAWN_CRASH_ON || q->capture_stdout) {", "crash-inherit"),
    ("argv0-unchecked", "    if (!valid || strcmp(q->argv[0], q->path)) {", "    if (!valid) {", "argv0-differs"),
    ("bounds-unchecked", "    if ((r.error_number = absd_spawn_check(q->path, q->argv, q->argc)))\n        return r;\n"
     "    char **argv", "    char **argv", "env-bounds"),
)


ERRNO_MAP = ROOT / "c/libabs/errno_map.c"


def build(cc, source, out, sanitize):
    cmd = [cc, "-std=c99", "-Wall", "-Wextra", "-Werror", "-I" + str(ROOT / "c/include"),
           *(SANITIZE if sanitize else []), str(UNIT / "tests/unit.c"), str(source), str(ERRNO_MAP),
           "-o", str(out)]
    subprocess.run(cmd, check=True)


def run(binary, scenario):
    try:
        r = subprocess.run([str(binary), scenario], capture_output=True, text=True, timeout=10,
                           env={"ASAN_OPTIONS": "detect_leaks=1"})
    except subprocess.TimeoutExpired:
        return False
    return r.returncode == 0 and r.stdout == f"{scenario} PASS\n"


def build_helper(cc, test, sources, out, sanitize, defines=()):
    cmd = [cc, "-std=c99", "-Wall", "-Wextra", "-Werror", *defines, *(SANITIZE if sanitize else []),
           str(UNIT / "tests" / test), *map(str, sources), "-o", str(out)]
    subprocess.run(cmd, check=True)


def run_in(binary, scenario, work, extra=()):
    """One scenario in a fresh directory (the path scenarios build a tree in
    it), with an environment holding only ASAN_OPTIONS."""
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    try:
        r = subprocess.run([str(binary), scenario, *extra], capture_output=True, text=True, timeout=10, cwd=work,
                           env={"ASAN_OPTIONS": "detect_leaks=0"})
    except subprocess.TimeoutExpired:
        return False
    return r.returncode == 0 and r.stdout == f"{scenario} PASS\n"


def helper_suite(a, name, test, source, scenarios, mutants, defines=(), extra=(), others=()):
    """source is the file the mutants change; others are linked unchanged."""
    text = source.read_text()
    for sanitize in (False, True):
        binary = a.work / f"{name}{'-asan' if sanitize else ''}"
        build_helper(a.cc, test, [source, *others], binary, sanitize, defines)
        failed = [s for s in scenarios if not run_in(binary, s, a.work / "run" / s, extra)]
        if failed:
            print(f"SPAWN UNIT FAIL: {name} {'asan+ubsan' if sanitize else 'plain'}: {', '.join(failed)}")
            return False
        print(f"spawn {name} {'asan+ubsan' if sanitize else 'plain'}: {len(scenarios)}/{len(scenarios)} scenarios passed")
    for mname, anchor, replacement, catcher in mutants:
        if text.count(anchor) != 1:
            print(f"SPAWN UNIT FAIL: {name} mutant {mname}: anchor not found exactly once")
            return False
        directory = a.work / "mutants" / f"{name}-{mname}"
        directory.mkdir(parents=True, exist_ok=True)
        (directory / source.name).write_text(text.replace(anchor, replacement, 1))
        (directory / "absd_spawn.h").write_bytes((UNIT / "absd_spawn.h").read_bytes())
        binary = directory / "test"
        try:
            build_helper(a.cc, test, [directory / source.name, *others], binary, True, defines)
        except subprocess.CalledProcessError:
            print(f"SPAWN UNIT FAIL: {name} mutant {mname} does not compile")
            return False
        if run_in(binary, catcher, a.work / "run" / f"m-{mname}", extra):
            print(f"SPAWN UNIT FAIL: {name} mutant {mname} survived {catcher}")
            return False
        print(f"RED {name} {mname}: caught by {catcher}", flush=True)
    return True


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--work", type=Path, required=True)
    p.add_argument("--cc", default="cc")
    a = p.parse_args()
    a.work.mkdir(parents=True, exist_ok=True)
    source = UNIT / "absd_spawn.c"
    text = source.read_text()
    if re.search(r"label", text, re.I):
        print("SPAWN UNIT FAIL: absd_spawn.c names a label; the runtime derives it (C12)")
        return 1
    for sanitize in (False, True):
        binary = a.work / ("unit-asan" if sanitize else "unit")
        build(a.cc, source, binary, sanitize)
        failed = [s for s in SCENARIOS if not run(binary, s)]
        if failed:
            print(f"SPAWN UNIT FAIL: {'asan+ubsan' if sanitize else 'plain'}: {', '.join(failed)}")
            return 1
        print(f"spawn unit {'asan+ubsan' if sanitize else 'plain'}: {len(SCENARIOS)}/{len(SCENARIOS)} scenarios passed")
    stub = a.work / "stub.o"
    subprocess.run([a.cc, "-std=c99", "-Wall", "-Wextra", "-Werror", "-DABSD_SPAWN_HOST_STUB", "-c",
                    str(source), "-o", str(stub)], check=True)
    for name, anchor, replacement, catcher in MUTANTS:
        if text.count(anchor) != 1:
            print(f"SPAWN UNIT FAIL: mutant {name}: anchor not found exactly once")
            return 1
        directory = a.work / "mutants" / name
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "absd_spawn.c").write_text(text.replace(anchor, replacement, 1))
        (directory / "absd_spawn.h").write_bytes((UNIT / "absd_spawn.h").read_bytes())
        binary = directory / "unit"
        build(a.cc, directory / "absd_spawn.c", binary, True)
        if run(binary, catcher):
            print(f"SPAWN UNIT FAIL: mutant {name} survived {catcher}")
            return 1
        print(f"RED {name}: caught by {catcher}", flush=True)
    stub = ("-DABSD_SPAWN_HOST_STUB",)
    if not helper_suite(a, "path", "path.c", UNIT / "absd_spawn_path.c", PATH_SCENARIOS, PATH_MUTANTS,
                        defines=stub, others=(source,)):
        return 1
    if not helper_suite(a, "bounds", "path.c", source, PATH_SCENARIOS, BOUNDS_MUTANTS,
                        defines=stub, others=(UNIT / "absd_spawn_path.c",)):
        return 1
    plain = a.work / "not-executable.txt"
    plain.write_text("not an image\n")
    plain.chmod(0o644)
    if not helper_suite(a, "reference", "reference.c", source, REFERENCE_SCENARIOS, REFERENCE_MUTANTS,
                        defines=("-D_POSIX_C_SOURCE=200809L", "-DABSD_SPAWN_HOST_REFERENCE"), extra=(str(plain),)):
        return 1
    total = len(MUTANTS) + len(PATH_MUTANTS) + len(BOUNDS_MUTANTS) + len(REFERENCE_MUTANTS)
    print(f"SPAWN UNIT OK {len(SCENARIOS)} scenarios, host stub compiles, path {len(PATH_SCENARIOS)} scenarios, "
          f"reference {len(REFERENCE_SCENARIOS)} scenarios, {total} mutants rejected")
    return 0


if __name__ == "__main__":
    sys.exit(main())
