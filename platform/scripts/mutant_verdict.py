#!/usr/bin/env python3
"""Judge one mutant run: KILLED only by the expected failing test; build, import and collection errors are INVALID.

A mutant that breaks syntax, an import or the build makes every test "fail" without exercising the mechanism the
mutant removed. Counting that as a kill makes a mutant suite pass while proving nothing. Verdicts:

  KILLED    the run reached a test verdict, and every expected test failed
  SURVIVED  the run reached a test verdict, and nothing failed
  WRONG     the run reached a test verdict, but an expected test did not fail (another test failed instead)
  INVALID   no trustworthy test verdict: a compile/build error, a pytest collection/import/fixture error,
            pytest's interrupted/internal/usage/no-tests exit codes, a cargo run that executed no test, or a
            missing or unparsable report. A failed cargo/libtest result requires exit 101.

Usage:
  mutant_verdict.py pytest --junit REPORT.xml --rc N [--expect NODEID ...]
  mutant_verdict.py cargo --log CARGO.log --rc N [--expect TEST_NAME ...]
Prints `VERDICT <verdict> <detail>`. Exit status: 0 KILLED, 1 SURVIVED, 3 WRONG, 2 INVALID. A pass-control
run uses no --expect and requires exit 1 (SURVIVED).

pytest node ids are matched as `<file>::<name>` suffixes of the junit `classname`/`name` pair, so `--expect
scripts/test_x.py::test_y` and `--expect test_y[param]` both work. cargo names match `test <path::>NAME ... FAILED`.
"""
import argparse
import re
import sys
import xml.etree.ElementTree as ElementTree

EXIT = {"KILLED": 0, "SURVIVED": 1, "INVALID": 2, "WRONG": 3}
# Compile, link and build-script failures. Not `error: test failed, to rerun ...`, which cargo prints for a
# test failure.
BUILD_ERROR = re.compile(r"^error\[E\d{4}\]|could not compile `|^error: linking with |^error: aborting due to"
                         r"|^error: failed to run custom build command|^error: no matching package|^error: failed to load",
                         re.M)


def _node(case):
    """`file::Class::name` from a junit testcase (pytest writes classname as a dotted module path)."""
    classname, name = case.get("classname", ""), case.get("name", "")
    parts = classname.split(".") if classname else []
    # pytest: classname "scripts.test_x.Class" or "scripts.test_x"; the file is the parts up to test_*.
    for index in range(len(parts), 0, -1):
        if parts[index - 1].startswith("test"):
            file = "/".join(parts[:index]) + ".py"
            return "::".join([file, *parts[index:], name])
    return "::".join([*parts, name])


def _matches(node, expected):
    return node == expected or node.endswith("::" + expected) or node.endswith("/" + expected)


def pytest_verdict(junit_text, rc, expected=()):
    if rc not in (0, 1):
        return "INVALID", f"pytest exit {rc} (2 interrupted or collection error, 3 internal, 4 usage, 5 no tests)"
    try:
        root = ElementTree.fromstring(junit_text)
    except ElementTree.ParseError as error:
        return "INVALID", f"junit report unparsable: {error}"
    suites = [root] if root.tag == "testsuite" else root.findall("testsuite")
    if not suites:
        return "INVALID", "junit report has no testsuite"
    cases = [case for suite in suites for case in suite.iter("testcase")]
    errors = [(_node(case), case.find("error").get("message", "")) for case in cases if case.find("error") is not None]
    try:
        declared = sum(int(suite.get("errors", "0")) for suite in suites)
    except ValueError:
        return "INVALID", "junit report has a non-integer errors= count"
    if errors or declared:
        first = errors[0] if errors else ("?", "")
        return "INVALID", f"{max(len(errors), declared)} error(s), not failures; first: {first[0]}: {first[1][:160]}"
    run = [case for case in cases if case.find("skipped") is None]
    if not run:
        return "INVALID", "no test ran"
    failed = [_node(case) for case in run if case.find("failure") is not None]
    if (rc == 1) != bool(failed):
        return "INVALID", f"pytest exit {rc} disagrees with {len(failed)} failure(s) in the report"
    if not failed:
        return "SURVIVED", f"{len(run)} passed"
    missing = [want for want in expected if not any(_matches(node, want) for node in failed)]
    if not expected:
        return "WRONG", f"no expected test named; failed: {', '.join(failed[:4])}"
    if missing:
        return "WRONG", f"expected failure(s) missing: {', '.join(missing)}; failed instead: {', '.join(failed[:4])}"
    extra = [node for node in failed if not any(_matches(node, want) for want in expected)]
    return "KILLED", f"failed: {', '.join(expected)}" + (f"; also failed: {', '.join(extra[:4])}" if extra else "")


def cargo_verdict(log_text, rc, expected=()):
    build = BUILD_ERROR.search(log_text)
    if build:
        line = log_text[build.start():].splitlines()[0]
        return "INVALID", f"build error, not a test failure: {line[:160]}"
    counted = re.findall(r"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed;", log_text, re.M)
    if not counted:
        return "INVALID", f"no `test result:` line (exit {rc})"
    executed = sum(int(passed) + int(failed) for _, passed, failed in counted)
    if executed == 0:
        return "INVALID", "no test executed (0 passed, 0 failed; ignored tests do not count)"
    results = [verdict for verdict, _, _ in counted]
    failed = re.findall(r"^test (\S+) \.\.\. FAILED$", log_text, re.M)
    if "FAILED" not in results:
        if rc != 0:
            return "INVALID", f"exit {rc} with every test result ok"
        if failed:
            return "INVALID", "FAILED test lines without a FAILED result"
        return "SURVIVED", f"{len(results)} test binaries ok"
    if rc != 101:
        return "INVALID", f"a FAILED test result with exit {rc} (expected 101)"
    if not expected:
        return "WRONG", f"no expected test named; failed: {', '.join(failed[:4])}"
    missing = [want for want in expected
               if not any(name == want or name.endswith("::" + want) for name in failed)]
    if missing:
        return "WRONG", f"expected failure(s) missing: {', '.join(missing)}; failed instead: {', '.join(failed[:4])}"
    return "KILLED", f"failed: {', '.join(expected)}"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    kind = parser.add_subparsers(dest="kind", required=True)
    py = kind.add_parser("pytest")
    py.add_argument("--junit", required=True)
    py.add_argument("--rc", type=int, required=True)
    py.add_argument("--expect", nargs="*", default=[])
    cargo = kind.add_parser("cargo")
    cargo.add_argument("--log", required=True)
    cargo.add_argument("--rc", type=int, required=True)
    cargo.add_argument("--expect", nargs="*", default=[])
    args = parser.parse_args(argv)
    try:
        with open(args.junit if args.kind == "pytest" else args.log, errors="replace") as stream:
            text = stream.read()
    except OSError as error:
        verdict, detail = "INVALID", f"report unreadable: {error}"
    else:
        judge = pytest_verdict if args.kind == "pytest" else cargo_verdict
        verdict, detail = judge(text, args.rc, args.expect)
    print(f"VERDICT {verdict} {detail}")
    return EXIT[verdict]


if __name__ == "__main__":
    raise SystemExit(main())
