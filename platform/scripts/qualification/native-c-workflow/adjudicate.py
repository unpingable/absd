#!/usr/bin/env python3
"""Adjudicate an operator-verified, monotonic compile transcript receipt.

A PASS credits exactly this, and the PASS reason repeats it:
claim.CREDITED, and nothing in claim.NOT_CREDITED. The child is matched by kernel-observed fields
(parent, child, incarnation, state) only; a recorded declared label is never read here.
The settled event's diagnostics are never read here: they cannot make a PASS or a FAIL.
The PASS also requires absd-run's own receipt: timeout 11700, the recorded driver command, and the
integrated route (REQUIRED_ROUTE: absd-run f6e958f0, inner.sh 9be40b5f, image f588ec32).
"""
import argparse
import json
from pathlib import Path
import re
import shlex
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import claim

# claim.CREDITED: live means running, runnable or waiting.
LIVE = {"running", "runnable", "waiting"}
# The limits a W4 run must have actually used, as literals: an in-process reassignment of the
# acquisition constants cannot move them (test_timeout_headroom.py ties them to the derivation).
REQUIRED_WINDOW_SECONDS = 456
REQUIRED_ROUTE_TIMEOUT_SECONDS = 11700
# The integrated container route on the build host (activation-durable-02): absd-run, its inner.sh and image pin,
# as absd-run's own receipt records them. The launcher checks the same three before it starts the route.
REQUIRED_ROUTE = {
    "route": "absd-run f6e958f040424350dd4e4bd13c13b28964f05dbc635322cc5a14cdb205e513db",
    "inner": "9be40b5f62b8799cec1fa66a3a1082f3b995552ec1603df632854a14893520e2",
    "image": "f588ec32c45882bae99719b7c2c65b48cd10c8d2829f871f3623467ebb8f8d06",
}
MODES = ("0", "1")


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def load_receipt(text):
    """Every receipt reader uses this: a duplicate key anywhere refuses, so key order cannot decide credit."""
    return json.loads(text, object_pairs_hook=unique_pairs)


def route_record(text):
    """Parse the absd-run terminal receipt; any repeated line key except source refuses."""
    record = {"source": []}
    for line in text.splitlines():
        key, _, rest = line.partition(" ")
        if key == "source":
            record["source"].append(rest)
            continue
        if key in record:
            raise ValueError(f"duplicate route receipt line {key!r}")
        record[key] = rest
    return record


def route_problem(route_text, receipt):
    """The route's own receipt, written after the container ended, binds the timeout and the command."""
    if route_text is None:
        return "route receipt required: the route timeout is bound only by absd-run's own receipt"
    try:
        route = route_record(route_text)
    except ValueError as error:
        return str(error)
    if "tampered" in route or route.get("rc") != "0" or route.get("container-left") != "none":
        return "route receipt does not show a clean rc 0 run"
    match = re.fullmatch(r"run kvm=\S+ net=\S+ mem=\S+ timeout=([0-9]+)", route.get("mode", ""))
    if match is None or int(match[1]) != REQUIRED_ROUTE_TIMEOUT_SECONDS:
        return f"route timeout is not {REQUIRED_ROUTE_TIMEOUT_SECONDS}: {route.get('mode')!r}"
    for key, expected in REQUIRED_ROUTE.items():
        if route.get(key) != expected:
            return f"route receipt {key} is not the integrated route: {route.get(key)!r}"
    invocation = receipt.get("invocation")
    if (not isinstance(invocation, list) or len(invocation) != 4 or not all(isinstance(word, str) for word in invocation)
            or not invocation[0].endswith("/workflow-driver")):
        return "receipt does not record the driver invocation"
    try:
        command = shlex.split(route.get("command", ""))
    except ValueError:
        return "route command is not parseable"
    allowed = (invocation, ["env", f"ABSD_FSD_ACCOUNTED={receipt.get('mode')}", *invocation])
    if command not in allowed:
        return f"route ran {command!r}, not the recorded driver invocation without environment overrides"
    return None


def effective_launch_problem(receipt, observed):
    """The receipt's effective values, recorded at runtime, must be the required ones."""
    window = observed["compile_sent"].get("window_seconds")
    if type(window) is not int or window != REQUIRED_WINDOW_SECONDS:
        return f"effective interruption window {window!r} is not {REQUIRED_WINDOW_SECONDS}"
    mode = receipt.get("mode")
    if mode not in MODES or receipt.get("booted_profiles") != {"first": mode, "reboot": mode}:
        return f"mode {mode!r} does not match booted profiles {receipt.get('booted_profiles')!r}"
    return None


def phase_bound_problem(receipt):
    """One authoritative field: top-level interrupt_phase_bound, present and false; every copy equal."""
    if "interrupt_phase_bound" not in receipt or receipt["interrupt_phase_bound"] is not False:
        return "receipt must state interrupt_phase_bound false at the top level"
    copies = [event["interrupt_phase_bound"] for event in receipt["events"] if "interrupt_phase_bound" in event]
    if any(copy is not False for copy in copies):
        return "a copy of interrupt_phase_bound contradicts the top-level field"
    return None


ORDER = (
    "compile_sent", "live_before_readback", "old_readback", "live_after_readback",
    "interrupt_sent", "interrupt_prompt", "settled", "old_after", "same_shell_build",
    "fresh_shell_build", "powered_off", "reboot_state", "reboot_build",
)


def sha(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def exact_int(value, expected):
    return type(value) is int and value == expected


def judge(receipt, route_text=None):
    """Final W4 verdict: the workflow receipt plus absd-run's own terminal receipt."""
    disposition, reason = judge_workflow(receipt)
    if disposition != "WORKFLOW_OK":
        return disposition, reason
    problem = route_problem(route_text, receipt)
    if problem is not None:
        return "FAIL", problem
    return "PASS", reason


def judge_workflow(receipt):
    """Everything the driver can check inside the route; never a PASS on its own (see judge)."""
    events = receipt["events"]
    times = [event["ns"] for event in events]
    kinds = [event["kind"] for event in events]
    if any(type(ns) is not int or ns < 0 for ns in times) or any(
        left >= right for left, right in zip(times, times[1:])
    ) or len(set(kinds)) != len(kinds):
        return "FAIL", "ambiguous event order"
    observed = {event["kind"]: event for event in events}
    before = receipt["prior_elf_sha256"]
    expected = receipt["interrupted_fixture_elf_sha256"]
    if not sha(before) or not sha(expected) or before == expected:
        return "FAIL", "interrupted fixture must have a distinct known ELF"
    if "completed" in observed and exact_int(observed["completed"].get("rc"), 0) and (
        "interrupt_sent" not in observed
        or observed["completed"]["ns"] < observed["interrupt_sent"]["ns"]
    ):
        if "compile_sent" in observed and observed["compile_sent"]["ns"] < observed["completed"]["ns"]:
            return "INCONCLUSIVE", "compile completed before interruption"
        return "FAIL", "completion is not bound to a launch"
    if kinds != list(ORDER):
        return "FAIL", "missing or out-of-order interruption evidence"
    shell = receipt["shell_pid"]
    if type(shell) is not int or shell <= 0:
        return "FAIL", "missing foreground shell identity"
    live = [observed[name] for name in ("live_before_readback", "live_after_readback")]
    child = live[0].get("child")
    if type(child) is not int or child <= 0 or child == shell:
        return "FAIL", "compiler child is unbound"
    incarnation = live[0].get("incarnation")
    if type(incarnation) is not int or incarnation <= 0 or any(
        not exact_int(sample.get("parent"), shell)
        or not exact_int(sample.get("child"), child)
        or not exact_int(sample.get("incarnation"), incarnation)
        or sample.get("state") not in LIVE
        or sample.get("scratch_prepublication") is not True for sample in live
    ):
        return "FAIL", "no matched live, prepublication compiler observation"
    if (observed["old_readback"].get("elf_sha256") != before
        or not exact_int(observed["interrupt_sent"].get("byte"), 3)
        or observed["interrupt_prompt"].get("foreground_prompt") is not True
        or observed["settled"].get("child_absent_or_terminal") is not True
        or observed["old_after"].get("elf_sha256") != before
        or observed["old_after"].get("old_behavior") is not True):
        return "FAIL", "interruption settlement or previous ELF postcondition failed"

    for kind in ("same_shell_build", "fresh_shell_build", "reboot_build"):
        result = observed[kind]
        if (not exact_int(result.get("rc"), 0) or result.get("elf_sha256") != expected
            or result.get("new_behavior") is not True):
            return "FAIL", f"{kind} did not produce the expected complete ELF"
    if (not exact_int(observed["same_shell_build"].get("shell_pid"), shell)
        or type(observed["fresh_shell_build"].get("shell_pid")) is not int
        or observed["fresh_shell_build"]["shell_pid"] <= 0
        or observed["fresh_shell_build"]["shell_pid"] == shell):
        return "FAIL", "same- and fresh-session identities not established"
    clean = observed["powered_off"]
    reopened = observed["reboot_state"]
    if (clean.get("orderly") is not True or not sha(clean.get("disk_sha256"))
        or reopened.get("preboot_disk_sha256") != clean["disk_sha256"]
        or reopened.get("distinct_boot") is not True
        or reopened.get("source_and_toolchain_match") is not True
        or reopened.get("elf_sha256") != expected):
        return "FAIL", "same-disk persistence not established"
    if receipt.get("credited_claim") != claim.CREDITED or receipt.get("not_credited") != claim.NOT_CREDITED:
        return "FAIL", "receipt does not state the credited claim and its exclusions"
    for problem in (phase_bound_problem(receipt), effective_launch_problem(receipt, observed)):
        if problem is not None:
            return "FAIL", problem
    return "WORKFLOW_OK", f"{claim.CREDITED} {claim.NOT_CREDITED} Subsequent same-shell, fresh-shell and reboot builds verified."


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt", type=Path)
    parser.add_argument("--route-receipt", type=Path, help="absd-run terminal receipt of the same run")
    args = parser.parse_args()
    try:
        route_text = None if args.route_receipt is None else args.route_receipt.read_text()
        disposition, reason = judge(load_receipt(args.receipt.read_text()), route_text)
    except (TypeError, ValueError, KeyError, AttributeError) as error:
        disposition, reason = "FAIL", f"malformed transcript receipt: {error}"
    print(f"{disposition} {reason}")
    return {"PASS": 0, "INCONCLUSIVE": 3, "FAIL": 1}[disposition]


if __name__ == "__main__":
    raise SystemExit(main())
