#!/usr/bin/env python3
"""Bounded source mutants for the session runner's catalog and job-start oracles."""

import os as _oracle_os
import sys as _oracle_sys

if not __debug__ or (
    not _oracle_sys.flags.ignore_environment and _oracle_os.environ.get("PYTHONOPTIMIZE")
):
    raise SystemExit("optimized Python refused")

from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "scripts/mwm-session-run.py"
MUTANTS = [
    ("skip-preboot-catalog", "        check_catalog(iso.read_bytes())\n", "",
     "test_run_refuses_a_catalog_without_fault_before_qemu"),
    ("accept-empty-scenario-image", "if found != name or not image:", "if found != name:",
     "test_catalog_check_refuses_empty_or_shifted_slots"),
    ("accept-wrong-scenario-name", "if found != name or not image:", "if not image:",
     "test_catalog_check_refuses_empty_or_shifted_slots"),
    ("accept-several-catalogs", "if len(catalogs) != 1:", "if not catalogs:",
     "test_catalog_check_requires_exactly_one_kernel_catalog"),
    ("accept-out-of-phase-catalog", "                and entries[0][1]):", "                ):",
     "test_catalog_check_accepts_embedded_scenario_programs"),
    ("drop-fault-spawn-mapping", '    "fault": (4, b"fault"),\n', "",
     "test_terminal_spawns_match_the_terminal_parser_and_abi"),
    ("ignore-scenario-spawns", "            programs[slot] = name\n", "            pass\n",
     "test_precheck_covers_every_program_the_scenario_spawns"),
    ("ignore-live-start-failure", "        if failed:\n", "        if False:\n",
     "test_job_start_failure_is_an_immediate_product_failure"),
    ("drop-start-failure-distress", '        b"event=start_failed",\n', "",
     "test_job_start_failure_is_an_immediate_product_failure"),
]


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def run(case=None):
    command = [_oracle_sys.executable, "-I", str(ROOT / "scripts/test_mwm_session_run.py")]
    if case:
        command.append(f"SessionObserverTests.{case}")
    return subprocess.run(command, capture_output=True, text=True)


def main():
    baseline = run()
    print("runner baseline", "PASS" if baseline.returncode == 0 else "FAIL", flush=True)
    print(baseline.stderr.strip().splitlines()[-1])
    require(baseline.returncode == 0, "runner baseline")
    original = RUNNER.read_bytes()
    try:
        for name, before, after, case in MUTANTS:
            source = original.decode()
            require(source.count(before) == 1, name)
            RUNNER.write_text(source.replace(before, after))
            result = run(case)
            RUNNER.write_bytes(original)
            print(name, "DIED" if result.returncode else "SURVIVED", flush=True)
            print(result.stderr.strip().splitlines()[-1])
            require(result.returncode != 0, name)
    finally:
        RUNNER.write_bytes(original)


if __name__ == "__main__":
    main()
