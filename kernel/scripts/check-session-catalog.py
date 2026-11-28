#!/usr/bin/env python3
"""Compare the program catalogs loaded in real production and session kernels.

Production (no test-init, no portability, no mwm-experiment) must keep the
fault slot reserved and empty; the mwm-experiment session kernel must embed
fault; every ABI slot number and every other slot's name and availability
must be identical between the two.
"""

import os as _oracle_os
import sys as _oracle_sys

if not __debug__ or (
    not _oracle_sys.flags.ignore_environment and _oracle_os.environ.get("PYTHONOPTIMIZE")
):
    raise SystemExit("optimized Python refused")

import argparse
import importlib.util
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("mwm_session_run", ROOT / "scripts/mwm-session-run.py")
runner = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(runner)

FAULT = 4


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def abi_names():
    source = (ROOT / "abi/src/program.rs").read_text()
    body = source[source.index("pub const NAMES: [&str; 46] = ["):]
    names = re.findall(r'"([a-z0-9-]+)"', body[:body.index("];")])
    require(len(names) == 46, "abi NAMES")
    return [name.encode() for name in names]


def check(production, session):
    names = abi_names()
    require(names[FAULT] == b"fault", "fault ABI slot moved")
    ordinary = runner.boot_catalog(production.read_bytes())
    experiment = runner.boot_catalog(session.read_bytes())
    for label, catalog in (("production", ordinary), ("session", experiment)):
        require(len(catalog) == len(names), f"{label} catalog length")
        for slot, (name, image) in enumerate(catalog):
            require(name in (names[slot], b"reserved"), f"{label} slot {slot} is {name!r}")
            require((name == b"reserved") == (not image), f"{label} slot {slot} availability")
    require(ordinary[FAULT] == (b"reserved", b""), "production fault slot is not reserved and empty")
    require(experiment[FAULT][0] == b"fault" and experiment[FAULT][1], "session fault slot is empty")
    for slot in range(len(names)):
        if slot == FAULT:
            continue
        require(ordinary[slot][0] == experiment[slot][0], f"slot {slot} differs")
    for slot, name in runner.SCENARIO_PROGRAMS.items():
        require(experiment[slot][0] == name and experiment[slot][1], f"session lacks {name!r}")
    print(f"SESSION CATALOG OK production_fault=reserved session_fault_bytes={len(experiment[FAULT][1])}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--production", type=Path, required=True)
    parser.add_argument("--session", type=Path, required=True)
    args = parser.parse_args()
    check(args.production, args.session)


if __name__ == "__main__":
    main()
