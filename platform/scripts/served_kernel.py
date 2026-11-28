#!/usr/bin/env python3
"""One feature policy for every platform durable-ISO build.

Use kernel_make() as the command prefix in Python, or run this file from
shell. Select the supported ABI even for importer/non-served durable steps
so a builder cannot accidentally omit it when switching to served mode.
The standalone media.py external probe is not a durable/served image.
Guest launchers share the corresponding RAM policy in served_ram.py.
"""
import os
from pathlib import Path
import subprocess
import sys

# Release and production-default builds: scripts/release.py and the
# operator deployment reach make only through operator_image.kernel_iso,
# which selects this set with --release, and release_manifest.py records it.
# E24 headroom admission (kernel feature e24-headroom) is never part of it.
RELEASE_FEATURES = "frame-admission-v0"
# Private served-development builds (the matrices, ssh_absd and the other
# kernel_make() callers). The owner's E24 decision (2026-11-10): served init
# admits measured headroom here only, never in the release set. The figure
# and its measurement are the kernel's budgets/served-init-headroom.toml;
# each boot prints them (SERVED INIT ADMISSION mode=headroom ...).
DEVELOPMENT_FEATURES = RELEASE_FEATURES + ",e24-headroom"
# Release-forbidden kernel features, refused under --release whatever the set.
RELEASE_FORBIDDEN = ("e24-headroom", "e24-init-census", "arm64-serial-stall-fixture")
# Test machinery no policy build may select: the E24 census is measurement
# only (a lane builds it with an explicit make, never through this policy);
# the ARM serial stall fixture (kernel src/arch/aarch64/serial_stall.rs) makes
# the console report a stalled consumer and exists only for native liveness tests.
POLICY_FORBIDDEN = ("e24-init-census", "arm64-serial-stall-fixture")
# Current durable/FSD profile: absd-kernel abi/src/program.rs FILE_SERVER_SLOTS.
# The logger has a separate private channel; it is not a session pool slot.
FILE_SERVER_SLOTS = 18


def file_server_started(serial, *, logger_present, inspector_present=False):
    """One exact start record for the declared profile, including its logger
    and, when the image carries the maintenance inspector, its private channel."""
    channels = 1 + FILE_SERVER_SLOTS + int(inspector_present) + int(logger_present)
    expected = f"FILE SERVER START pid=2 channels={channels}"
    records = [line for line in serial.splitlines() if line.startswith("FILE SERVER START ")]
    return records == [expected]


def kernel_make(release=False):
    return [sys.executable, str(Path(__file__).resolve()), *(["--release"] if release else [])]


def main(args):
    # Callers cannot replace the policy; command-line make assignments also
    # override inherited EXTERNAL_KERNEL_FEATURES (including make -e).
    if any("EXTERNAL_KERNEL_FEATURES" in arg or "frame-reservation" in arg for arg in args):
        raise ValueError("served kernel features are owned by served_kernel.py")
    smp = fault = containment = release = False
    while args and args[0] in ("--operator-smp", "--fault-qualification", "--contain-qemu-fixture", "--release"):
        smp, fault = smp or args[0] == "--operator-smp", fault or args[0] == "--fault-qualification"
        containment = containment or args[0] == "--contain-qemu-fixture"
        release = release or args[0] == "--release"
        args = args[1:]
    # Kernel #188 slice 3: its qualification-only NIC/USB-keyboard fault hooks,
    # selected only through this policy: the flag above, or this variable for
    # callers that reach make through a frozen helper (run-link-matrix.sh).
    selected = os.environ.get("ABSD_SERVED_FAULT_QUALIFICATION", "")
    if selected not in ("", "0", "1"):
        raise ValueError("ABSD_SERVED_FAULT_QUALIFICATION must be 0 or 1")
    fault = fault or selected == "1"
    features = (RELEASE_FEATURES if release else DEVELOPMENT_FEATURES) + (",smp-operator" if smp else "") + (",fault-qualification" if fault else "") + (",contain-qemu-fixture" if containment else "")
    if release and any(name in features.split(",") for name in RELEASE_FORBIDDEN):
        raise ValueError(f"release kernel features must not include {', '.join(RELEASE_FORBIDDEN)}")
    if any(name in features.split(",") for name in POLICY_FORBIDDEN):
        raise ValueError(f"served kernel features must not include {', '.join(POLICY_FORBIDDEN)}")
    env = dict(os.environ, EXTERNAL_KERNEL_FEATURES=features)
    return subprocess.call(["make", *args, f"EXTERNAL_KERNEL_FEATURES={features}"], env=env)


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except ValueError as error:
        sys.exit(str(error))
