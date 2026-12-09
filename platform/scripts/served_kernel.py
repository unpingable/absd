#!/usr/bin/env python3
"""One feature policy for every platform durable-ISO build.

Use kernel_make() as the command prefix in Python, or run this file from
shell. Select the supported ABI even for importer/non-served durable steps
so a builder cannot accidentally omit it when switching to served mode.
The standalone media.py external probe is not a durable/served image.
Guest launchers share the corresponding RAM policy in served_ram.py.
"""
import hashlib
import os
from pathlib import Path
import re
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
RELEASE_FORBIDDEN = ("e24-headroom", "e24-init-census", "arm64-serial-stall-fixture", "udev-experiment")
# Test machinery no policy build may select: the E24 census is measurement
# only (a lane builds it with an explicit make, never through this policy);
# the ARM serial stall fixture (kernel src/arch/aarch64/serial_stall.rs) makes
# the console report a stalled consumer and exists only for native liveness tests;
# the #218 user-space device owner (kernel src/syscalls/udev.rs) is a lab
# experiment that hands a user process a DMA-capable device.
POLICY_FORBIDDEN = ("e24-init-census", "arm64-serial-stall-fixture", "udev-experiment")
# Current durable/FSD profile: absd-kernel abi/src/program.rs FILE_SERVER_SLOTS.
# The logger has a separate private channel; it is not a session pool slot.
FILE_SERVER_SLOTS = 18


def file_server_started(serial, *, logger_present, inspector_present=False, accounted=False):
    """One exact start record for the declared profile, including its logger
    and, when the image carries the maintenance inspector, its private channel.
    The accounted profile has no preminted client slots: CONTROL and its
    standby channel (kernel init.rs FSD_CHANNELS, STANDBY_CHANNELS)."""
    channels = (2 if accounted else 1 + FILE_SERVER_SLOTS) + int(inspector_present) + int(logger_present)
    expected = f"FILE SERVER START pid=2 channels={channels}"
    records = [line for line in serial.splitlines() if line.startswith("FILE SERVER START ")]
    return records == [expected]


# The FSD profile of each durable ISO (kernel build variable ABSD_FSD_ACCOUNTED,
# read only by init). Owner GO 2026-11-29: the accounted profile is the
# default for interactive operator SSH sessions, which run only in a served
# boot (`fsd served`, init modes 9, 15, 18). An accounted init refuses every
# other mode, so importer, durable and test images keep the legacy profile.
# An explicit ABSD_FSD_ACCOUNTED (environment or make argument) wins: "0"
# selects the legacy restricted profile for a served image, "1" builds an
# accounted init for any image (a non-served one then refuses to boot).
FSD_PROFILE_VARIABLE = "ABSD_FSD_ACCOUNTED"


# Written beside each durable ISO by main(), per step: "0" or "1", the value
# that build used, then the sha256 of the ISO it made. A record that does not
# name the ISO's own digest describes some other build and is never used.
FSD_PROFILE_SUFFIX = ".fsd-accounted"


def _sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as source:
        for block in iter(lambda: source.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def record_built_profile(iso, accounted):
    """Record that the durable ISO at `iso` was built with `accounted`."""
    Path(str(iso) + FSD_PROFILE_SUFFIX).write_text(f"{accounted} {_sha256(iso)}\n")


def built_fsd_accounted(kernel, iso):
    """The ABSD_FSD_ACCOUNTED the durable ISO with the bytes of `iso` (the
    built one or a copy) was built with, from the records of `kernel`'s
    durable builds; None when no build recorded that ISO."""
    digest = _sha256(iso)
    found = set()
    for record in sorted((Path(kernel) / "build" / "durable").glob("*.iso" + FSD_PROFILE_SUFFIX)):
        fields = record.read_text().split()
        if len(fields) != 2 or fields[0] not in ("0", "1"):
            raise ValueError(f"{record}: not a recorded profile")
        if fields[1] == digest:
            found.add(fields[0])
    if len(found) > 1:
        raise ValueError(f"{iso}: recorded with both profiles")
    return found.pop() if found else None


def make_directory(args):
    """The directory make runs in for these arguments: every -C DIR, -CDIR,
    --directory=DIR and --directory DIR, each relative to the one before."""
    directory, at = Path("."), 0
    while at < len(args):
        arg = args[at]
        if arg in ("-C", "--directory") and at + 1 < len(args):
            directory, at = directory / args[at + 1], at + 2
            continue
        if arg.startswith("--directory="):
            directory = directory / arg.split("=", 1)[1]
        elif arg.startswith("-C") and len(arg) > 2:
            directory = directory / arg[2:]
        at += 1
    return directory


def durable_step(args):
    """DURABLE_STEP as make sees it: the last command-line assignment, else
    the environment, else the Makefile's default 0."""
    steps = [arg.split("=", 1)[1] for arg in args if arg.startswith("DURABLE_STEP=")]
    return steps[-1] if steps else os.environ.get("DURABLE_STEP", "0")


def fsd_accounted(options, selected=""):
    """"1" or "0" for a build with DURABLE_OPTIONS `options`; `selected` is
    the caller's explicit choice ("" for the default)."""
    if selected not in ("", "0", "1"):
        raise ValueError(f"{FSD_PROFILE_VARIABLE} must be 0 or 1")
    if selected:
        return selected
    return "1" if "served" in options.split() else "0"


def fsd_profile_name(accounted):
    return "accounted" if accounted == "1" else "legacy"


def kernel_make(release=False):
    return [sys.executable, str(Path(__file__).resolve()), *(["--release"] if release else [])]


def validate_kernel_features(features, *, release=False):
    # These values go through make and an unquoted recipe expansion. Accept
    # literal feature names with commas or horizontal whitespace as separators.
    selected = [name for name in re.split(r"[, \t]+", features) if name]
    if any(not re.fullmatch(r"[\w.+/][\w.+/-]*", name) for name in selected):
        raise ValueError("kernel features must be literal comma- or space-separated names")
    names = {name.rsplit("/", 1)[-1] for name in selected}
    if release and (forbidden := names.intersection(RELEASE_FORBIDDEN)):
        raise ValueError(f"release kernel features must not include {', '.join(sorted(forbidden))}")
    if forbidden := names.intersection(POLICY_FORBIDDEN):
        raise ValueError(f"served kernel features must not include {', '.join(sorted(forbidden))}")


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
    validate_kernel_features(features, release=release)
    options = ""
    explicit = [arg.split("=", 1)[1] for arg in args if arg.startswith(FSD_PROFILE_VARIABLE + "=")]
    for arg in args:
        if arg.startswith("DURABLE_OPTIONS="):
            options = arg.split("=", 1)[1]
    inherited = os.environ.get(FSD_PROFILE_VARIABLE, "")
    if len(set(explicit)) > 1 or (explicit and inherited and explicit[0] != inherited):
        raise ValueError(f"conflicting {FSD_PROFILE_VARIABLE} selections")
    accounted = fsd_accounted(options, explicit[0] if explicit else inherited)
    args = [arg for arg in args if not arg.startswith(FSD_PROFILE_VARIABLE + "=")]
    env = dict(os.environ, EXTERNAL_KERNEL_FEATURES=features, **{FSD_PROFILE_VARIABLE: accounted})
    # The profile this durable ISO is built with, recorded beside the ISO
    # with its digest, for the release manifest (it records the build, not a
    # recomputation). The step's old record goes first, so a failed build
    # leaves none.
    iso = make_directory(args) / "build" / "durable" / f"absd-durable-{durable_step(args)}.iso"
    durable = "durable-iso" in args
    if durable:
        Path(str(iso) + FSD_PROFILE_SUFFIX).unlink(missing_ok=True)
    status = subprocess.call(["make", *args, f"EXTERNAL_KERNEL_FEATURES={features}", f"{FSD_PROFILE_VARIABLE}={accounted}"], env=env)
    if status == 0 and durable and iso.is_file():
        record_built_profile(iso, accounted)
    return status


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except ValueError as error:
        sys.exit(str(error))
