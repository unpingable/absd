#!/usr/bin/env python3
"""One feature policy for every platform durable-ISO build.

Use kernel_make() as the command prefix in Python, or run this file from
shell. Select the supported ABI even for importer/non-served durable steps
so a builder cannot accidentally omit it when switching to served mode.
The standalone media.py external probe is not a durable/served image.
Guest launchers share the corresponding RAM policy in served_ram.py.
"""
import hashlib
import importlib.util
import os
from pathlib import Path
import re
import shlex
import time
import subprocess
import sys

# Release and production-default builds: scripts/release.py and the
# operator deployment reach make only through operator_image.kernel_iso,
# which selects this set with --release, and release_manifest.py records it.
# E24 headroom admission (kernel feature e24-headroom) is never part of it.
RELEASE_FEATURES = "frame-admission-v0,smp-operator,low-region"
# Private served-development builds (the matrices, ssh_absd and the other
# kernel_make() callers). The owner's E24 decision (2026-11-10): served init
# admits measured headroom here only, never in the release set. The figure
# and its measurement are the kernel's budgets/served-init-headroom.toml;
# each boot prints them (SERVED INIT ADMISSION mode=headroom ...).
DEVELOPMENT_FEATURES = "frame-admission-v0,e24-headroom"
# Never inherit qualification machinery in a served or release feature set.
# The two explicit private matrix modes below are separate from these sets.
POLICY_FORBIDDEN = (
    "e24-init-census", "arm64-serial-stall-fixture", "udev-experiment",
    "lifecycle-qemu-fixture", "host-fixture", "test-init", "entry-ac-check",
    "console-retry-fixture", "native-pcm-qemu82", "native-pcm-experiment",
    "runtime-memory-smp-test", "regions-measurement", "vm-read-count",
    "contain-qemu-fixture", "frame-admission-qualification", "linux-l2",
    "arm64-smp-qualification", "arm64-first-light", "pci-unassign-fixture",
    "ap-startup", "ap-userspace", "fault-qualification", "smp-user-test",
    "smp-operator-controls", "smp-scheduler-test", "spawn-image-rollback-test",
    "frame-reservation-experiment", "mwm-experiment", "builder-large-envelope",
    "memory-object-experiment", "executable-memory-experiment", "runtime-memory-smp",
)
RELEASE_FORBIDDEN = ("e24-headroom", *POLICY_FORBIDDEN)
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


# #384 native plan: the sshd built with its `fault-qualification` feature
# (a forced, unreconcilable CONTROL fence on settlement reads) carries a
# marker that check-sshd-fault.py recognizes; that gate is the one check, and
# this policy applies it to every payload an ordinary or release kernel would
# embed. Only a fault-qualification kernel may embed such a payload.
PAYLOAD_NAMES = ("EXTERNAL_USER_ELF", "SSH_TRANSPORT_ELF", "FILE_SERVER_ELF")
MAKEFLAG_VARIABLES = ("MAKEFLAGS", "MFLAGS", "GNUMAKEFLAGS")
# Every GNU make variable assignment operator; the longest is tried first.
ASSIGNMENT = re.compile(r"\s*(" + "|".join(PAYLOAD_NAMES) + r")\s*(:::=|::=|:=|\+=|\?=|!=|=)(.*)", re.S)


def payload_assignment(word):
    """(name, value) when `word` assigns a payload variable in any form make
    accepts on its command line, else None. Only plain `=` names a file:
    every other operator (`:=`, `::=`, `:::=`, `+=`, `?=`, `!=`) is refused,
    so no form can hide or compose a payload path."""
    match = ASSIGNMENT.fullmatch(word)
    if not match:
        return None
    name, operator, value = match.groups()
    if operator != "=":
        raise ValueError(f"{name}{operator}: a payload may be named only as {name}=PATH")
    return name, value.lstrip()


def _gate():
    spec = importlib.util.spec_from_file_location("check_sshd_fault", Path(__file__).with_name("check-sshd-fault.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SSHD_FAULT_GATE = _gate()
SSHD_FAULT_MARKER = SSHD_FAULT_GATE.MARKER


def named_payloads(args, environ):
    """Every payload value make could see, from every source: the inherited
    environment (the kernel Makefile assigns these with ?=), command-line
    variables carried in MAKEFLAGS by a parent make, and our own arguments.
    All are checked, so precedence between them cannot hide one."""
    named = [(f"environment {name}", environ[name]) for name in PAYLOAD_NAMES if name in environ]
    for flags in MAKEFLAG_VARIABLES:
        for word in shlex.split(environ.get(flags, "")):
            if assigned := payload_assignment(word):
                named.append((f"{flags} {assigned[0]}", assigned[1]))
    for arg in args:
        if assigned := payload_assignment(arg):
            named.append(assigned)
    return named


def refuse_qualification_payloads(args, *, fault, environ=None):
    """Fail closed for an ordinary or release kernel: every named payload is
    resolved as make resolves it (relative to make -C) and must be a
    readable ELF without the forced-fence marker. An empty value names no
    payload (the SSH-absent selection)."""
    if fault:
        return
    environ = os.environ if environ is None else environ
    base = make_directory(args)
    for source, value in named_payloads(args, environ):
        if not value:
            continue
        path = Path(value)
        path = path if path.is_absolute() else base / path
        try:
            SSHD_FAULT_GATE.check("absent", path)
        except OSError as error:
            raise ValueError(f"{source}={value}: cannot read payload {path} ({error.strerror})")
        except ValueError as error:
            raise ValueError(f"{source}={value}: {error}; only a fault-qualification kernel may embed "
                             "the sshd forced CONTROL fence")


def built_artifacts(args, since_ns):
    """Kernel images and ISOs this make run wrote: every `absd-kernel` and
    `*.iso` under make's build/ and under any EXTERNAL_TARGET named on the
    command line, modified at or after `since_ns`."""
    base = make_directory(args)
    roots = [base / "build"]
    for arg in args:
        name, eq, value = arg.partition("=")
        if eq and name.strip() == "EXTERNAL_TARGET" and value:
            roots.append(Path(value) if Path(value).is_absolute() else base / value)
    found = set()
    for root in roots:
        if not root.is_dir():
            continue
        for path in root.rglob("*"):
            if (path.name == "absd-kernel" or path.suffix == ".iso") and path.is_file() and not path.is_symlink() \
                    and path.stat().st_mtime_ns >= since_ns:
                found.add(path)
    return sorted(found)


def refuse_built_qualification(args, since_ns, expected=()):
    """The fail-closed check after an ordinary or release build: no kernel
    image or ISO the build wrote may carry the sshd forced-fence marker.
    A carrying artifact is removed, with its profile record, and the build
    fails.

    It closes payload injection by any form the argument parsing above does
    not interpret (--eval, -E, -f/--file/--makefile, MAKEFILES, --eval
    inside MAKEFLAGS, a changed DURABLE_STEP), provided the outputs land at
    the Makefile's own locations: make's build/, an EXTERNAL_TARGET given
    as a command-line argument, or the expected durable ISO.

    Documented limit (relocation): it cannot see armed outputs written
    elsewhere. That needs an injection that also moves them: overriding
    the payload, the durable ISO path or EXTERNAL_TARGET through MAKEFILES
    or -f; EXTERNAL_TARGET inside MAKEFLAGS; or -e with EXTERNAL_TARGET in
    the environment.

    Caveat (LOW): a concurrent fault-qualification build in the same tree,
    or one writing into the same command-line EXTERNAL_TARGET, can have its
    fresh image removed if it lands inside this build's window. Concurrent
    builds in one tree are already unsafe."""
    # The expected ISO is checked whatever its age, so an up-to-date stale
    # image from an earlier qualification build cannot pass either.
    artifacts = set(built_artifacts(args, since_ns)) | {path for path in expected if path.is_file()}
    carrying = [path for path in sorted(artifacts) if SSHD_FAULT_MARKER in path.read_bytes()]
    for path in carrying:
        path.unlink()
        Path(str(path) + FSD_PROFILE_SUFFIX).unlink(missing_ok=True)
    if carrying:
        raise ValueError(f"{', '.join(map(str, carrying))}: built image carries the sshd forced CONTROL fence; "
                         "removed (only a fault-qualification kernel may embed it)")


def main(args):
    # Callers cannot replace the policy; command-line make assignments also
    # override inherited EXTERNAL_KERNEL_FEATURES (including make -e).
    if any("EXTERNAL_KERNEL_FEATURES" in arg or "frame-reservation" in arg for arg in args):
        raise ValueError("served kernel features are owned by served_kernel.py")
    smp = fault = containment = release = no_ssh = False
    while args and args[0] in ("--operator-smp", "--fault-qualification", "--contain-qemu-fixture", "--release", "--no-ssh"):
        smp, fault = smp or args[0] == "--operator-smp", fault or args[0] == "--fault-qualification"
        containment = containment or args[0] == "--contain-qemu-fixture"
        release = release or args[0] == "--release"
        no_ssh = no_ssh or args[0] == "--no-ssh"
        args = args[1:]
    # Kernel #188 slice 3: its qualification-only NIC/USB-keyboard fault hooks,
    # selected only through this policy: the flag above, or this variable for
    # callers that reach make through a frozen helper (run-link-matrix.sh).
    selected = os.environ.get("ABSD_SERVED_FAULT_QUALIFICATION", "")
    if selected not in ("", "0", "1"):
        raise ValueError("ABSD_SERVED_FAULT_QUALIFICATION must be 0 or 1")
    fault = fault or selected == "1"
    features = RELEASE_FEATURES if release else DEVELOPMENT_FEATURES
    if smp and not release:
        features += ",smp-operator"
    if no_ssh:
        features += ",no-ssh"
    validate_kernel_features(features, release=release)
    if fault or containment:
        # Only private, explicitly requested matrix builds. Neither a
        # release nor a default set can inherit a qualification feature.
        if fault and containment:
            raise ValueError("qualification requires a single private test mode")
        mode = "fault-qualification" if fault else "contain-qemu-fixture"
        if release:
            raise ValueError(f"release kernel features must not include {mode}")
        features += "," + mode
    options = ""
    explicit = [arg.split("=", 1)[1] for arg in args if arg.startswith(FSD_PROFILE_VARIABLE + "=")]
    for arg in args:
        if arg.startswith("DURABLE_OPTIONS="):
            options = arg.split("=", 1)[1]
    # The SSH build ships two sibling products. Older direct matrix
    # callers name the worker only. An explicit empty selection is the
    # SSH-absent installation; never infer presence from a stale file.
    if not any(arg.startswith("SSH_TRANSPORT_ELF=") for arg in args):
        workers = [Path(a.split("=", 1)[1]) for a in args if a.startswith("EXTERNAL_USER_ELF=")]
        transport = ""
        if workers and workers[-1].name == "sshd.elf" and {"fsd", "net"} <= set(options.split()):
            transport = workers[-1].with_name("ssh-transport.elf")
        args = [*args, f"SSH_TRANSPORT_ELF={transport}"]
    # Every payload, including the derived transport, before make runs.
    refuse_qualification_payloads(args, fault=fault and not release)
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
    started = time.time_ns() - 2 * 10**9  # coarse filesystem timestamps
    status = subprocess.call(["make", *args, f"EXTERNAL_KERNEL_FEATURES={features}", f"{FSD_PROFILE_VARIABLE}={accounted}"], env=env)
    if status == 0 and not (fault and not release):
        refuse_built_qualification(args, started, [iso] if durable else [])
    if status == 0 and durable and iso.is_file():
        record_built_profile(iso, accounted)
    return status


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except ValueError as error:
        sys.exit(str(error))
