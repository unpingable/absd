#!/usr/bin/env python3
"""Drift lint: hold operator_boot_binding's one boot-line definition to the
kernel's Makefile with the operator ISO's NVMe fixture selected. It proves
nothing about what a producer wrote.
The built-ISO checks are authoritative, each on the bytes it names:
operator_image.kernel_iso validates the staged copy of the ISO its make
run wrote under the build-tree lock (release.py, operator_image build and importer boots,
storage-fence-resume, owe-native); operator_image build copies only those
validated bytes to absd-operator.iso and every record takes
that digest (docs/VALIDATED-ARTIFACTS.md); media.py operator-image validates the
deterministic rebuild it ships and binds its digest; native_installer
validates installer.iso; maintenance-native validates its ISO. Test
matrices that run `make durable-iso` themselves are not covered; their
boot oracles judge them.

  check-operator-boot-line.py --kernel KERNEL [--iso ISO [--cpus N] [--poweroff]]
  check-operator-boot-line.py --profile native-installer --iso ISO --plan PLAN --plan-sha256 SHA256
  check-operator-boot-line.py --profile installed-system --grub GRUB.CFG --plan PLAN --plan-sha256 SHA256
  check-operator-boot-line.py --self-test

--kernel: Make's expansion with the operator ISO's disk configuration.
The kernel Makefile defines the
durable ISO's boot line once (DURABLE_BOOT_LINE); its durable-iso recipe
writes that variable and its durable-boot-line target prints it. For the
served operator options (each CPU count, with and without acpi-poweroff)
and the importer steps 1-5 (no options), Make's own expansion through
durable-boot-line, overrides included, must equal durable_boot_line().
Make's database must show the recipe writing $(DURABLE_BOOT_LINE) once and
no other multiboot2 line, and no target- or pattern-specific assignment to
any variable the line expands. It catches ordinary drift in reviewed
source, not adversarial Makefile constructs (goal-conditional overrides,
computed variable names, recipe-time $(eval)); the Makefile is reviewed
source and those are out of scope.

--iso: an ISO file to check by hand. Its grub.cfg must pass
validate_operator_grub for the given CPU count, and must carry the
vm-operator profile's grub_entry as a whole line,
when the ISO is the poweroff build the profile describes.
"""
import os as _oracle_os
import sys as _oracle_sys

if not __debug__ or (not _oracle_sys.flags.ignore_environment and _oracle_os.environ.get("PYTHONOPTIMIZE")):
    raise SystemExit("check-operator-boot-line: optimized Python is refused")


def _oracle_require(condition, message=None):
    """Keep verdict checks and lazy AssertionError diagnostics under optimization."""
    if not condition:
        if message is None:
            raise AssertionError("oracle check failed")
        raise AssertionError(message())

import argparse
import re
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import operator_boot_binding as ob  # noqa: E402

CPUS = (1, 2, 4, 6)
LINE_VARIABLE = "DURABLE_BOOT_LINE"
REFERENCE = re.compile(r"\$[({]([A-Za-z0-9_.-]+)[)}]")


def fail(message):
    raise SystemExit(f"operator boot line: {message}")


def make(kernel, *args):
    return subprocess.run(["make", "--no-print-directory", "-C", str(kernel),
                           f"BLOCK_DEVICE={ob.DURABLE_BLOCK_DEVICE}", *args],
                          capture_output=True, text=True, timeout=120)


def database(kernel):
    """Make's database for the kernel Makefile (question mode: no recipe runs)."""
    result = make(kernel, "-pq", "durable-boot-line")
    if "# Make data base" not in result.stdout:
        fail(f"make printed no database: {result.stderr.strip()[-400:]}")
    return result.stdout


def line_variables(db):
    """Every variable DURABLE_BOOT_LINE expands, transitively, from the database's definitions."""
    definitions = {}
    for line in db.splitlines():
        m = re.fullmatch(r"([A-Za-z0-9_.-]+) (?:[:?+!]|::)?= ?(.*)", line)
        if m:
            definitions.setdefault(m.group(1), m.group(2))
    if LINE_VARIABLE not in definitions:
        fail(f"the kernel Makefile does not define {LINE_VARIABLE}")
    seen, todo = set(), [LINE_VARIABLE]
    while todo:
        name = todo.pop()
        if name not in seen:
            seen.add(name)
            todo.extend(REFERENCE.findall(definitions.get(name, "")))
    return seen


def check_database(db):
    names = line_variables(db)
    for line in db.splitlines():
        m = re.fullmatch(r"([^#\s][^:=]*):\s*(?:(?:override|export|private)\s+)*([A-Za-z0-9_.-]+)\s*(?:[:?+!]|::)?=.*", line)
        if m and m.group(2) in names:
            fail(f"target-specific assignment to {m.group(2)} can change what durable-iso writes: {line!r}")
    section = re.search(r"^# Pattern-specific Variable Values\n(.*?)^# (?:\d+|No) pattern-specific variable values", db, re.M | re.S)
    for m in re.finditer(r"^# ([A-Za-z0-9_.-]+) (?:[:?+!]|::)?= ", section.group(1) if section else "", re.M):
        if m.group(1) in names:
            fail(f"pattern-specific assignment to {m.group(1)} can change what durable-iso writes")
    if not section:
        fail("no pattern-specific section in make's database")
    recipe = re.search(r"^durable-iso:.*\n(?:#.*\n)*((?:\t.*\n)+)", db, re.M)
    if not recipe:
        fail("no durable-iso recipe in make's database")
    text = recipe.group(1)
    if text.count(f"'  $({LINE_VARIABLE})'") != 1 or "multiboot2" in text:
        fail(f"the durable-iso recipe does not write $({LINE_VARIABLE}) exactly once and no other boot line")
    return names


def printed(kernel, step, options):
    result = make(kernel, "-s", "durable-boot-line", f"DURABLE_STEP={step}", f"DURABLE_OPTIONS={options}")
    lines = result.stdout.splitlines()
    if result.returncode or len(lines) != 1:
        fail(f"make durable-boot-line DURABLE_STEP={step}: rc={result.returncode} {result.stderr.strip()[-300:]}")
    return lines[0]


def check_kernel(kernel):
    check_database(database(kernel))
    cases = [(0, ob.operator_options(cpus, poweroff)) for cpus in CPUS for poweroff in (False, True)]
    cases += [(step, "") for step in range(1, 6)]
    for step, options in cases:
        line, ours = printed(kernel, step, options), ob.durable_boot_line(step, options)
        if line != ours:
            fail(f"make writes {line!r}, the checkers expect {ours!r}")
    return len(cases)


def check_iso(iso, cpus, poweroff):
    _, grub = ob.iso_payload(Path(iso).read_bytes())
    result = ob.validate_operator_grub(grub, cpus)
    if result["acpi_poweroff"] != poweroff:
        fail(f"ISO acpi_poweroff={result['acpi_poweroff']}, expected {poweroff}")
    if poweroff and cpus == 1:
        import tomllib
        profile = tomllib.loads((HERE.parent / "media/vm-operator.toml").read_text())
        entry = profile["expect"]["grub_entry"]
        if entry not in [line.strip() for line in grub.decode("ascii").splitlines()]:
            fail(f"ISO grub.cfg lacks the vm-operator grub_entry {entry!r} as a whole line")
    return result


# The kernel Makefile's shape, reduced to what this checker reads.
MAKEFILE = """DURABLE_STEP ?= 0
DURABLE_OPTIONS ?=
BLOCK_DEVICE ?= ata
NVME_SERIAL = absd
BLOCK_SELECT =
ifeq ($(BLOCK_DEVICE),nvme)
BLOCK_SELECT = nvme-write=$(NVME_SERIAL)
endif
DURABLE_BOOT_LINE = multiboot2 /boot/absd-kernel durable=$(DURABLE_STEP) $(DURABLE_OPTIONS) $(BLOCK_SELECT) dev-vm
.PHONY: durable-iso durable-boot-line other
durable-iso:
\tprintf '%s\\n' 'insmod all_video' 'set timeout=0' 'menuentry "ABSD durable step" {' '  $(DURABLE_BOOT_LINE)' '  boot' '}' > grub.cfg
durable-boot-line:
\t@printf '%s\\n' '$(DURABLE_BOOT_LINE)'
"""


def self_test():
    literal = "'  multiboot2 /boot/absd-kernel durable=$(DURABLE_STEP) $(DURABLE_OPTIONS) $(BLOCK_SELECT) dev-vm'"
    drifted = {
        # Codex r3 finding 1: an override reaches the ISO; Make's own expansion shows it.
        "override appends a word": MAKEFILE + "override DURABLE_OPTIONS += quiet\n",
        "override replaces the step": MAKEFILE + "override DURABLE_STEP = 7\n",
        "target-specific word on durable-iso": MAKEFILE + "durable-iso: DURABLE_OPTIONS += quiet\n",
        "target-specific block selection elsewhere": MAKEFILE + "other: NVME_SERIAL = other\nother: durable-iso\n",
        "pattern-specific word": MAKEFILE + "%-iso: override DURABLE_OPTIONS += quiet\n",
        "recipe writes a literal line": MAKEFILE.replace("'  $(DURABLE_BOOT_LINE)'", literal),
        "recipe writes the line twice": MAKEFILE.replace("'  $(DURABLE_BOOT_LINE)'", "'  $(DURABLE_BOOT_LINE)' '  $(DURABLE_BOOT_LINE)'"),
        "pre-C7 line": MAKEFILE.replace(" $(BLOCK_SELECT) dev-vm", " $(BLOCK_SELECT)"),
        "extra word": MAKEFILE.replace(" dev-vm\n", " dev-vm quiet\n"),
        "word moved": MAKEFILE.replace("$(DURABLE_OPTIONS) $(BLOCK_SELECT) dev-vm", "dev-vm $(DURABLE_OPTIONS) $(BLOCK_SELECT)"),
        "other block selection": MAKEFILE.replace("nvme-write=", "ahci-write="),
        "no line variable": MAKEFILE.replace("DURABLE_BOOT_LINE = ", "DURABLE_LINE = "),
    }
    with tempfile.TemporaryDirectory(prefix="operator-boot-line-") as directory:
        kernel = Path(directory)
        (kernel / "Makefile").write_text(MAKEFILE)
        _oracle_require(check_kernel(kernel) == len(CPUS) * 2 + 5,
                        lambda: "current recipe does not pass every CPU and power-off line")
        for label, text in drifted.items():
            (kernel / "Makefile").write_text(text)
            try:
                check_kernel(kernel)
            except SystemExit:
                continue
            raise AssertionError(f"drift accepted: {label}")
    print(f"OPERATOR BOOT LINE SELF-TEST OK controls={len(drifted) + 1}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--kernel", type=Path)
    artifact = parser.add_mutually_exclusive_group()
    artifact.add_argument("--iso", type=Path)
    artifact.add_argument("--grub", type=Path)
    parser.add_argument("--profile", default="vm-operator", choices=("vm-operator", *ob.NATIVE_PROFILES))
    parser.add_argument("--plan", type=Path)
    parser.add_argument("--plan-sha256")
    parser.add_argument("--cpus", type=int, choices=CPUS)
    parser.add_argument("--poweroff", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        return self_test()
    if args.profile in ob.NATIVE_PROFILES:
        media = args.iso if args.profile == "native-installer" else args.grub
        switch = "--iso" if args.profile == "native-installer" else "--grub"
        if not all((media, args.plan, args.plan_sha256)) or args.kernel or args.cpus or args.poweroff:
            parser.error(f"{args.profile} requires {switch}, --plan and --plan-sha256")
        try:
            result = ob.check_native_media(media, args.profile, args.plan, args.plan_sha256)
        except ob.BindingError as error:
            fail(error)
        print(f"NATIVE GRUB OK profile={args.profile} sha256={result['config']['sha256']}")
        return
    if args.grub or args.plan or args.plan_sha256:
        parser.error("--grub and plan inputs require a native profile")
    if not args.kernel:
        parser.error("--kernel or --self-test")
    count = check_kernel(args.kernel)
    print(f"OPERATOR BOOT LINE MATCHES KERNEL lines={count}")
    if args.iso:
        cpus = args.cpus or 1
        check_iso(args.iso, cpus, args.poweroff)
        print(f"OPERATOR ISO GRUB OK cpus={cpus} poweroff={int(args.poweroff)}")


if __name__ == "__main__":
    main()
