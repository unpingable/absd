#!/usr/bin/env python3
"""Preflight the actual Stage 2 validation recipes against operator admission."""

import re
import sys
from pathlib import Path

BASE_WORDS = {
    "net",
    "fsd",
    "served",
    *(f"smp-operator={n}" for n in range(2, 9)),
    "acpi-reset-qemu",
    "acpi",
    "acpi-poweroff",
    "halt-on-exit",
    "dev-vm",
}
INIT_STEP_MAX = (1 << 54) - 1
CONFLICTING_FEATURES = {
    "spawn-image-rollback-test",
    "smp-user-test",
    "frame-reservation-experiment",
    "native-pcm-experiment",
    "block-read-only",
    "builder-large-envelope",
}


def admit(features, line, expected_cpus):
    if "smp-operator" not in features or "frame-admission-v0" not in features:
        raise ValueError("build-gate")
    if CONFLICTING_FEATURES & features:
        raise ValueError("conflicting-build")
    if line.startswith("external "):
        line = line[len("external ") :]
    words = [word for word in line.split(" ") if word]
    if not any(word.startswith("smp-operator") for word in words):
        raise ValueError("missing-operator")
    if not words or not words[0].startswith("durable="):
        raise ValueError("mode")
    digits = words[0][len("durable=") :]
    if not digits or len(digits) > 19 or not digits.isascii() or not digits.isdigit():
        raise ValueError("mode")
    if int(digits) > INIT_STEP_MAX:
        raise ValueError("mode")
    count = None
    for word in words[1:]:
        if word.startswith("smp-operator="):
            if count is not None:
                raise ValueError("duplicate")
            count = int(word.removeprefix("smp-operator="))
        allowed = word in BASE_WORDS or (
            word == "runtime-memory-missing-ack" and "runtime-memory-smp-test" in features
        )
        if not allowed:
            raise ValueError(f"option:{word}")
        if words.count(word) != 1:
            raise ValueError(f"duplicate:{word}")
    for required in ("net", "fsd", "served"):
        if required not in words:
            raise ValueError(f"required-option:{required}")
    if count != expected_cpus:
        raise ValueError(f"count:{count}")


def value(block, name):
    match = re.search(rf"^\s*{name}=(?:\"([^\"]*)\"|(\S+))", block, re.MULTILINE)
    if not match:
        raise ValueError(f"missing-{name}")
    return match.group(1) if match.group(1) is not None else match.group(2)


def external_arguments():
    makefile = Path(__file__).resolve().parent.parent / "Makefile"
    text = makefile.read_text(encoding="utf-8")
    match = re.search(
        r"'  multiboot2 /boot/absd-kernel ([^']*) \$\(EXTERNAL_BOOT_OPTIONS\)([^']*)'",
        text,
    )
    if not match:
        raise ValueError("external-grub-template")
    return match.group(1), match.group(2)


def main(path):
    text = Path(path).read_text(encoding="utf-8")
    section = text.split("## Stage 2 scenario ISO builds", 1)[1].split(
        "## Stage 2 guest runs and oracles", 1
    )[0]
    headings = list(re.finditer(r"^Scenario[s]? ", section, re.MULTILINE))
    blocks = []
    for index, heading in enumerate(headings):
        end = headings[index + 1].start() if index + 1 < len(headings) else len(section)
        blocks.append(section[heading.start() : end])
    if len(blocks) != 4:
        raise ValueError(f"scenario-block-count:{len(blocks)}")
    cases = [("s1-2", 2), ("s1-4", 4), ("s2", 2), ("s3", 2), ("s4", 2), ("s5", 2)]
    for case, cpus in cases:
        block = blocks[1] if case == "s1-4" else blocks[2] if case in {"s2", "s3", "s4"} else blocks[3] if case == "s5" else blocks[0]
        features = set(value(block, "EXTERNAL_KERNEL_FEATURES").split(","))
        required = {
            "memory-object-experiment",
            "executable-memory-experiment",
            "smp-operator",
        }
        if not required <= features:
            raise ValueError(f"{case}:feature-composition")
        if case == "s5":
            if "runtime-memory-smp-test" not in features:
                raise ValueError("s5:test-feature")
        elif "runtime-memory-smp" not in features or "runtime-memory-smp-test" in features:
            raise ValueError(f"{case}:production-feature")
        prefix, suffix = external_arguments()
        boot = f"{prefix} {value(block, 'EXTERNAL_BOOT_OPTIONS')}{suffix}"
        if case == "s5" and boot.split(" ").count("runtime-memory-missing-ack") != 1:
            raise ValueError("s5:missing-ack")
        try:
            admit(features, boot, cpus)
        except ValueError as error:
            raise ValueError(f"{case}:{error}") from error
        print(f"RUNTIME RECIPE ADMITTED case={case} cpus={cpus}")
    print("RUNTIME RECIPES OK cases=6")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: check-runtime-memory-smp-recipes.py VALIDATION-REQUEST.md")
    try:
        main(sys.argv[1])
    except (ValueError, IndexError) as error:
        raise SystemExit(f"RUNTIME RECIPE REFUSED {error}") from error
