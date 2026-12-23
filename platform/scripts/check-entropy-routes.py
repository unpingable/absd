#!/usr/bin/env python3
"""Q15: verify the entropy source inventory and scan selected linked ELFs."""
import argparse
from collections import Counter
import hashlib
from pathlib import Path
import re
import subprocess
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]
LOCKS = ROOT / "pins/entropy-getrandom.tsv"
RAW = re.compile(r"""(?m)\b_+(?:builtin_ia32_)?(?:rdrand|rdseed)\d*_step\b|(?:["']|^)[ \t]*(?:rdrand|rdseed)(?:[wlq])?[ \t]+(?:[{$%]|r(?:[0-9]+[dwb]?|[abcd]x|[sd]i|[sb]p)\b|e?[abcd]x\b)""", re.I)
SELECTOR = re.compile(r"""getrandom_backend.{0,14}(?:rdrand|custom)|features\s*=\s*\[[^\]]*["']rdrand["']|-mrdrnd|target-feature[^\n]{0,24}\+rdrand""")
SOURCES = {".rs", ".c", ".h", ".cc", ".cpp", ".s", ".asm", ".inc", ".patch"}
BUILD = {".sh", ".toml", ".py", ".mk"}
# Full-file digests require a fresh review for any change to the provider,
# including the retry loop, carry test, availability check and number of
# instruction sites. The kernel and D11 exemptions concern routing only.
APPROVED = {
    ("platform", "vendor/getrandom-rdrand/backends/rdrand.rs"): ("runtime provider", "e53136c071d1f471f0fa8534ea82aa434316ac84f0712b450bf5537d7bb8f9fd"),
    ("platform", "tests/fixtures/rdrand_arch.rs"): ("host stub, forbidden in production", "97b88ade3a4247c3cb5f40840597e377c420c37bef2a6c374978dac5bfbd3675"),
    ("kernel", "src/arch/x86_64/syscall_platform.rs"): ("kernel source retained in stage §10", "e0922671303f5f38243ed2d5ceb25d0ed16f7364b5b720bc163721f2832719c0"),
    ("kernel", "user/src/random.rs"): ("personality draws retained by D11", "0c18ee399aeef48c8affda6b0a5b99f34b009f7fb68f07fa3ad0513f62fd90a7"),
}
# QUIC deliberately refuses ambient getrandom 0.4 fills. Its explicit seed
# uses ring/getrandom 0.2 and the common runtime provider.
QUIC = {"quic/Cargo.toml", "quic/src/entropy.rs", "scripts/build-native-quic-fixture.py",
        "scripts/rustc-getrandom.py"}
TEST_MARKERS = (b"partial fill falsely reported success", b"TEST_ARCH_FORCED_ENTROPY",
                b"GETRANDOM ALL FAMILIES PASS guard=", b"Q15_FORCED_ENTROPY")
OPCODE = re.compile(r"^\s*[0-9a-f]+:\s+(rdrand|rdseed)\b", re.I)
SYMBOL = re.compile(r"^[0-9a-f]+ <(.+)>:$")
SOURCE_LINE = re.compile(r"^; (.+):([0-9]+)(?: \(.*\))?$")
# The kernel compiler remaps the retained, separately checked source to
# /absd/kernel. Inlining can place those instructions inside many callers.
KERNEL_DRAW = ("/absd/kernel/src/arch/x86_64/syscall_platform.rs", "12")
PROVIDERS = {
    "platform": {"__absd_random_fill", "absd_runtime::random::backend::rdrand",
                 "absd_runtime::random::backend::self_test", "absd_runtime::random::backend::rdrand_exact"},
    "kernel": set(),
    "personality": {"absd_user::random::draw", "absd_user::random::fill_with",
                    "absd_user::random::ChildRandom::next_child",
                    "<absd_user::random::ChildRandom>::next_child"},
}


def paths(tree):
    result = subprocess.check_output(
        ["git", "-C", tree, "ls-files", "-z", "--cached", "--others", "--exclude-standard"]
    )
    return sorted({Path(x.decode()) for x in result.split(b"\0") if x})


def lock_rows(tree, name, files):
    rows = []
    for path in files:
        if not path.name.endswith("Cargo.lock"):
            continue
        packages = tomllib.loads((tree / path).read_text()).get("package", [])
        selected = [p for p in packages if p["name"] == "getrandom"]
        for p in selected:
            version = p["version"]
            refs = {f"getrandom {version}"}
            if len(selected) == 1:
                refs.add("getrandom")
            consumers = sorted(
                f'{d["name"]}@{d["version"]}' for d in packages
                if any(dep in refs for dep in d.get("dependencies", ()))
            )
            rows.append("\t".join((name, str(path), version, p.get("source", "-"),
                                   p.get("checksum", "-"), ",".join(consumers))))
    return rows


def check_source(tree, name, files):
    seen = set()
    for path in files:
        if path.suffix.lower() not in SOURCES | BUILD or path.parts[0] == "docs":
            continue
        key = name, str(path)
        approved = APPROVED.get(key)
        if approved:
            reason, digest = approved
            if hashlib.sha256((tree / path).read_bytes()).hexdigest() != digest:
                raise ValueError(f"{name}/{path}: changed approved source ({reason})")
            seen.add(key)
            continue
        if name == "platform" and str(path) in {
            "scripts/check-entropy-routes.py", "scripts/test-entropy-routes.py", "scripts/test-getrandom-routes.py"
        }:
            continue
        data = (tree / path).read_text(errors="replace")
        if path.suffix == ".patch":
            data = "\n".join(line[1:] for line in data.splitlines()
                             if line.startswith("+") and not line.startswith("+++"))
        if path.suffix.lower() in SOURCES and RAW.search(data):
            raise ValueError(f"{name}/{path}: unapproved raw entropy instruction")
        if path.suffix.lower() in SOURCES | BUILD and SELECTOR.search(data):
            if name != "platform" or str(path) not in QUIC:
                raise ValueError(f"{name}/{path}: unapproved getrandom backend selector")
    if seen != {key for key in APPROVED if key[0] == name}:
        raise ValueError(f"{name}: missing approved entropy source")


def compare_lock_rows(actual, expected):
    if Counter(actual) != Counter(expected):
        changes = sorted(set(actual) ^ set(expected))
        raise ValueError("getrandom lock routes changed:\n" + "\n".join(changes))


def check_artifact(kind, path):
    data = path.read_bytes()
    if (len(data) < 64 or data[:7] != b"\x7fELF\x02\x01\x01" or
            data[18:20] != b"\x3e\x00" or data[16:18] not in (b"\x02\x00", b"\x03\x00")):
        raise ValueError(f"{path}: expected x86-64 ELF executable or shared object")
    for marker in TEST_MARKERS:
        if marker in data:
            raise ValueError(f"{path}: test entropy marker {marker!r}")
    command = ["llvm-objdump-18", "-d", "--no-show-raw-insn", "--demangle", "--x86-asm-syntax=intel"]
    if kind == "kernel":
        command.append("--line-numbers")
    code = subprocess.check_output([*command, str(path.resolve())], text=True, stderr=subprocess.PIPE)
    symbol = "<unknown>"
    location = None
    if "Disassembly of section " not in code or not re.search(r"^\s*[0-9a-f]+:\s+\S", code, re.M):
        raise ValueError(f"{path}: no executable disassembly")
    count = 0
    for line in code.splitlines():
        if line.startswith("Disassembly of section "):
            symbol = "<unknown>"
            location = None
        elif label := SYMBOL.fullmatch(line):
            symbol = re.sub(r"::h[0-9a-f]{16}$", "", label[1])
            location = None
        elif source := SOURCE_LINE.fullmatch(line):
            location = source.groups()
        elif match := OPCODE.match(line):
            count += 1
            approved = location == KERNEL_DRAW if kind == "kernel" else symbol in PROVIDERS[kind]
            if match[1].lower() != "rdrand" or not approved:
                raise ValueError(f"{path}: unapproved {match[1]} in {symbol} at {location}")
    print(f"Q15 artifact PASS domain={kind} rdrand={count} {path}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--staged", type=Path, action="append", default=[],
                        help="staged workspace to compare against the given --pin path")
    parser.add_argument("--pin", type=Path, action="append", default=[])
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--source-only", action="store_true")
    modes.add_argument("--artifact", action="append", metavar="DOMAIN=ELF",
                       help="repeat for every executable artifact in the selected profiles")
    args = parser.parse_args()
    if len(args.staged) != len(args.pin):
        parser.error("each --staged must have one --pin")
    actual = []
    for name, tree in (("platform", ROOT), ("kernel", args.kernel)):
        files = paths(tree)
        actual.extend(lock_rows(tree, name, files))
        check_source(tree, name, files)
    expected = LOCKS.read_text().splitlines()
    compare_lock_rows(actual, expected)
    for staged, pin in zip(args.staged, args.pin):
        # Staging is expected to copy the selected lock exactly. Require the
        # approved tracked pin, so self-comparing an unclassified lock fails.
        relative = pin.resolve().relative_to(ROOT)
        if relative not in paths(ROOT) or not relative.name.endswith("Cargo.lock"):
            raise ValueError(f"{pin}: expected a platform lock pin")
        if (staged / "Cargo.lock").read_bytes() != pin.read_bytes():
            raise ValueError(f"{staged}: staged Cargo.lock differs from {pin}")
        files = [path.relative_to(staged) for path in staged.rglob("*")
                 if "target" not in path.relative_to(staged).parts and path.is_file()]
        check_source(staged, "staged", files)
    print(f"Q15 source and lock PASS rows={len(actual)} staged={len(args.staged)}")
    for argument in args.artifact or []:
        kind, sep, path = argument.partition("=")
        if not sep or kind not in PROVIDERS:
            parser.error(f"expected an artifact domain from {', '.join(PROVIDERS)}")
        check_artifact(kind, Path(path))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"Q15 FAIL: {error}")
