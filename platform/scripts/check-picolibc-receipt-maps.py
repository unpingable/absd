#!/usr/bin/env python3
"""Is c/picolibc/PROVENANCE.receipt.json current for a built userland?

    scripts/check-picolibc-receipt-maps.py --userland U [--kit K] [--posix A]
    scripts/check-picolibc-receipt-maps.py --self-test

U is a userland build directory (scripts/build-userland.sh), K the C kit and
A the POSIX adapter archive it was linked with; both default to U's siblings,
as in scripts/picolibc-provenance.py.

scripts/provenance.py binds the receipt by its sha256 and does not relink,
so the receipt's per-port `relinked_map_sha256` (and the members and
loaded-but-not-retained lists read from the same links) can stop describing
the build without any check failing: a content change to a Rust member of
the kit's libabs.a renames sections in every port's map while every ELF
stays the same. This relinks each port of userland/PORTS.tsv with
picolibc-provenance.py's own port_link, which refuses unless the relink
reproduces the gated ELF, and compares what that link shows with the
receipt. It needs neither the Picolibc tarball nor its Meson build
directory, and writes nothing in the tree.

Exit 0 `PICOLIBC RECEIPT MAPS OK ports=N`; 1 with one line per difference
when the receipt is stale (regenerate it with scripts/picolibc-provenance.py
and update receipt_sha256 in provenance/config.toml); 2 when an input is
refused. Python standard library and the recorded linker only; no network.
"""
import argparse
import importlib.util
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RECEIPT = "c/picolibc/PROVENANCE.receipt.json"


def differences(receipt, maps, members, loaded):
    """Lines saying where a receipt differs from what the links show.
    maps: {port: map sha256}; members: every libc.a member some port
    retains; loaded: {port: sorted members loaded but not retained}."""
    out = []
    inputs = receipt.get("inputs", {})
    recorded = inputs.get("relinked_map_sha256", {})
    for port in sorted(set(recorded) | set(maps)):
        if port not in maps:
            out.append(f"STALE {port}: in the receipt, not a port of userland/PORTS.tsv")
        elif port not in recorded:
            out.append(f"STALE {port}: a port of userland/PORTS.tsv, not in the receipt")
        elif recorded[port] != maps[port]:
            out.append(f"STALE {port}: map receipt={recorded[port]} relinked={maps[port]}")
    if sorted(members) != receipt.get("members"):
        gone = sorted(set(receipt.get("members") or []) - set(members))
        new = sorted(set(members) - set(receipt.get("members") or []))
        out.append(f"STALE members: no longer linked {gone}, newly linked {new}")
    if {k: v for k, v in loaded.items() if v} != inputs.get("loaded_but_not_retained"):
        out.append("STALE loaded_but_not_retained: differs from the links")
    return out


def relinked(userland, kit, posix):
    spec = importlib.util.spec_from_file_location("picolibc_provenance", ROOT / "scripts/picolibc-provenance.py")
    pp = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pp)
    maps, members, loaded = {}, set(), {}
    with tempfile.TemporaryDirectory() as tmp:
        for line in (ROOT / "userland/PORTS.tsv").read_text().splitlines():
            if not line or line.startswith("#"):
                continue
            name, upstream, _, elf, gated = line.split("\t")[:5]
            try:
                retained, unretained, maps[name] = pp.port_link(name, upstream, elf, gated, userland, kit, posix, Path(tmp))
            except (pp.Refused, OSError, KeyError, ValueError) as error:
                print(f"check-picolibc-receipt-maps: refused: {error}", file=sys.stderr)
                raise SystemExit(2)
            members |= retained
            loaded[name] = sorted(unretained)
    return maps, members, loaded


def self_test():
    receipt = {"members": ["a.o", "b.o"],
               "inputs": {"relinked_map_sha256": {"cat": "1" * 64, "ls": "2" * 64},
                          "loaded_but_not_retained": {"ls": ["c.o"]}}}
    maps, members, loaded = {"cat": "1" * 64, "ls": "2" * 64}, {"b.o", "a.o"}, {"cat": [], "ls": ["c.o"]}
    cases = [
        ("current", maps, members, loaded, []),
        ("one map differs", {**maps, "ls": "3" * 64}, members, loaded, ["STALE ls: map"]),
        ("every map differs", {"cat": "4" * 64, "ls": "3" * 64}, members, loaded, ["STALE cat: map", "STALE ls: map"]),
        ("a port left the table", {"cat": "1" * 64}, members, {"cat": []},
         ["STALE ls: in the receipt", "STALE loaded_but_not_retained"]),
        ("a port joined the table", {**maps, "wc": "5" * 64}, members, loaded, ["STALE wc: a port of"]),
        ("a member is newly linked", maps, members | {"d.o"}, loaded, ["STALE members"]),
        ("a member is no longer linked", maps, {"a.o"}, loaded, ["STALE members"]),
        ("a loaded member changed", maps, members, {"cat": ["c.o"], "ls": ["c.o"]}, ["STALE loaded_but_not_retained"]),
    ]
    for name, m, mem, ld, want in cases:
        got = differences(receipt, m, mem, ld)
        if len(got) != len(want) or not all(g.startswith(w) for g, w in zip(got, want)):
            raise SystemExit(f"self-test: {name}: expected {want}, got {got}")
    for broken in ({}, {"inputs": {}}, {"members": None, "inputs": {"relinked_map_sha256": {}}}):
        if not differences(broken, maps, members, loaded):
            raise SystemExit(f"self-test: a receipt without the fields passed: {broken}")
    print(f"PICOLIBC RECEIPT MAPS SELF-TEST OK cases={len(cases) + 3}")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--userland")
    parser.add_argument("--kit")
    parser.add_argument("--posix")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        return self_test()
    if not args.userland:
        parser.error("--userland is required")
    userland = Path(args.userland).resolve()
    kit = Path(args.kit).resolve() if args.kit else userland.parent / "ckit-build/kit"
    posix = Path(args.posix).resolve() if args.posix else userland.parent / "cports-build/lib/libabsd-posix.a"
    receipt = json.loads((ROOT / RECEIPT).read_text())
    found = differences(receipt, *relinked(userland, kit, posix))
    for line in found:
        print(line)
    if found:
        print(f"check-picolibc-receipt-maps: {RECEIPT} does not describe this build ({len(found)} difference(s)): "
              "regenerate it with scripts/picolibc-provenance.py and update receipt_sha256 in provenance/config.toml",
              file=sys.stderr)
        raise SystemExit(1)
    print(f"PICOLIBC RECEIPT MAPS OK ports={len(receipt['inputs']['relinked_map_sha256'])}")


if __name__ == "__main__":
    main()
