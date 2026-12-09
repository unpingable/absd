#!/usr/bin/env python3
"""Check fixed frame sizes from the current linked x86-64 kernel build."""

import argparse
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile


LIMIT = 4096
ADDRESS_EXCEPTION = re.compile(r"0x[0-9A-Fa-f]+$")
LLVM_LOCAL_ALIAS = re.compile(r"\.llvm\.[0-9]+")
DWARF_FILE_HEADER = re.compile(r"/proc/self/fd/[0-9]+:\tfile format elf64-x86-64")
ARANGE_HEADER = re.compile(
    r"Address Range Header: length = 0x[0-9a-f]{8}, format = DWARF32, "
    r"version = 0x0002, cu_offset = (0x[0-9a-f]{8}), addr_size = 0x08, seg_size = 0x00"
)
ADDRESS_RANGE = re.compile(r"\[(0x[0-9a-f]{16}), (0x[0-9a-f]{16})\)")
CU_HEADER = re.compile(
    r"(0x[0-9a-f]{8}): Compile Unit: length = 0x[0-9a-f]{8}, format = DWARF32, "
    r"version = 0x0004, abbr_offset = 0x[0-9a-f]{4,8}, addr_size = 0x08 "
    r"\(next unit at 0x[0-9a-f]{8}\)"
)
CU_TAG = re.compile(r"0x[0-9a-f]{8}: DW_TAG_compile_unit")
CU_STRING_ATTRIBUTE = re.compile(
    r"DW_AT_(name|comp_dir|producer)\s+\((\"(?:[^\"\\]|\\.)*\")\)"
)
CU_LANGUAGE = re.compile(r"DW_AT_language\s+\(DW_LANG_Rust\)")
CU_STATEMENT_LIST = re.compile(r"DW_AT_stmt_list\s+\(0x[0-9a-f]{8}\)")
CU_PC = re.compile(r"DW_AT_(low_pc|high_pc)\s+\(0x[0-9a-f]{16}\)")
CU_RANGES = re.compile(r"DW_AT_ranges\s+\(0x[0-9a-f]{8}")
CU_RANGE_ITEM = re.compile(r"\[(0x[0-9a-f]{16}), (0x[0-9a-f]{16})\)")
CU_RANGE_END = re.compile(r"\[(0x[0-9a-f]{16}), (0x[0-9a-f]{16})\)\)")
REMAPPED_SYSROOT = re.compile(r"^/rustc/[0-9a-f]{40}/library/")
SUPPORTED_SYMBOL_TYPES = {"Function", "Object", "File", "None"}


def mangled_rust_symbol(name, cxxfilt):
    base, suffix, alias = name.partition(".llvm.")
    if ((suffix and not LLVM_LOCAL_ALIAS.fullmatch(f".llvm.{alias}"))
            or not base.startswith(("_R", "_ZN"))):
        return False
    result = subprocess.run([cxxfilt, base], check=True, capture_output=True, text=True)
    if result.stderr.strip():
        raise ValueError(f"llvm-cxxfilt rejected an allowlist key: {result.stderr.strip()}")
    demangled = result.stdout.splitlines()
    return len(demangled) == 1 and demangled[0] != base


def read_allowlist(path, cxxfilt):
    allowed = {}
    for number, line in enumerate(path.read_text().splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        fields = line.split("\t")
        if len(fields) != 3:
            raise ValueError(f"{path}:{number}: expected function, byte ceiling and reason")
        name, ceiling, reason = (field.strip() for field in fields)
        raw_name, marker, address_list = name.partition("@")
        if not mangled_rust_symbol(raw_name, cxxfilt):
            raise ValueError(f"{path}:{number}: allowlist key is not a supported mangled Rust symbol")
        addresses = None
        if marker:
            address_fields = address_list.split(",")
            if any(not ADDRESS_EXCEPTION.fullmatch(address) for address in address_fields):
                raise ValueError(f"{path}:{number}: invalid frame exception address")
            addresses = frozenset(int(address, 16) for address in address_fields)
        if (not raw_name or raw_name in allowed or (addresses is not None and not addresses)
                or (addresses is not None and len(addresses) != len(address_fields)) or not reason
                or not ceiling.isascii() or not ceiling.isdecimal() or int(ceiling) <= LIMIT):
            raise ValueError(f"{path}:{number}: invalid or duplicate frame exception")
        allowed[raw_name] = (addresses, int(ceiling), reason)
    return allowed


def build_kernel(command, target_dir):
    separator = command.index("--")
    env = os.environ.copy()
    encoded = env.get("CARGO_ENCODED_RUSTFLAGS")
    flags = encoded.split("\x1f") if encoded else []
    if encoded is None:
        flags = env.get("RUSTFLAGS", "").split()
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join([*flags, "-Zemit-stack-sizes"])
    env["RUSTC_BOOTSTRAP"] = "1"
    cargo_flags = ["--message-format=json-render-diagnostics", "--target-dir", str(target_dir)]
    result = subprocess.run(
        [*command[:separator], *cargo_flags, *command[separator:]],
        env=env, check=True, stdout=subprocess.PIPE, text=True,
    )
    records = []
    for line in result.stdout.splitlines():
        row = json.loads(line)
        if (not isinstance(row, dict)
                or row.get("reason") not in {
                    "compiler-artifact", "build-script-executed", "build-finished"
                }):
            raise ValueError(f"unrecognized Cargo record: {line}")
        if row["reason"] == "build-finished":
            if type(row.get("success")) is not bool:
                raise ValueError("invalid Cargo build-finished record")
        elif row["reason"] == "build-script-executed":
            if (not isinstance(row.get("package_id"), str)
                    or not isinstance(row.get("out_dir"), str)
                    or any(not isinstance(row.get(field), list)
                           or any(not isinstance(value, str) for value in row[field])
                           for field in ("linked_libs", "linked_paths", "cfgs"))
                    or not isinstance(row.get("env"), list)
                    or any(not isinstance(entry, list) or len(entry) != 2
                           or any(not isinstance(value, str) for value in entry)
                           for entry in row["env"])):
                raise ValueError("invalid Cargo build-script-executed record")
        else:
            target = row.get("target")
            if (not isinstance(row.get("manifest_path"), str)
                    or not isinstance(target, dict) or not isinstance(target.get("name"), str)
                    or not isinstance(target.get("kind"), list)
                    or any(not isinstance(kind, str) for kind in target["kind"])
                    or not (row.get("executable") is None or isinstance(row["executable"], str))):
                raise ValueError("invalid Cargo compiler-artifact record")
        records.append(row)
    finished = [row["success"] for row in records if row["reason"] == "build-finished"]
    images = [
        Path(row["executable"]).resolve(strict=True)
        for row in records
        if row["reason"] == "compiler-artifact"
        and Path(row["manifest_path"]).resolve() == Path("Cargo.toml").resolve()
        and row["target"]["name"] == "absd-kernel"
        and row["target"]["kind"] == ["bin"] and row["executable"]
    ]
    if finished != [True] or len(images) != 1 or not images[0].is_relative_to(target_dir):
        raise ValueError("current Cargo invocation did not select a unique kernel in the audit target")
    return images[0].open("rb")


def read_document(readobj, elf, demangle):
    descriptor = elf.fileno()
    display = elf.name
    result = subprocess.run(
        [readobj, "--elf-output-style=JSON", *(["--demangle"] if demangle else []),
         "--file-header", "--sections", "--symbols", "--stack-sizes", f"/proc/self/fd/{descriptor}"],
        check=True, capture_output=True, text=True, pass_fds=(descriptor,),
    )
    if result.stderr.strip():
        raise ValueError(result.stderr.strip())
    document, = json.loads(result.stdout)
    if (document["FileSummary"]["Format"] != "elf64-x86-64"
            or document["ElfHeader"]["Type"] != "Executable (0x2)"):
        raise ValueError(f"{display}: expected a linked x86-64 kernel executable")
    return document


def read_dwarf(dwarfdump, elf, option):
    descriptor = elf.fileno()
    command = [dwarfdump, option]
    if option == "--debug-info":
        command.append("--recurse-depth=0")
    result = subprocess.run(
        [*command, f"/proc/self/fd/{descriptor}"],
        check=True, capture_output=True, text=True, pass_fds=(descriptor,),
    )
    if result.stderr.strip():
        raise ValueError(result.stderr.strip())
    return result.stdout


def dwarf_aranges(dwarfdump, elf):
    ranges = {}
    current = None
    heading = False
    for number, line in enumerate(read_dwarf(dwarfdump, elf, "--debug-aranges").splitlines(), 1):
        if DWARF_FILE_HEADER.fullmatch(line):
            if number != 1:
                raise ValueError(f"{elf.name}: misplaced DWARF reader file header")
        elif line == ".debug_aranges contents:":
            if heading:
                raise ValueError(f"{elf.name}: duplicate DWARF address-range heading")
            heading = True
        elif line.startswith("Address Range Header:"):
            match = ARANGE_HEADER.fullmatch(line)
            if not heading or match is None:
                raise ValueError(f"{elf.name}: unsupported DWARF address-range header")
            current = int(match.group(1), 16)
            if current in ranges:
                raise ValueError(f"{elf.name}: duplicate DWARF compilation-unit range set")
            ranges[current] = []
        elif match := ADDRESS_RANGE.fullmatch(line):
            if current is None:
                raise ValueError(f"{elf.name}: DWARF address range has no compilation unit")
            start, end = (int(value, 16) for value in match.groups())
            if end <= start:
                raise ValueError(f"{elf.name}: malformed DWARF address range")
            ranges[current].append((start, end))
        elif line:
            raise ValueError(f"{elf.name}: unrecognized DWARF address-range record: {line}")
    if not heading:
        raise ValueError(f"{elf.name}: missing DWARF address-range heading")
    return ranges


def dwarf_units(dwarfdump, elf):
    units = {}
    current = None
    tag_seen = False
    in_ranges = False
    heading = False
    for number, line in enumerate(read_dwarf(dwarfdump, elf, "--debug-info").splitlines(), 1):
        record = line.strip()
        if DWARF_FILE_HEADER.fullmatch(line):
            if number != 1:
                raise ValueError(f"{elf.name}: misplaced DWARF reader file header")
        elif line == ".debug_info contents:":
            if heading:
                raise ValueError(f"{elf.name}: duplicate DWARF compile-unit heading")
            heading = True
        elif line.startswith("0x") and "Compile Unit:" in line:
            match = CU_HEADER.fullmatch(line)
            if not heading or match is None or in_ranges:
                raise ValueError(f"{elf.name}: unsupported DWARF compile-unit header")
            current = int(match.group(1), 16)
            if current in units:
                raise ValueError(f"{elf.name}: duplicate DWARF compilation unit")
            units[current] = {}
            tag_seen = False
        elif CU_TAG.fullmatch(record):
            if current is None or tag_seen or in_ranges:
                raise ValueError(f"{elf.name}: misplaced DWARF compile-unit tag")
            tag_seen = True
        elif match := CU_STRING_ATTRIBUTE.fullmatch(record):
            if current is None or not tag_seen or in_ranges:
                raise ValueError(f"{elf.name}: DWARF attribute has no compilation unit")
            if match.group(1) in units[current]:
                raise ValueError(f"{elf.name}: duplicate DWARF compile-unit attribute")
            units[current][match.group(1)] = json.loads(match.group(2))
        elif CU_LANGUAGE.fullmatch(record) or CU_STATEMENT_LIST.fullmatch(record) or CU_PC.fullmatch(record):
            if current is None or not tag_seen or in_ranges:
                raise ValueError(f"{elf.name}: DWARF attribute has no compilation unit")
            attribute = record.split("_", 1)[1].split(None, 1)[0]
            if attribute in units[current]:
                raise ValueError(f"{elf.name}: duplicate DWARF compile-unit attribute")
            units[current][attribute] = record
        elif CU_RANGES.fullmatch(record):
            if current is None or not tag_seen or in_ranges or "ranges" in units[current]:
                raise ValueError(f"{elf.name}: misplaced DWARF compile-unit ranges")
            units[current]["ranges"] = []
            in_ranges = True
        elif (match := CU_RANGE_END.fullmatch(record)) or (match := CU_RANGE_ITEM.fullmatch(record)):
            if current is None or not in_ranges:
                raise ValueError(f"{elf.name}: misplaced DWARF compile-unit range")
            start, end = (int(value, 16) for value in match.groups())
            if end < start:
                raise ValueError(f"{elf.name}: malformed DWARF compile-unit range")
            units[current]["ranges"].append((start, end))
            in_ranges = CU_RANGE_END.fullmatch(record) is None
        elif record.startswith("DW_AT_"):
            raise ValueError(f"{elf.name}: unsupported DWARF compile-unit attribute: {record}")
        elif line:
            raise ValueError(f"{elf.name}: unrecognized DWARF compile-unit record: {line}")
    if not heading or in_ranges:
        raise ValueError(f"{elf.name}: incomplete DWARF compile-unit output")
    return units


def precompiled_sysroot_addresses(dwarfdump, elf, addresses):
    if not addresses:
        return set()
    ranges = dwarf_aranges(dwarfdump, elf)
    units = dwarf_units(dwarfdump, elf)
    proven = set()
    for address in addresses:
        owners = [
            offset for offset, entries in ranges.items()
            if any(start <= address < end for start, end in entries)
        ]
        if len(owners) != 1:
            continue
        attributes = units.get(owners[0], {})
        if "name" not in attributes or "comp_dir" not in attributes:
            continue
        source = Path(attributes["name"])
        if not source.is_absolute():
            source = Path(attributes["comp_dir"]) / source
        if REMAPPED_SYSROOT.match(os.path.normpath(source)):
            proven.add(address)
    return proven


def stack_records(document, elf):
    sections = [
        row["Section"] for row in document["Sections"]
        if row["Section"]["Name"]["Name"] == ".stack_sizes"
    ]
    if len(sections) != 1:
        raise ValueError(f"{elf.name}: expected one .stack_sizes section")
    section = sections[0]
    elf.seek(section["Offset"])
    data = elf.read(section["Size"])
    if len(data) != section["Size"]:
        raise ValueError(f"{elf.name}: truncated .stack_sizes section")
    records = []
    cursor = 0
    while cursor < len(data):
        if len(data) - cursor < 9:
            raise ValueError(f"{elf.name}: malformed .stack_sizes record")
        address = int.from_bytes(data[cursor:cursor + 8], "little")
        cursor += 8
        size = 0
        shift = 0
        while True:
            if cursor == len(data) or shift >= 64:
                raise ValueError(f"{elf.name}: malformed .stack_sizes size")
            byte = data[cursor]
            cursor += 1
            size |= (byte & 0x7f) << shift
            if not byte & 0x80:
                break
            shift += 7
        records.append((address, size))
    return records


def frame_entries(document, elf):
    records = stack_records(document, elf)
    if len(records) != len(document["StackSizes"]):
        raise ValueError(f"{elf.name}: stack record inventories differ")
    frames = []
    for (address, record_size), row in zip(records, document["StackSizes"]):
        if (not isinstance(row, dict) or set(row) != {"Entry"}
                or not isinstance(row["Entry"], dict)
                or set(row["Entry"]) != {"Functions", "Size"}):
            raise ValueError(f"{elf.name}: unrecognized stack record {row!r}")
        entry = row["Entry"]
        names, size = entry["Functions"], entry["Size"]
        if (not isinstance(names, list) or not names
                or any(not isinstance(name, str) or not name or name.startswith("<unknown")
                       for name in names)
                or type(size) is not int or size < 0 or size != record_size):
            raise ValueError(f"{elf.name}: malformed or unnamed stack record {entry!r}")
        frames.append((address, names, size))
    return frames


def elf_symbols(document, elf):
    symbols = []
    for row in document["Symbols"]:
        if not isinstance(row, dict) or set(row) != {"Symbol"}:
            raise ValueError(f"{elf.name}: unrecognized ELF symbol record")
        symbol = row["Symbol"]
        if (not isinstance(symbol, dict)
                or set(symbol) != {"Binding", "Name", "Other", "Section", "Size", "Type", "Value"}):
            raise ValueError(f"{elf.name}: unrecognized ELF symbol fields")
        for field in ("Binding", "Name", "Section", "Type"):
            record = symbol[field]
            if (not isinstance(record, dict) or set(record) != {"Name", "Value"}
                    or not isinstance(record["Name"], str)
                    or type(record["Value"]) is not int or record["Value"] < 0):
                raise ValueError(f"{elf.name}: invalid ELF symbol {field.lower()} record")
        other = symbol["Other"]
        if (not isinstance(other, dict) or set(other) != {"Flags", "Value"}
                or not isinstance(other["Flags"], list)
                or type(other["Value"]) is not int or other["Value"] < 0):
            raise ValueError(f"{elf.name}: invalid ELF symbol flags")
        if symbol["Type"]["Name"] not in SUPPORTED_SYMBOL_TYPES:
            raise ValueError(
                f"{elf.name}: unsupported ELF symbol type {symbol['Type']['Name']!r}"
            )
        if type(symbol["Size"]) is not int or symbol["Size"] < 0:
            raise ValueError(f"{elf.name}: invalid ELF symbol size {symbol['Size']!r}")
        if type(symbol["Value"]) is not int or symbol["Value"] < 0:
            raise ValueError(f"{elf.name}: invalid ELF symbol address {symbol['Value']!r}")
        symbols.append(symbol)
    return symbols


def read_frames(readobj, dwarfdump, elf):
    raw_document = read_document(readobj, elf, demangle=False)
    demangled_document = read_document(readobj, elf, demangle=True)
    raw_frames = frame_entries(raw_document, elf)
    demangled_frames = frame_entries(demangled_document, elf)
    if (len(raw_frames) != len(demangled_frames)
            or any(raw_address != address or raw_size != size
                   or len(raw_names) != len(names)
                   for (raw_address, raw_names, raw_size), (address, names, size)
                   in zip(raw_frames, demangled_frames))):
        raise ValueError(f"{elf.name}: raw and demangled stack records differ")

    raw_symbols = elf_symbols(raw_document, elf)
    demangled_symbols = elf_symbols(demangled_document, elf)
    if (len(raw_symbols) != len(demangled_symbols)
            or any(raw["Value"] != demangled["Value"] or raw["Size"] != demangled["Size"]
                   or raw["Type"] != demangled["Type"] or raw["Section"] != demangled["Section"]
                   or raw["Binding"] != demangled["Binding"] or raw["Other"] != demangled["Other"]
                   for raw, demangled in zip(raw_symbols, demangled_symbols))):
        raise ValueError(f"{elf.name}: raw and demangled symbol inventories differ")
    raw_owners = {}
    raw_by_address = {}
    demangled_by_address = {}
    for raw, demangled in zip(raw_symbols, demangled_symbols):
        if raw["Type"]["Name"] != "Function":
            continue
        address = raw["Value"]
        raw_name = raw["Name"]["Name"]
        name = demangled["Name"]["Name"]
        raw_owners.setdefault(raw_name, set()).add(address)
        raw_by_address.setdefault(address, set()).add(raw_name)
        demangled_by_address.setdefault(address, set()).add(name)

    functions = {
        symbol["Value"] for symbol in raw_symbols
        if symbol["Type"]["Name"] == "Function" and symbol["Size"] > 0
        and symbol["Section"]["Name"] == ".text"
    }
    measured = {address for address, _, _ in raw_frames}
    measured_names = {name for _, names, _ in raw_frames for name in names}
    if ("kernel_main" not in measured_names
            or any(address not in raw_by_address or address not in demangled_by_address
                   or set(raw_names) != raw_by_address[address]
                   or set(names) != demangled_by_address[address]
                   for (address, raw_names, _), (_, names, _)
                   in zip(raw_frames, demangled_frames))):
        raise ValueError(f"{elf.name}: frame records do not identify the linked kernel functions")
    missing = functions - measured
    # Only a DWARF compilation-unit path proves precompiled sysroot origin.
    # Only positive-sized Function symbols in .text need missing-record provenance.
    precompiled = precompiled_sysroot_addresses(dwarfdump, elf, missing)
    missing_unexpected = sorted(
        f"{raw_name}@0x{address:x}"
        for address in missing
        for raw_name in raw_by_address[address]
        if address not in precompiled
    )
    if missing_unexpected:
        raise ValueError("missing stack records for: " + ", ".join(missing_unexpected))
    frames = [
        (address, names, raw_names, size)
        for (address, raw_names, size), (_, names, _) in zip(raw_frames, demangled_frames)
    ]
    return frames, len(missing), raw_owners


def copy_diagnostic(elf, target):
    diagnostic = target / "debug" / "absd-kernel"
    diagnostic.parent.mkdir(parents=True, exist_ok=True)
    with diagnostic.open("wb") as output:
        elf.seek(0)
        shutil.copyfileobj(elf, output)
    elf.seek(0)
    return diagnostic


def check_frames(elf, readobj, dwarfdump, allowed, display=None):
    frames, unmeasured, raw_owners = read_frames(readobj, dwarfdump, elf)
    violations = set()
    for address, names, raw_names, size in frames:
        for name, raw_name in zip(names, raw_names):
            ceiling = None
            exception = allowed.get(raw_name)
            if exception is not None:
                addresses, allowed_ceiling, allowed_reason = exception
                if addresses is None and raw_owners[raw_name] == {address}:
                    ceiling, reason = allowed_ceiling, allowed_reason
                elif addresses is not None and address in addresses:
                    ceiling, reason = allowed_ceiling, allowed_reason
            if ceiling is None:
                ceiling, reason = LIMIT, "default"
            if size > ceiling:
                violations.add(
                    f"0x{address:x}: {name}: {size} bytes exceeds {ceiling} bytes ({reason})"
                )
    status = "FAIL" if violations else "PASS"
    for violation in sorted(violations):
        print(f"kernel-stack-frames: {violation}", file=sys.stderr)
    print(f"KERNEL STACK FRAMES {status} limit={LIMIT} records={len(frames)} "
          f"unmeasured_sized_addresses={unmeasured} elf={display or elf.name}")
    return int(bool(violations))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--allowlist", required=True, type=Path)
    parser.add_argument("--readobj", default="llvm-readobj-18")
    parser.add_argument("--dwarfdump", default="llvm-dwarfdump-18")
    parser.add_argument("--cxxfilt", default="llvm-cxxfilt-18")
    parser.add_argument("--elf", type=Path, help="check an existing linked kernel for diagnosis")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    allowed = read_allowlist(args.allowlist, args.cxxfilt)
    if args.elf is not None and not args.command:
        with args.elf.open("rb") as elf:
            return check_frames(elf, args.readobj, args.dwarfdump, allowed)
    if args.elf is not None or not args.command or args.command[0] != "--":
        parser.error("supply --elf or a Cargo build command after --")

    target = (Path(os.environ.get("CARGO_TARGET_DIR") or "target") / "stack-frames").resolve()
    target.mkdir(parents=True, exist_ok=True)
    # Serialize audits. An ordinary Cargo invocation can replace the shared
    # diagnostic pathname, but cannot know this invocation's private build root.
    with (target / ".audit-lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with tempfile.TemporaryDirectory(prefix=".invocation-", dir=target) as invocation:
            with build_kernel(args.command[1:], Path(invocation)) as elf:
                diagnostic = copy_diagnostic(elf, target)
                return check_frames(elf, args.readobj, args.dwarfdump, allowed, display=diagnostic)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        detail = error.stderr if isinstance(error, subprocess.CalledProcessError) else None
        print(f"KERNEL STACK FRAMES FAIL: {detail or error}", file=sys.stderr)
        sys.exit(1)
