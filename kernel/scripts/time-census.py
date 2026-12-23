#!/usr/bin/env python3
"""Generate and check the T0 time/timeout consumer census."""

import argparse
import csv
import hashlib
import re
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

REVIEW_FIELDS = [
    "site_id",
    "deadline_arming_site",
    "expiry_effect",
    "class",
    "action_basis",
    "source_fingerprint",
    "reviewed_by_reading",
]
CENSUS_FIELDS = [
    "site",
    "site_id",
    "api",
    "function",
    "deadline_arming_site",
    "expiry_effect",
    "class",
    "action_basis",
    "source_fingerprint",
    "evidence_line",
    "reviewed_by_reading",
]
USER_ROOTS = [
    "time",
    "now",
    "sleep",
    "wait_timeout",
    "read_timeout",
    "wait_any_timeout",
    "wait_change_timeout",
    "write_timeout",
    "receive",
    "receive_raw",
    "wait_readable",
    "wait_identified_timeout",
    "wait_ack",
    "wait_ack_with",
    "transfer",
    "wait_outcome_pc",
    "wait_raw",
    "wall_clock",
    "ticks",
    "write_bounded",
    "wait_ticks",
    "operator_frame_wait_ticks",
    "ended",
]
KERNEL_WAIT_ROOTS = [
    "delay_ms",
    "wait_until",
    "wait_ready",
    "wait_for_tick",
    "wait",
    "poll_for_tick",
    "wait_tick",
    "tick",
    "bounded",
    "idle_wait",
    "wait_probe",
    "wait_for_probe",
    "device_first_poll",
    "qualify_wait_sites",
    "capture",
    "due",
]
KERNEL_COUNTER_ROOTS = ["tsc", "ordered_tsc", "tsc_ordered", "clock", "cycles", "counter", "frequency"]
TIMING_ROOT_NAMES = set(USER_ROOTS + KERNEL_WAIT_ROOTS + KERNEL_COUNTER_ROOTS + ["deadline"])
FALLBACK_TIMING_NAMES = TIMING_ROOT_NAMES | {"progress"}
# These interfaces accept an already armed operation window. Keep their
# call sites visible even when they delegate clock reads through callbacks.
DEADLINE_BOUNDARIES = {
    "acquire_inner", "acquire_until", "check_deadline", "clear", "close_requester",
    "console_read_exact", "drain_fsd_logs", "engine_stop", "external_worker_chunk",
    "next_request", "next_reply_until", "next_v2", "no_live_descendant", "poll",
    "poll_expired", "reacquire", "read_requests", "reap_adopted_orphans",
    "remaining_wait", "retire", "retire_port", "run_external_with", "service",
    "stop", "stop_engine", "stop_engines", "stop_fis", "timeout_before",
    "wait", "wait_ack_until", "wait_ack_until_with", "wait_file_server",
    "wait_for_irq_until", "write_pipe_exact",
}

CLOCK_VALUE_ROOTS = {"time", "now", "sleep", "ticks", "tsc", "ordered_tsc", "tsc_ordered", "clock", "cycles", "counter", "frequency", "delay_ms", "wait_tick", "poll_for_tick", "wait_until"}
TIMED_SYSCALLS = {
    "SYS_TIME",
    "SYS_SLEEP",
    "SYS_WAIT",
    "SYS_TRANSFER",
    "SYS_CELL_WAIT",
    "SYS_NIC_RECEIVE",
    "SYS_WAIT_READABLE",
    "SYS_WAIT_OUTCOME_PC",
    "SYS_WAIT_CRASH_RECORD",
    "SYS_WALL_CLOCK",
    "IRQ",
}
TIMED_SYSCALL_NUMBERS = {6, 14, 17, 18, 21, 30, 34, 0x7FA8, 0x7FAA, 0x7FAB, 0x7FE8}
REVIEWED_NON_TIMED_SYSCALL_NUMBERS = (
    set(range(1, 84))
    | set(range(0x7F90, 0x7F99))
    | {0x7F9A, 0x7FA9}
    | set(range(0x7FC0, 0x7FC5))
    | set(range(0x7FD0, 0x7FD5))
    | set(range(0x7FDF, 0x7FE8))
    | set(range(0x7FF0, 0x8000))
) - TIMED_SYSCALL_NUMBERS
ACTION_BASES = {
    "expiry",
    "non-expiry",
    "measured-interval",
    "arming-only",
    "timestamp",
    "tick-diagnostic",
    "no-expiry",
}


@dataclass(frozen=True)
class Function:
    name: str
    start: int
    end: int


@dataclass(frozen=True)
class Site:
    path: str
    line: int
    offset: int
    api: str
    function: str
    evidence: str
    occurrence: int = 1
    fingerprint: str = ""

    @property
    def site(self):
        return f"{self.path}:{self.line}"

    @property
    def site_id(self):
        return f"{self.path}:{self.function}:{self.api}#{self.occurrence}"


def mask_rust(source):
    chars = list(source)
    i = 0
    block_depth = 0
    while i < len(chars):
        if block_depth:
            if source.startswith("/*", i):
                chars[i] = chars[i + 1] = " "
                block_depth += 1
                i += 2
            elif source.startswith("*/", i):
                chars[i] = chars[i + 1] = " "
                block_depth -= 1
                i += 2
            else:
                if chars[i] != "\n":
                    chars[i] = " "
                i += 1
            continue
        if source.startswith("//", i):
            while i < len(chars) and chars[i] != "\n":
                chars[i] = " "
                i += 1
            continue
        if source.startswith("/*", i):
            chars[i] = chars[i + 1] = " "
            block_depth = 1
            i += 2
            continue
        raw = re.match(r"(?:b?r)(#+)\"", source[i:])
        if raw:
            hashes = raw.group(1)
            terminator = '"' + hashes
            end = source.find(terminator, i + raw.end())
            if end == -1:
                end = len(source)
            else:
                end += len(terminator)
            for j in range(i, end):
                if chars[j] != "\n":
                    chars[j] = " "
            i = end
            continue
        if chars[i] == '"':
            chars[i] = " "
            i += 1
            while i < len(chars):
                if chars[i] == "\\":
                    chars[i] = " "
                    if i + 1 < len(chars) and chars[i + 1] != "\n":
                        chars[i + 1] = " "
                    i += 2
                    continue
                if chars[i] == '"':
                    chars[i] = " "
                    i += 1
                    break
                if chars[i] != "\n":
                    chars[i] = " "
                i += 1
            continue
        if chars[i] == "'":
            if i + 2 < len(chars) and re.match(r"[A-Za-z_]", chars[i + 1]) and chars[i + 2] != "'":
                i += 1
                continue
            chars[i] = " "
            i += 1
            while i < len(chars):
                if chars[i] == "\\":
                    chars[i] = " "
                    if i + 1 < len(chars):
                        chars[i + 1] = " "
                    i += 2
                    continue
                if chars[i] == "'":
                    chars[i] = " "
                    i += 1
                    break
                if chars[i] != "\n":
                    chars[i] = " "
                i += 1
            continue
        i += 1
    return "".join(chars)


def functions(masked):
    result = []
    for match in re.finditer(r"\bfn\s+([A-Za-z_]\w*)", masked):
        nesting = 0
        i = match.end()
        body = None
        while i < len(masked):
            char = masked[i]
            if char in "([<":
                nesting += 1
            elif char in ")]>":
                nesting = max(0, nesting - 1)
            elif char == "{" and nesting == 0:
                body = i
                break
            elif char == ";" and nesting == 0:
                break
            i += 1
        if body is None:
            continue
        depth = 1
        i = body + 1
        while i < len(masked) and depth:
            if masked[i] == "{":
                depth += 1
            elif masked[i] == "}":
                depth -= 1
            i += 1
        result.append(Function(match.group(1), match.start(), i))
    return result


def enclosing(function_list, offset):
    candidates = [f for f in function_list if f.start <= offset < f.end]
    if not candidates:
        return "<module>"
    return min(candidates, key=lambda f: f.end - f.start).name


def first_argument(masked, open_paren):
    depth = 1
    i = open_paren + 1
    while i < len(masked) and depth:
        if masked[i] in "([{":
            depth += 1
        elif masked[i] in ")]}":
            depth -= 1
        elif masked[i] == "," and depth == 1:
            return masked[open_paren + 1 : i].strip()
        i += 1
    return masked[open_paren + 1 : i].strip()


def generic_api(argument, abi_numbers):
    compact = re.sub(r"\s+", "", argument)
    if re.fullmatch(r"(?:0x[0-9a-fA-F]+|[0-9]+)", compact):
        value = int(compact, 0)
        if value in TIMED_SYSCALL_NUMBERS:
            return f"syscall:{compact}"
        return None
    names = re.findall(r"\b[A-Z][A-Z0-9_]+\b", compact)
    if any(name in TIMED_SYSCALLS for name in names):
        return f"syscall3:{next(name for name in names if name in TIMED_SYSCALLS)}"
    if re.fullmatch(r"(?:[A-Za-z_][A-Za-z0-9_]*::)*[A-Z][A-Z0-9_]*", compact):
        name = compact.rsplit("::", 1)[-1]
        value = abi_numbers.get(name)
        if value in TIMED_SYSCALL_NUMBERS:
            return f"syscall3:{name}"
        if value in REVIEWED_NON_TIMED_SYSCALL_NUMBERS:
            return None
    return "syscall3:dynamic"


def abi_syscall_numbers(root):
    numbers = {}
    abi = root / "abi" / "src"
    if abi.exists():
        for path in abi.rglob("*.rs"):
            for name, value in re.findall(r"\bpub const (SYS_[A-Z0-9_]+): u64 = (0x[0-9a-fA-F]+|[0-9]+);", path.read_text()):
                numbers[name] = int(value, 0)
    return numbers


@dataclass(frozen=True)
class Definition:
    key: str
    path: str
    name: str
    start: int
    end: int
    params: str
    body: str
    method: bool


@dataclass
class SourceInfo:
    path: str
    original: str
    masked: str
    functions: list
    definitions: list
    imports: dict
    import_scopes: dict
    globs: list
    modules: dict
    parent: str | None


def matching_brace(text, opening):
    depth = 1
    index = opening + 1
    while index < len(text) and depth:
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
        index += 1
    return index


def split_top_level(text, separator=","):
    result = []
    start = 0
    depth = 0
    for index, char in enumerate(text):
        if char in "({[<":
            depth += 1
        elif char in ")}]>":
            depth = max(0, depth - 1)
        elif char == separator and depth == 0:
            result.append(text[start:index].strip())
            start = index + 1
    result.append(text[start:].strip())
    return [part for part in result if part]


def call_arguments(masked, open_paren):
    depth = 1
    index = open_paren + 1
    while index < len(masked) and depth:
        if masked[index] in "([{":
            depth += 1
        elif masked[index] in ")]}":
            depth -= 1
        index += 1
    return split_top_level(masked[open_paren + 1 : index - 1])


def expand_use(text):
    opening = text.find("{")
    if opening < 0:
        return [text.strip().lstrip(":")]
    closing = text.rfind("}")
    if closing < opening:
        return []
    prefix = text[:opening].strip().rstrip("::")
    result = []
    for item in split_top_level(text[opening + 1 : closing]):
        for expanded in expand_use(item):
            if expanded == "self":
                result.append(prefix)
            elif expanded.startswith("self as "):
                result.append(prefix + " as " + expanded.split(" as ", 1)[1])
            else:
                result.append(prefix + "::" + expanded)
    return result


def source_info(root, path):
    relative = path.relative_to(root).as_posix()
    original = path.read_text()
    masked = mask_rust(original)
    function_list = functions(masked)
    impl_ranges = []
    for match in re.finditer(r"\bimpl\b", masked):
        opening = masked.find("{", match.end())
        if opening >= 0:
            impl_ranges.append((match.start(), matching_brace(masked, opening)))
    definitions = []
    for function in function_list:
        header = masked[function.start : masked.find("{", function.start)]
        open_paren = header.find("(")
        close_paren = -1
        depth = 0
        for index in range(open_paren, len(header)):
            if header[index] == "(":
                depth += 1
            elif header[index] == ")":
                depth -= 1
                if depth == 0:
                    close_paren = index
                    break
        params = header[open_paren + 1 : close_paren] if open_paren >= 0 and close_paren > open_paren else ""
        definitions.append(
            Definition(
                f"{relative}:{function.start}",
                relative,
                function.name,
                function.start,
                function.end,
                params,
                masked[masked.find("{", function.start) : function.end],
                any(start <= function.start < end for start, end in impl_ranges),
            )
        )
    imports = {}
    import_scopes = {}
    globs = []
    for match in re.finditer(r"\buse\s+([^;]+);", masked):
        candidates = [function for function in function_list if function.start <= match.start() < function.end]
        scope = min(candidates, key=lambda function: function.end - function.start) if candidates else None
        scope_start = scope.start if scope else 0
        scope_end = scope.end if scope else len(masked)
        for item in expand_use(match.group(1)):
            if item.endswith("::*"):
                globs.append(item[:-3])
                continue
            alias = None
            alias_match = re.search(r"\s+as\s+([A-Za-z_]\w*|_)$", item)
            if alias_match:
                alias = alias_match.group(1)
                item = item[: alias_match.start()]
            name = alias or item.rsplit("::", 1)[-1]
            if name != "_":
                imports[name] = item
                import_scopes.setdefault(name, []).append((scope_start, scope_end, match.start(), item))
    modules = {}
    for match in re.finditer(r"\bmod\s+([A-Za-z_]\w*)\s*;", masked):
        name = match.group(1)
        prefix = original[: match.start()]
        path_match = re.search(r'#\[path\s*=\s*"([^"]+)"\]\s*$', prefix.strip())
        if path_match:
            target = (path.parent / path_match.group(1)).resolve()
        else:
            target = path.parent / f"{name}.rs"
            if not target.exists():
                target = path.parent / name / "mod.rs"
        if target.exists():
            modules[name] = target.relative_to(root).as_posix()
    return SourceInfo(relative, original, masked, function_list, definitions, imports, import_scopes, globs, modules, None)


class Resolver:
    def __init__(self, root, sources, abi_numbers):
        self.root = root
        self.sources = {source.path: source for source in sources}
        self.abi_numbers = dict(abi_numbers)
        self.by_name = {}
        self.included = set()
        for source in sources:
            for definition in source.definitions:
                self.by_name.setdefault(definition.name, []).append(definition)
        for source in sources:
            path = root / source.path
            for name, target in source.modules.items():
                if target in self.sources:
                    self.sources[target].parent = source.path
            for match in re.finditer(r'include!\s*\(\s*"([^"]+)"\s*\)', source.original):
                target = (path.parent / match.group(1)).resolve().relative_to(root).as_posix()
                if target in self.sources:
                    self.sources[target].parent = source.path
                    self.included.add(target)
            for match in re.finditer(
                r"\b(?:pub\s+)?const\s+([A-Z][A-Z0-9_]*)\s*:\s*[^=]+=\s*(0x[0-9a-fA-F]+|[0-9]+)\s*;",
                source.masked,
            ):
                self.abi_numbers.setdefault(match.group(1), int(match.group(2), 0))
        self.timed = set()
        self.propagate = set()
        self.generic = set()
        self.generic_entry = set()
        self.errors = []
        self.call_cache = {source.path: list(self.calls(source)) for source in sources}
        self.resolve_cache = {}
        self.resolving = set()

    def definition(self, key):
        path, start = key.rsplit(":", 1)
        return next(item for item in self.sources[path].definitions if item.start == int(start))

    def enclosing_definition(self, source, offset):
        candidates = [item for item in source.definitions if item.start <= offset < item.end]
        return min(candidates, key=lambda item: item.end - item.start) if candidates else None

    def import_at(self, source, name, offset):
        candidates = [
            (scope_start, position, imported)
            for scope_start, scope_end, position, imported in source.import_scopes.get(name, [])
            if scope_start <= offset < scope_end
        ]
        return max(candidates)[2] if candidates else None

    def module_sources(self, source, module, offset=None):
        module = module.strip(":")
        if not module or module == "self":
            return [source]
        parts = module.split("::")
        imported_at = self.import_at(source, parts[0], offset) if offset is not None else source.imports.get(parts[0])
        if imported_at:
            imported = imported_at.split("::")
            if imported[-1] == "self":
                imported.pop()
            parts = imported + parts[1:]
        current = source
        while parts and parts[0] == "super":
            current = self.sources.get(current.parent, current)
            parts.pop(0)
        if parts and parts[0] == "crate":
            parts.pop(0)
            if current.path.startswith("user/src/bin/"):
                pass
            elif current.path.startswith("user/"):
                current = self.sources.get("user/src/lib.rs", current)
            else:
                current = self.sources.get("src/main.rs", current)
        elif parts and parts[0] == "absd_user":
            parts.pop(0)
            current = self.sources.get("user/src/lib.rs", current)
        elif parts and parts[0] in {"absd_kernel", "kernel"}:
            parts.pop(0)
            current = self.sources.get("src/lib.rs", current)
        if not parts:
            return [current]
        if parts[0] in current.modules:
            target = current.modules[parts.pop(0)]
            if target not in self.sources:
                return []
            current = self.sources[target]
        elif re.search(rf"\bmod\s+{re.escape(parts[0])}\s*\{{", current.masked):
            parts.pop(0)
        elif parts[0] in self.sources.get("user/src/lib.rs", current).modules:
            root_source = self.sources["user/src/lib.rs"]
            target = root_source.modules[parts.pop(0)]
            if target not in self.sources:
                return []
            current = self.sources[target]
        elif "src/lib.rs" in self.sources and parts[0] in self.sources["src/lib.rs"].modules:
            root_source = self.sources["src/lib.rs"]
            target = root_source.modules[parts.pop(0)]
            if target not in self.sources:
                return []
            current = self.sources[target]
        if not parts:
            return [current]
        name = parts[-1]
        candidates = [item for item in self.sources.values() if Path(item.path).stem == name]
        return candidates

    def resolve_path(self, source, expression, offset=None):
        parts = expression.split("::")
        if len(parts) == 1:
            return []
        name = parts.pop()
        candidates = []
        module_sources = self.module_sources(source, "::".join(parts), offset)
        for module_source in module_sources:
            candidates.extend(item for item in module_source.definitions if item.name == name)
        if not candidates:
            for module_source in module_sources:
                imported = module_source.imports.get(name)
                if imported:
                    candidates.extend(self.resolve(module_source, imported, False, 0))
        if not candidates and not module_sources and parts[-1][:1].isupper():
            candidates = [item for item in self.by_name.get(name, []) if item.method]
        return list(dict.fromkeys(candidates))

    def resolve(self, source, expression, method, offset, aliases_only=False):
        key = (source.path, expression, method, offset, aliases_only)
        if key not in self.resolve_cache:
            if key in self.resolving:
                return []
            self.resolving.add(key)
            try:
                self.resolve_cache[key] = self.resolve_uncached(source, expression, method, offset, aliases_only)
            finally:
                self.resolving.remove(key)
        return self.resolve_cache[key]

    def resolve_uncached(self, source, expression, method, offset, aliases_only=False):
        if "::" in expression:
            return self.resolve_path(source, expression, offset)
        definition = self.enclosing_definition(source, offset)
        if definition:
            binding = None
            for match in re.finditer(
                r"\blet\s+(?:mut\s+)?([A-Za-z_]\w*)\s*=\s*((?:[A-Za-z_]\w*::)+[A-Za-z_]\w*)\s*;",
                source.masked[definition.start : offset],
            ):
                if match.group(1) == expression:
                    binding = match.group(2)
            if binding:
                return self.resolve_path(source, binding, offset)
        local = [
            item
            for item in source.definitions
            if item.name == expression and item.method == method
        ]
        if local and not aliases_only:
            return local
        imported = self.import_at(source, expression, offset)
        if imported:
            candidates = self.resolve_path(source, imported, offset)
            if candidates:
                return candidates
            if re.search(r"\s+as\s+" + re.escape(expression) + r"$", expression):
                return []
        candidates = []
        for prefix in source.globs:
            for module_source in self.module_sources(source, prefix):
                candidates.extend(
                    item
                    for item in module_source.definitions
                    if item.name == expression and item.method == method
                )
        if candidates:
            return list(dict.fromkeys(candidates))
        if source.path in self.included and source.parent and not method:
            return self.resolve(self.sources[source.parent], expression, method, 0)
        if method:
            candidates = [item for item in self.by_name.get(expression, []) if item.method]
            if expression in TIMING_ROOT_NAMES or len(candidates) == 1:
                return candidates
            return []
        return []

    def calls(self, source):
        for match in re.finditer(r"\b((?:[A-Za-z_]\w*::)*[A-Za-z_]\w*)\s*\(", source.masked):
            expression = match.group(1)
            if expression in {"if", "for", "while", "loop", "match", "fn", "return", "Some", "Ok", "Err"}:
                continue
            if re.search(r"\bfn\s+$", source.masked[max(0, match.start() - 20) : match.start()]):
                continue
            open_paren = source.masked.find("(", match.start(), match.end())
            method = match.start() > 0 and source.masked[match.start() - 1] == "."
            yield match, expression, open_paren, method

    def selector(self, source, open_paren):
        numbers = dict(self.abi_numbers)
        definition = self.enclosing_definition(source, open_paren)
        if definition:
            for match in re.finditer(
                r"\b(?:pub\s+)?const\s+([A-Z][A-Z0-9_]*)\s*:\s*[^=]+=\s*(0x[0-9a-fA-F]+|[0-9]+)\s*;",
                source.masked[definition.start : open_paren],
            ):
                numbers[match.group(1)] = int(match.group(2), 0)
        return generic_api(first_argument(source.masked, open_paren), numbers)

    def counter_index(self, definition):
        # A by-value enum selector indexes per-source counters. Only
        # disambiguate the name heuristic, never suppress discovered calls.
        # Keep ambiguous method names conservative across modules.
        if (definition.name != "counter" or not definition.method
                or definition.params.strip() != "self"
                or sum(item.method for item in self.by_name["counter"]) != 1):
            return False
        comparison = re.fullmatch(
            r"\{\s*usize::from\(self\s*!=\s*Self::([A-Za-z_]\w*)\)\s*\}", definition.body
        )
        prefix = self.sources[definition.path].masked[:definition.start]
        owner = re.search(r"\bimpl\s+(\w+)\s*\{\s*$", prefix)
        if not comparison or not owner:
            return False
        # Derived equality against a unit variant compares only the
        # discriminant, even if other channels carry a port number.
        enum = re.search(
            r"#\[derive\([^)]*\bPartialEq\b[^)]*\)\]\s*(?:pub\s+)?enum\s+"
            + re.escape(owner[1]) + r"\s*\{([^{}]+)\}",
            prefix,
        )
        return bool(enum and any(
            re.fullmatch(re.escape(comparison[1]) + r"(?:\s*=\s*\d+)?", variant)
            for variant in split_top_level(enum[1])
        ))

    def seed(self):
        for source in self.sources.values():
            for definition in source.definitions:
                body = definition.body
                if re.search(r'(?:\b_rdtsc\b|\b(?:rdtsc|cntvct_el0|cntfrq_el0|cntpct_el0)\b)|["\s](?:int\s+0x80|svc\s+#0)["\s]', source.original[definition.start : definition.end]):
                    if re.search(r'(?:\b_rdtsc\b|\b(?:rdtsc|cntvct_el0|cntfrq_el0|cntpct_el0)\b)', source.original[definition.start : definition.end]):
                        self.timed.add(definition.key)
                        self.propagate.add(definition.key)
                    original_body = source.original[definition.start : definition.end]
                    if re.search(r'["\s](?:int\s+0x80|svc\s+#0)["\s]', original_body) and re.search(
                        r"(?:inout|in)\(\"(?:rax|x8)\"\)\s*number\b", original_body
                    ):
                        self.generic.add(definition.key)
                        self.generic_entry.add(definition.key)
                if "timer_ticks" in body or "Instant::now" in body:
                    self.timed.add(definition.key)
                    self.propagate.add(definition.key)
                if definition.name in CLOCK_VALUE_ROOTS and not self.counter_index(definition):
                    self.timed.add(definition.key)
                # Idle may wait in assembly. Other operation windows can
                # delegate every clock read to a helper or receive a deadline
                # from their caller. Keep those wait boundaries discoverable.
                if definition.name in {
                    "idle_wait", "wait_probe", "require_ready", "gap", "prepublication_gap", "run_durable_fsd",
                } or (
                    definition.name in DEADLINE_BOUNDARIES
                    and re.search(
                        r"\b(?:deadline|workload_deadline)\s*:\s*(?:Option<)?(?:[A-Za-z_]\w*::)*(?:u64|PollDeadline)\b",
                        definition.params,
                    )
                ):
                    self.timed.add(definition.key)
                params = split_top_level(definition.params)
                names = {part.split(":", 1)[0].strip().split()[-1] for part in params if ":" in part}
                comparison = re.search(r"checked_add|saturating_add|wrapping_sub|saturating_sub|>=|<=|==\s*0", body)
                if definition.name in {"capture", "due", "wait_ticks", "operator_frame_wait_ticks", "deadline", "ended", "wait"} and names & {
                    "now", "ticks", "timeout", "deadline", "next_frame", "cycles"
                } and comparison:
                    self.timed.add(definition.key)
                if "tick" in names and re.search(r">=|<=", body):
                    self.timed.add(definition.key)
            for match, expression, open_paren, method in self.call_cache[source.path]:
                definition = self.enclosing_definition(source, match.start())
                if definition is None:
                    continue
                if expression == "syscall3" or expression.startswith("syscall3::"):
                    if self.selector(source, open_paren):
                        self.timed.add(definition.key)
                        self.propagate.add(definition.key)
                if expression in {"now", "sample"}:
                    params = definition.params
                    if re.search(rf"\b{expression}\s*:\s*(?:impl|dyn)\s+Fn", params):
                        self.timed.add(definition.key)
                        self.propagate.add(definition.key)
        changed = True
        while changed:
            changed = False
            for source in self.sources.values():
                for match, expression, open_paren, method in self.call_cache[source.path]:
                    definition = self.enclosing_definition(source, match.start())
                    if definition is None:
                        continue
                    targets = self.resolve(source, expression, method, match.start())
                    if expression == "syscall3" and not targets:
                        continue
                    fallback_timing = not targets and (
                        (not method and expression in FALLBACK_TIMING_NAMES)
                        or (method and expression == "wait" and len(call_arguments(source.masked, open_paren)) == 2)
                    )
                    generic_timing = any(item.key in self.generic for item in targets) and bool(self.selector(source, open_paren))
                    thin_timing = any(item.key in self.propagate and item.key not in self.generic for item in targets) or generic_timing or fallback_timing
                    comparison_timing = any(item.key in self.timed and item.key not in self.generic for item in targets) or generic_timing or fallback_timing
                    if definition.key not in self.timed and (thin_timing or comparison_timing):
                        body = definition.body
                        meaningful_calls = [
                            item
                            for item in self.call_cache[source.path]
                            if definition.start <= item[0].start() < definition.end and item[1] not in {"map", "result"}
                        ]
                        thin = len(meaningful_calls) == 1 and not re.search(r"\b(?:loop|while|for|if|match)\b|==|!=|<=|>=|\.map_err|\b(?:require|fixture_require)\s*\(", body)
                        assignment = None
                        if expression.rsplit("::", 1)[-1] in CLOCK_VALUE_ROOTS:
                            assignment = re.search(
                                rf"\b([A-Za-z_]\w*)\s*=\s*{re.escape(expression)}\s*\($",
                                source.masked[definition.start : match.end()],
                            )
                        value_comparison = assignment and re.search(
                            rf"\b{re.escape(assignment.group(1))}\b\s*(?:<|>|<=|>=)",
                            body,
                        )
                        comparison = ".wrapping_sub" in body or value_comparison or re.search(r"\b(?:now|time|deadline|tsc|clock|sample)\s*\(\s*\)\s*(?:<|>|<=|>=)", body)
                        if thin and thin_timing:
                            self.timed.add(definition.key)
                            self.propagate.add(definition.key)
                            changed = True
                        elif comparison and comparison_timing:
                            self.timed.add(definition.key)
                            changed = True
                        elif definition.name in TIMING_ROOT_NAMES and comparison_timing:
                            self.timed.add(definition.key)
                            changed = True
                    for target in targets:
                        if target.key not in self.generic or definition.key in self.generic:
                            continue
                        own = split_top_level(definition.params)
                        if not own or ":" not in own[0]:
                            continue
                        own_name = own[0].split(":", 1)[0].strip().split()[-1]
                        argument = first_argument(source.masked, open_paren).strip()
                        if argument == own_name:
                            self.generic.add(definition.key)
                            changed = True

    def discover(self):
        self.seed()
        found = []
        seen = set()

        def add(source, offset, api, targets=()):
            if not api or (source.path, offset, api) in seen:
                return
            seen.add((source.path, offset, api))
            line = source.original.count("\n", 0, offset) + 1
            evidence = source.original.splitlines()[line - 1].strip()
            function = enclosing(source.functions, offset)
            candidates = [item for item in source.functions if item.start <= offset < item.end]
            text = source.original[candidates[0].start : candidates[0].end] if len(candidates) == 1 else evidence
            if len(candidates) > 1:
                span = min(candidates, key=lambda item: item.end - item.start)
                text = source.original[span.start : span.end]
            identity = re.sub(r"\s+", " ", text).strip()
            if targets:
                identity += "\n" + " ".join(sorted(item.key for item in targets))
            fingerprint = hashlib.sha256(identity.encode()).hexdigest()[:16]
            found.append(Site(source.path, line, offset, api, function, evidence, fingerprint=fingerprint))

        for source in self.sources.values():
            for match in re.finditer(r"\b_rdtsc\s*\(", source.masked):
                add(source, match.start(), "rdtsc")
            for match in re.finditer(r'["\s](rdtsc|cntvct_el0|cntfrq_el0|cntpct_el0)["\s,]', source.original):
                add(source, match.start(1), match.group(1))
            for match in re.finditer(r"\btimer_ticks\b", source.masked):
                add(source, match.start(), "timer_ticks")
            for match in re.finditer(r"\bInstant::now\s*\(", source.masked):
                add(source, match.start(), "std::time::Instant::now")
            for match in re.finditer(r'["](int\s+0x80|svc\s+#0)["\s,]', source.original):
                nearby = source.original[max(0, match.start() - 500) : match.start() + 1200]
                definition = self.enclosing_definition(source, match.start())
                operand = None
                if match.group(1).startswith("int"):
                    operand = re.search(r"(?:inout|in)\(\"rax\"\)\s+([^,=]+?)(?:\s+as\s+i64)?(?:\s*=>|\s*,|\s*\))", nearby)
                    immediate = re.search(r"\bmov\s+rax\s*,\s*(0x[0-9a-fA-F]+|[0-9]+)", nearby)
                else:
                    operand = re.search(r"\bin\(\"x8\"\)\s*([^,\)]+)", nearby)
                    immediate = re.search(r"\bmov\s+x8\s*,\s*#(0x[0-9a-fA-F]+|[0-9]+)", nearby)
                if operand:
                    api = generic_api(operand.group(1).strip(), self.abi_numbers)
                elif immediate:
                    api = generic_api(immediate.group(1), self.abi_numbers)
                else:
                    api = "asm-syscall:dynamic"
                if api and definition and definition.key in self.generic:
                    api = "syscall3:dynamic"
                elif api and api.startswith("syscall:"):
                    api = "asm-" + api
                add(source, match.start(), api)
            for match, expression, open_paren, method in self.call_cache[source.path]:
                targets = self.resolve(source, expression, method, match.start())
                local_name = expression.rsplit("::", 1)[-1]
                binding_targets = tuple(item for item in targets if item.name != local_name)
                imported = self.import_at(source, expression, match.start())
                if imported and not targets:
                    if imported.startswith("core::ptr::"):
                        continue
                    if re.search(rf"\bas\s+{re.escape(expression)}\b", source.masked):
                        self.errors.append(f"unresolved alias: {source.path}:{expression}")
                if not targets and "::" in expression:
                    root_name = expression.split("::", 1)[0]
                    imported = self.import_at(source, root_name, match.start())
                    if (
                        imported
                        and imported.rsplit("::", 1)[-1][:1].islower()
                        and re.search(rf"\bas\s+{re.escape(root_name)}\b", source.masked)
                        and not self.resolve_path(source, imported, match.start())
                        and not self.module_sources(source, imported, match.start())
                    ):
                        self.errors.append(f"unresolved alias: {source.path}:{root_name}")
                is_generic = expression == "syscall3" or any(item.key in self.generic for item in targets)
                if is_generic:
                    api = self.selector(source, open_paren)
                    if local_name != "syscall3" and targets and not any(item.key in self.generic_entry for item in targets):
                        if api and (api.startswith("syscall3:") or api.startswith("syscall:")):
                            api = local_name + (":dynamic" if api.endswith(":dynamic") else "")
                    add(source, match.start(), api, binding_targets)
                    continue
                if any(item.key in self.timed for item in targets):
                    add(source, match.start(), local_name, binding_targets)
                    continue
                definition = self.enclosing_definition(source, match.start())
                if definition and re.search(rf"\b{expression}\s*:\s*(?:impl|dyn)\s+Fn", definition.params) and expression in {"now", "sample"}:
                    add(source, match.start(), expression)
                    continue
                duration_method = method and local_name == "wait" and len(call_arguments(source.masked, open_paren)) == 2
                if not targets and ((not method and local_name in FALLBACK_TIMING_NAMES) or duration_method):
                    add(source, match.start(), local_name)
        found.sort(key=lambda site: (site.path, site.offset, site.api))
        counters = {}
        result = []
        for site in found:
            key = (site.path, site.function, site.api)
            occurrence = counters.get(key, 0) + 1
            counters[key] = occurrence
            values = dict(site.__dict__)
            values["occurrence"] = occurrence
            result.append(Site(**values))
        return result, sorted(set(self.errors))


def discover(root):
    root = root.resolve()
    abi_numbers = abi_syscall_numbers(root)
    paths = []
    for directory in [root / "src", root / "user" / "src"]:
        if directory.exists():
            paths.extend(directory.rglob("*.rs"))
    if (root / "src").exists():
        paths.extend((root / "src").rglob("*.S"))
    sources = [source_info(root, path) for path in sorted(set(paths))]
    return Resolver(root, sources, abi_numbers).discover()


def read_review(path):
    if not path.exists():
        return {}, ["missing review file"]
    with path.open(newline="") as stream:
        reader = csv.DictReader(stream, delimiter="\t")
        if reader.fieldnames != REVIEW_FIELDS:
            return {}, [f"review header must be {REVIEW_FIELDS}"]
        rows = {}
        errors = []
        for row in reader:
            site_id = row["site_id"]
            if site_id in rows:
                errors.append(f"duplicate review: {site_id}")
            rows[site_id] = row
        return rows, errors


def render(sites, reviews):
    rows = []
    errors = []
    used = set()
    for site in sites:
        review = reviews.get(site.site_id)
        if review is None:
            errors.append(f"missing review: {site.site_id}")
            review = {
                "deadline_arming_site": site.site,
                "expiry_effect": "UNREVIEWED: expiry effect not established",
                "class": "C",
                "action_basis": "expiry",
                "source_fingerprint": site.fingerprint,
                "reviewed_by_reading": "no",
            }
        else:
            used.add(site.site_id)
            if review["source_fingerprint"] != site.fingerprint:
                errors.append(f"source identity changed: {site.site_id}")
        if review["class"] not in {"R", "C"}:
            errors.append(f"invalid class: {site.site_id}")
        if review["action_basis"] not in ACTION_BASES:
            errors.append(f"invalid action basis: {site.site_id}")
        if review["reviewed_by_reading"] != "yes":
            errors.append(f"not reviewed by reading: {site.site_id}")
        effect = review["expiry_effect"].strip()
        if not effect or "UNREVIEWED" in effect.upper() or effect.upper() == "UNKNOWN":
            errors.append(f"unestablished effect: {site.site_id}")
        if not review["deadline_arming_site"].strip():
            errors.append(f"missing deadline arming site: {site.site_id}")
        rows.append(
            {
                "site": site.site,
                "site_id": site.site_id,
                "api": site.api,
                "function": site.function,
                "deadline_arming_site": review["deadline_arming_site"],
                "expiry_effect": effect,
                "class": review["class"],
                "action_basis": review["action_basis"],
                "source_fingerprint": site.fingerprint,
                "evidence_line": site.evidence,
                "reviewed_by_reading": review["reviewed_by_reading"],
            }
        )
    for site_id in sorted(set(reviews) - used):
        errors.append(f"stale review: {site_id}")
    return rows, errors


def serialize(rows):
    import io

    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=CENSUS_FIELDS, delimiter="\t", lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return stream.getvalue()


def review_errors(sites, review, census, generate=False):
    reviews, errors = read_review(review)
    rows, row_errors = render(sites, reviews)
    errors.extend(row_errors)
    content = serialize(rows)
    if generate:
        census.write_text(content)
    elif not census.exists():
        errors.append("missing census file")
    elif census.read_text() != content:
        errors.append("census is stale; regenerate it from source and review rows")
    return len(reviews), errors


def diagnostic_keys(sites, errors):
    # Editing an already unreviewed function can keep the same site id.
    # Match occurrences, including duplicate diagnostics, by source identity.
    fingerprints = {site.site_id: site.fingerprint for site in sites}
    for error in errors:
        yield error, fingerprints.get(error.partition(": ")[2])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["generate", "check"])
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--review", type=Path, required=True)
    parser.add_argument("--census", type=Path, required=True)
    parser.add_argument("--allow-unreviewed", action="store_true")
    parser.add_argument("--baseline-root", type=Path,
                        help="also scan this source tree and its CENSUS files for comparison only")
    args = parser.parse_args()
    if args.baseline_root and args.command != "check":
        parser.error("--baseline-root requires check")
    sites, discovery_errors = discover(args.root)
    if discovery_errors:
        for error in discovery_errors:
            print(error)
        print(f"time census: {len(discovery_errors)} discovery error(s)")
        return 1
    review_count, errors = review_errors(sites, args.review, args.census, args.command == "generate")
    if args.baseline_root:
        base = args.baseline_root
        if not all((base / name).is_file() for name in ("CENSUS-REVIEW.tsv", "CENSUS.tsv")):
            parser.error("baseline needs CENSUS-REVIEW.tsv and CENSUS.tsv")
        previous, failures = discover(base)
        if failures or not previous:
            print("baseline discovery failed or empty", *failures, sep="\n")
            return 1
        _, old = review_errors(previous, base / "CENSUS-REVIEW.tsv", base / "CENSUS.tsv")
        added = Counter(diagnostic_keys(sites, errors)) - Counter(diagnostic_keys(previous, old))
        new = Counter(errors) - Counter(old)
        changed = Counter(error for error, _ in added.elements()) - new
        print(f"new since baseline: {added.total()} diagnostic(s) "
              f"({new.total()} added, {changed.total()} with changed source)")
        for error in new.elements():
            print(f"+ {error}")
        for error in changed.elements():
            print(f"~ {error}")
        if errors:
            print("all current diagnostics:")
    if errors and not (args.command == "generate" and args.allow_unreviewed):
        for error in errors:
            print(error)
        print(f"time census: {len(sites)} sites, {len(errors)} error(s)")
        return 1
    print(f"time census: {len(sites)} sites, {review_count} reviews, 0 unreviewed errors" if not errors else f"time census: generated with {len(errors)} unreviewed error(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
