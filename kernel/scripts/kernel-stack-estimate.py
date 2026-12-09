#!/usr/bin/env python3
"""Estimate the fixed kernel-stack frames a syscall can stack up in a linked kernel.

ADVISORY. This is a lower bound for a person to read, not a gate and not a
proof: nothing in the build depends on it, and a clean run does not show
that a kernel stack cannot overflow. The enforcement is the red-zone check
in the kernel (src/sched.rs).

Why it exists: a process kernel stack is KERNEL_STACK_PAGES identity-mapped
frames, and frame sizes depend on code generation (#232 r2: the same source
gave a 24 KiB and a 12 KiB frame with and without incremental compilation).
This reads the linked kernel, walks direct calls and direct tail jumps from
the syscall dispatcher, and reports the deepest chain it can see together
with everything it could not account for.

Known unsound points (each can make the estimate too small):
  - syscall_stub: only its call to the dispatcher is used. Its other calls,
    indirect sites and targets are neither walked nor reported.
  - Conditional joins: each function is walked once in address order with a
    single running depth. Where a branch skips an `add ...,%rsp`, the code
    at the join is charged the shallower fall-through depth.
  - Register and stack-slot call targets are resolved from the last load in
    address order (GOT entry or immediate code address); a branch can
    carry a different target to the call, which is then not followed.
  - Allowlist `stack-switch` and `terminal` entries drop the whole function
    and everything below it, including calls made before the stack switch
    and any finding inside. `indirect` entries drop the indirect callees.
    `recursion` entries trust the stated `levels=N`.
  - The probe line looks only at `sub $imm,%rsp` steps of a page or more
    and expects exactly `sub $0x1000,%rsp` followed by `movq $0x0,(%rsp)`.
    A frame grown some other way is not seen.
  - Only the syscall entry is a root: page-fault, timer and other interrupt
    entries on a process kernel stack are not walked.

Reported as findings (exit status 1, for the reader's convenience): a write
to %rsp other than push, pop or `add/sub $imm,%rsp`; a direct call or jump
to an address that is not a function start; recursion without an allowlist
entry; an indirect call, or an indirect jump that is not a recognised jump
table, in a function the allowlist does not name; a deepest chain over the
stack size less the margin; and, anywhere in the kernel, a frame step of a
page or more with no stack probe (the kernel's red zone relies on probes to
see a large frame cross it).

The allowlist (budgets/kernel-stack-allowlist.txt) is required. Each line is
`kind<TAB>function<TAB>reason`, with kind one of indirect, stack-switch,
terminal, recursion (reason starts `levels=N`; N-1 further passes of the
cycle are added). Function names are demangled with crate hashes removed.
"""

import argparse
import re
import struct
import subprocess
import sys

ROOT = "user_syscall_dispatch"
STUB = "syscall_stub"
# The CPU's ring-3 interrupt frame: SS, RSP, RFLAGS, CS, RIP.
INTERRUPT_FRAME = 5 * 8
KINDS = ("indirect", "stack-switch", "terminal", "recursion")
LEVELS = re.compile(r"^levels=([1-9][0-9]*)\b")

HEADER = re.compile(r"^([0-9a-f]+) <(.+)>:$")
INSTRUCTION = re.compile(r"^\s*([0-9a-f]+):\t(.*)$")
HASH = re.compile(r"\[[0-9a-f]{16}\]")
RSP_DESTINATION = re.compile(r"(^|,)%(rsp|esp|sp|spl)$")
IMMEDIATE = re.compile(r"^\$(-?)0x([0-9a-f]+),%rsp$")
DIRECT = re.compile(r"^([0-9a-f]+)( <.*>)?$")
GOT_SLOT = re.compile(r"^\*0x[0-9a-f]+\(%rip\)\s+#\s+([0-9a-f]+)\b")
ABSOLUTE_TABLE = re.compile(r"^\*0x([0-9a-f]+)\(,%r\w+,8\)$")
TABLE_LOAD = re.compile(r"^movslq\s+\(%r\w+,%r\w+,4\),(%r\w+)$")
PROBE = re.compile(r"^movq\s+\$0x0,\(%rsp\)$")
COMMENT = re.compile(r"\s+#\s")
GOT_LOAD = re.compile(r"^0x[0-9a-f]+\(%rip\),(%\w+)\s+#\s+([0-9a-f]+)\b")
REGISTER = re.compile(r"^%\w+$")
SLOT = re.compile(r"^-?(0x[0-9a-f]+)?\(%r[sb]p\)$")
CALLER_SAVED = ("%rax", "%rcx", "%rdx", "%rsi", "%rdi", "%r8", "%r9", "%r10", "%r11")
TABLE_ADD = re.compile(r"^add\s+%r\w+,(%r\w+)$")
# These never write their last operand.
READ_ONLY = ("cmp", "test", "bt", "push", "call", "j", "loop")
ENDS_FLOW = ("ret", "jmp", "ud2", "iretq", "hlt")


def normal(name):
    return HASH.sub("", name)


class Function:
    def __init__(self, address, name):
        self.address = address
        self.end = address
        self.name = normal(name)
        self.own = 0  # deepest modelled stack depth inside the function
        self.calls = []  # (depth at the site, target address, is_tail, text)
        self.indirect = []  # instruction text of unfollowed indirect sites
        self.inferred = 0  # sites followed using a register or stack-slot candidate
        self.tables = 0
        self.problems = []
        self.probes = 0  # page steps of the frame followed by a probe write
        self.unprobed = []  # frame steps of a page or more with no probe


class Memory:
    """Initialised bytes of an ELF64 kernel, by virtual address."""

    def __init__(self, path):
        with open(path, "rb") as source:
            self.data = source.read()
        if self.data[:5] != b"\x7fELF\x02":
            raise SystemExit("kernel-stack-estimate: not an ELF64 kernel")
        shoff, = struct.unpack_from("<Q", self.data, 0x28)
        shentsize, shnum, shstrndx = struct.unpack_from("<HHH", self.data, 0x3a)
        headers = [struct.unpack_from("<IIQQQQ", self.data, shoff + i * shentsize) for i in range(shnum)]
        names = headers[shstrndx][4]
        self.sections = []
        self.got = None
        for name, kind, _flags, address, offset, size in headers:
            label = self.data[names + name:self.data.index(b"\0", names + name)].decode()
            if kind == 1 and address:
                self.sections.append((address, size, offset))
                if label == ".got":
                    self.got = (address, address + size)

    def word(self, address, in_got=False):
        if in_got and not (self.got and self.got[0] <= address < self.got[1]):
            return None
        for start, size, offset in self.sections:
            if start <= address and address + 8 <= start + size:
                return struct.unpack_from("<Q", self.data, offset + address - start)[0]
        return None


def family(register):
    """The 64-bit register a sub-register belongs to (%eax, %al -> %rax)."""
    name = register[1:]
    numbered = re.match(r"^r(\d+)[dwb]?$", name)
    if numbered:
        return "%r" + numbered.group(1)
    legacy = {"a": "rax", "b": "rbx", "c": "rcx", "d": "rdx"}
    if len(name) == 2 and name[0] in legacy and name[1] in "xlh":
        return "%" + legacy[name[0]]
    if name[0] == "e" and len(name) == 3:
        return "%r" + name[1:]
    for wide in ("si", "di", "bp", "sp"):
        if name in (wide, wide + "l"):
            return "%r" + wide
    return register


def last_operand(operands):
    depth = 0
    for index in range(len(operands) - 1, -1, -1):
        if operands[index] == ")":
            depth += 1
        elif operands[index] == "(":
            depth -= 1
        elif operands[index] == "," and depth == 0:
            return operands[:index], operands[index + 1:]
    return "", operands


def signed(sign, digits):
    value = int(digits, 16)
    if value >= 1 << 63:
        value -= 1 << 64
    return -value if sign else value


def parse(text, memory):
    functions = []
    current = None
    body = []

    def finish():
        if current is not None:
            model(current, body, memory)

    for line in text.splitlines():
        header = HEADER.match(line)
        if header:
            finish()
            current = Function(int(header.group(1), 16), header.group(2))
            functions.append(current)
            body = []
            continue
        instruction = INSTRUCTION.match(line)
        if instruction and current is not None:
            address = int(instruction.group(1), 16)
            current.end = address + 1
            body.append((address, instruction.group(2).strip()))
    finish()
    for index, function in enumerate(functions[:-1]):
        function.end = max(function.end, functions[index + 1].address)
    return functions


def model(function, body, memory):
    """Walk one function in address order, tracking bytes below its entry RSP.

    After an instruction that never falls through, the next block is assumed
    to start at the deepest depth seen so far, which never understates it.
    """
    depth = 0
    known = {}  # register or stack slot -> candidate function addresses

    def forget_slots():
        for key in [key for key in known if key.endswith(")")]:
            del known[key]

    for index, (address, text) in enumerate(body):
        where = f"{address:x}: {text}"
        parts = text.split(None, 1)
        mnemonic = parts[0]
        while mnemonic in ("lock", "rep", "repz", "repnz", "notrack", "bnd", "data16", "cs", "ds") and len(parts) > 1:
            parts = parts[1].split(None, 1)
            mnemonic = parts[0]
        operands = COMMENT.split(parts[1])[0].strip() if len(parts) > 1 else ""
        transfer = mnemonic == "call" or mnemonic.startswith("j") or mnemonic.startswith("loop")
        pointer = None
        if transfer and operands.startswith("*"):
            through = operands[1:]
            pointer = known.get(family(through) if REGISTER.match(through) else through)
        if not transfer and not mnemonic.startswith(("cmp", "test", "bt", "push")):
            source, destination = last_operand(operands)
            key = family(destination) if REGISTER.match(destination) else destination
            value = None
            if mnemonic in ("mov", "movq", "movabs") or mnemonic.startswith("cmov"):
                load = GOT_LOAD.match(parts[1].strip()) if len(parts) > 1 else None
                constant = re.match(r"^\$0x([0-9a-f]+)$", source)
                if load and memory is not None:
                    word = memory.word(int(load.group(2), 16), in_got=True)
                    value = None if word is None else frozenset([word])
                elif constant:
                    value = frozenset([int(constant.group(1), 16)])
                elif REGISTER.match(source):
                    value = known.get(family(source))
                elif SLOT.match(source):
                    value = known.get(source)
                if mnemonic.startswith("cmov"):
                    # Either value may be there afterwards.
                    value = value | known[key] if value is not None and key in known else None
            known.pop(key, None)
            if value is not None and (REGISTER.match(destination) or SLOT.match(destination)):
                known[key] = value
        if mnemonic.startswith(("push", "pop")) or RSP_DESTINATION.search(operands):
            forget_slots()
        if mnemonic.startswith("push"):
            depth += 8
        elif mnemonic.startswith("pop"):
            if RSP_DESTINATION.search(operands):
                function.problems.append(f"unmodelled %rsp write at {where}")
            depth -= 8
        elif mnemonic in ("leave", "enter"):
            function.problems.append(f"unmodelled %rsp write at {where}")
        elif RSP_DESTINATION.search(operands) and not mnemonic.startswith(READ_ONLY):
            immediate = IMMEDIATE.match(operands)
            if immediate and mnemonic in ("sub", "add"):
                amount = signed(immediate.group(1), immediate.group(2))
                depth += amount if mnemonic == "sub" else -amount
                grown = amount if mnemonic == "sub" else -amount
                if grown >= 4096:
                    following = body[index + 1][1] if index + 1 < len(body) else ""
                    if grown == 4096 and PROBE.match(following):
                        function.probes += 1
                    else:
                        function.unprobed.append(where)
            else:
                function.problems.append(f"unmodelled %rsp write at {where}")
        elif transfer:
            tail = mnemonic != "call"
            direct = DIRECT.match(operands)
            targets = [int(direct.group(1), 16)] if direct else None
            if targets is None and operands.startswith("*"):
                slot = GOT_SLOT.match(parts[1].strip())
                if slot and memory is not None:
                    word = memory.word(int(slot.group(1), 16), in_got=True)
                    targets = None if word is None else [word]
                elif pointer is not None:
                    targets = sorted(pointer)
                    function.inferred += 1
            if targets is not None:
                for target in targets:
                    function.calls.append((depth, target, tail, where))
            elif operands.startswith("*"):
                if tail and jump_table(function, body, index, operands, memory):
                    function.tables += 1
                else:
                    function.indirect.append(where)
            else:
                function.problems.append(f"unreadable transfer at {where}")
        if mnemonic == "call":
            for register in CALLER_SAVED:
                known.pop(register, None)
        if depth < 0:
            function.problems.append(f"model pops below the entry stack pointer at {where}")
            depth = 0
        function.own = max(function.own, depth)
        if mnemonic in ENDS_FLOW:
            depth = function.own


def jump_table(function, body, index, operands, memory):
    """A switch: an absolute table whose first entry is in this function, or
    the `movslq (base,index,4),r; add base,r; jmp *r` relative form."""
    absolute = ABSOLUTE_TABLE.match(operands)
    if absolute:
        if memory is None:
            return False
        first = memory.word(int(absolute.group(1), 16))
        return first is not None and function.address <= first < function.end
    if index >= 2 and re.match(r"^\*%r\w+$", operands):
        register = operands[1:]
        load = TABLE_LOAD.match(body[index - 2][1])
        add = TABLE_ADD.match(body[index - 1][1])
        return bool(load and add and load.group(1) == register and add.group(1) == register)
    return False


def read_allowlist(path):
    entries = {kind: {} for kind in KINDS}
    with open(path, encoding="utf-8") as source:
        for number, line in enumerate(source, 1):
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            fields = line.split("\t")
            if len(fields) != 3 or fields[0] not in KINDS or not fields[1] or len(fields[2].strip()) < 10:
                raise SystemExit(f"kernel-stack-estimate: {path}:{number}: want kind<TAB>function<TAB>reason")
            if fields[1] in entries[fields[0]]:
                raise SystemExit(f"kernel-stack-estimate: {path}:{number}: duplicate {fields[1]}")
            if fields[0] == "recursion" and not LEVELS.match(fields[2]):
                raise SystemExit(f"kernel-stack-estimate: {path}:{number}: a recursion reason starts with levels=N")
            entries[fields[0]][fields[1]] = fields[2]
    return entries


def analyse(functions, allow):
    """Returns (deepest bytes below the interrupted RSP, chain, findings, facts)."""
    starts = {function.address: function for function in functions}
    names = {}
    for function in functions:
        names.setdefault(function.name, function)
    for needed in (ROOT, STUB):
        if needed not in names:
            raise SystemExit(f"kernel-stack-estimate: no {needed} in the kernel")
    findings = []
    reached_indirect = []
    used = {kind: set() for kind in KINDS}
    visited = set()
    tables = 0
    inferred = 0
    memo = {}
    active = []  # functions on the current path
    sites = []  # (depth, is_tail) of the transfer each of them is making
    cycles = {}  # recursion head address -> deepest bytes of one pass
    never = float("inf")
    sys.setrecursionlimit(100000)

    def walk(function):
        """(bytes below entry, chain, index of the outermost active function
        a cut cycle in this subtree closes at)."""
        nonlocal tables, inferred
        if function.address in memo:
            return memo[function.address] + (never,)
        for kind in ("stack-switch", "terminal"):
            if function.name in allow[kind]:
                used[kind].add(function.name)
                return (0, [f"{function.name} ({kind})"], never)
        index = len(active)
        active.append(function)
        sites.append((0, False))
        if function.address not in visited:
            visited.add(function.address)
            tables += function.tables
            inferred += function.inferred
            for problem in function.problems:
                findings.append(f"{function.name}: {problem}")
            if function.indirect:
                reached_indirect.append(function)
                if function.name in allow["indirect"]:
                    used["indirect"].add(function.name)
                else:
                    findings.append(
                        f"{function.name}: unlisted indirect transfer at {function.indirect[0]}"
                        f" ({len(function.indirect)} in this function)")
        best = (function.own, [])
        low = never
        for depth, target, tail, where in function.calls:
            callee = starts.get(target)
            if callee is None:
                if function.address <= target < function.end:
                    if not tail:
                        findings.append(f"{function.name}: call into its own body at {where}")
                    continue
                findings.append(f"{function.name}: direct target is not a function start at {where}")
                continue
            sites[index] = (depth, tail)
            if callee in active:
                head = active.index(callee)
                if callee.name in allow["recursion"]:
                    used["recursion"].add(callee.name)
                    one_pass = sum(d + (0 if t else 8) for d, t in sites[head:])
                    cycles[callee.address] = max(cycles.get(callee.address, 0), one_pass)
                    low = min(low, head)
                else:
                    cycle = [f.name for f in active[head:]] + [callee.name]
                    finding = f"{function.name}: recursion at {where}: " + " -> ".join(cycle)
                    if finding not in findings:
                        findings.append(finding)
                continue
            below, chain, cut = walk(callee)
            low = min(low, cut)
            # A call pushes a return address; a tail jump does not.
            total = depth + (0 if tail else 8) + below
            if total > best[0]:
                best = (total, chain)
        active.pop()
        sites.pop()
        label = f"{function.name} ({function.own})"
        if function.address in cycles:
            levels = int(LEVELS.match(allow["recursion"][function.name]).group(1))
            extra = (levels - 1) * cycles[function.address]
            best = (best[0] + extra, best[1])
            label += f" (+{extra} for recursion levels={levels})"
        result = (best[0], [label] + best[1])
        if low >= index:
            memo[function.address] = result
            low = never
        return result + (low,)

    depth, chain, _ = walk(names[ROOT])
    stub = names[STUB]
    entry_sites = [site for site in stub.calls if starts.get(site[1]) is names[ROOT]]
    if not entry_sites:
        raise SystemExit(f"kernel-stack-estimate: {STUB} does not call {ROOT}")
    for problem in stub.problems:
        findings.append(f"{stub.name}: {problem}")
    # The stub's own pushes and subtractions at the call, and its return address.
    entry = INTERRUPT_FRAME + max(site[0] for site in entry_sites) + 8
    facts = {
        "probed": sum(1 for function in functions if function.probes),
        "unprobed": [f"{function.name}: {where}" for function in functions for where in function.unprobed],
        "entry": entry,
        "indirect": reached_indirect,
        "inferred": inferred,
        "tables": tables,
        "used": used,
        "unused": sorted(f"{kind} {name}" for kind in KINDS for name in set(allow[kind]) - used[kind]),
        "functions": len(visited),
    }
    return entry + depth, chain, findings, facts


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("kernel", help="linked kernel ELF with symbols, or a disassembly with --disassembly")
    parser.add_argument("--disassembly", action="store_true",
                        help="the argument is `objdump -d -C --no-show-raw-insn` output; no memory is read, "
                             "so GOT calls and absolute jump tables count as indirect")
    parser.add_argument("--allowlist", required=True)
    parser.add_argument("--stack-bytes", type=int, default=8 * 4096)
    parser.add_argument("--margin", type=int, default=2048)
    args = parser.parse_args()
    allow = read_allowlist(args.allowlist)
    if args.disassembly:
        memory = None
        with open(args.kernel, encoding="utf-8") as source:
            text = source.read()
    else:
        memory = Memory(args.kernel)
        text = subprocess.run(
            ["objdump", "-d", "-C", "--no-show-raw-insn", "-j", ".text", args.kernel],
            check=True, capture_output=True, text=True,
        ).stdout
    worst, chain, findings, facts = analyse(parse(text, memory), allow)
    limit = args.stack_bytes - args.margin
    sites = sum(len(function.indirect) for function in facts["indirect"])
    print(f"KERNEL STACK INDIRECT sites={sites} functions={len(facts['indirect'])} "
          f"jump-tables={facts['tables']} reachable-functions={facts['functions']} "
          f"inferred-target-sites={facts['inferred']}")
    for function in sorted(facts["indirect"], key=lambda item: (item.name, item.address)):
        listed = "listed" if function.name in allow["indirect"] else "UNLISTED"
        print(f"  indirect {len(function.indirect):>3} {listed} {function.name} "
              f"at {function.address:#x} (callees omitted)")
        for site in function.indirect:
            print(f"    {site}")
    for kind in ("stack-switch", "terminal", "recursion"):
        for name in sorted(facts["used"][kind]):
            print(f"  {kind} {name}")
    for entry in facts["unused"]:
        print(f"  allowlist entry not reached in this kernel: {entry}")
    print(f"KERNEL STACK PROBES functions-with-probed-frames={facts['probed']} "
          f"unprobed-page-steps={len(facts['unprobed'])} (whole kernel)")
    for step in facts["unprobed"]:
        findings.append(f"frame grows a page or more without a stack probe: {step}")
    if worst > limit:
        findings.append(f"deepest direct chain is {worst} bytes, over the limit of {limit}")
    print(f"KERNEL STACK ESTIMATE (advisory lower bound; not a gate) findings={len(findings)} "
          f"worst={worst} limit={limit} stack={args.stack_bytes} margin={args.margin} entry={facts['entry']}")
    if findings:
        for finding in findings:
            print(f"kernel-stack-estimate: {finding}", file=sys.stderr)
        print("deepest direct chain (function, own depth):", file=sys.stderr)
        print("\n".join(f"  {name}" for name in chain), file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
