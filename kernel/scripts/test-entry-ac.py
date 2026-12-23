#!/usr/bin/env python3
"""Every gate target that ring 3 can reach clears RFLAGS.AC first.

With SMAP on, a set AC flag suspends it, and ring 3 can set AC. An
interrupt, exception or `int` gate keeps the interrupted flags, so each
entry stub must begin with `clear_ac` (src/smp_epoch.S). SYSCALL entry
clears AC through IA32_FMASK instead. This is a source check: it proves the
stubs are written that way, not that a CPU ran them.
"""
import argparse
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]

# Labels and macro-generated labels that are IDT gate targets.
GATES = {
    "boot.S": [
        "breakpoint_stub:", "page_fault_stub:", "nmi_stub:",
        "machine_check_stub:", "exception_stub_\\vector:",
        "spurious_interrupt_stub:", "syscall_stub:", "double_fault_stub:",
        "serial_stub:", "block_stub:", "bsp_ap_ack_stub:",
        "xhci_interrupt_stub:", "timer_stub:", "ps2_keyboard_stub:",
    ],
    "ap_user.S": [
        "ap_user_spurious_stub:", "ap_user_syscall_stub:",
        "ap_user_exception_\\vector:", "\\name:", "ap_user_timer_stub:",
    ],
}


def require(condition, message):
    if not condition:
        raise SystemExit("test-entry-ac: " + message)


def first_instruction(lines, start):
    for line in lines[start:]:
        text = re.sub(r"/\*.*?\*/", "", line).strip()
        if text and not text.startswith((".", "/*", "*")):
            return text
    return ""


def check(root):
    macro = (root / "src/smp_epoch.S").read_text()
    body = macro.split(".macro clear_ac", 1)
    require(len(body) == 2, "clear_ac macro missing")
    body = [l.strip() for l in body[1].split(".endm", 1)[0].splitlines() if l.strip()]
    require(body == ["pushfq", "andq $~0x40000, (%rsp)", "popfq"],
            "clear_ac does not clear exactly AC and stay balanced")
    for name, labels in GATES.items():
        lines = (root / "src" / name).read_text().splitlines()
        for label in labels:
            at = [i for i, line in enumerate(lines) if line == label]
            require(len(at) == 1, f"{name}: {label} not uniquely located")
            require(first_instruction(lines, at[0] + 1) == "clear_ac",
                    f"{name}: {label} does not begin with clear_ac")
        # No gate-like label was added without being listed here.
        stubs = {l for l in lines if re.fullmatch(r"[a-z_0-9]+_stub:", l)}
        known = set(labels) | {"linux_syscall_stub:"}
        require(stubs <= known, f"{name}: unlisted stubs {sorted(stubs - known)}")
    # The exception tables the IDTs are filled from name exactly the
    # exception stubs, one per vector, in order: no entry is bound to a
    # common handler past its stub's clear.
    for name, table, stub in (("boot.S", "exception_stub_table:", "exception_stub_"),
                              ("ap_user.S", "ap_user_exception_table:", "ap_user_exception_")):
        text = (root / "src" / name).read_text().split("\n" + table + "\n", 1)
        require(len(text) == 2, f"{name}: {table} not located")
        body = text[1].split("\n.section", 1)[0]
        lines_ = [l.strip() for l in body.splitlines() if l.strip()]
        require(all(l.startswith(".quad ") for l in lines_), f"{name}: {table} holds more than entries")
        entries = [e.strip() for l in lines_ for e in l[len(".quad "):].split(",")]
        require(entries == [f"{stub}{n}" for n in range(32)],
                f"{name}: {table} does not bind each vector to its own stub")
    # Every IDT handler the bootstrap processor installs is one of them.
    main = (root / "src/main.rs").read_text()
    installed = set(re.findall(
        r"IdtEntry::(?:user_)?handler\(\s*core::ptr::addr_of!\((\w+)\)", main))
    listed = {l[:-1] for l in GATES["boot.S"]} | {"bsp_user_stop_stub"}
    require(installed and installed <= listed,
            f"main.rs installs unlisted gate targets {sorted(installed - listed)}")
    # The application processors' own gates (kernel-only and fixture APs)
    # and the low-region alias thunks every bootstrap gate passes through
    # first carry the sequence itself: their units do not see the macro.
    inline = ["pushfq", "andq $~0x40000, (%rsp)", "popfq"]

    def begins_inline(lines, start):
        code = []
        for line in lines[start:]:
            text = re.sub(r"/\*.*?\*/", "", line).strip()
            if text and not text.startswith((".balign", "/*", "*")):
                code.append(text)
            if len(code) == 3:
                break
        return code == inline

    ap_boot = (root / "src/ap_boot.S").read_text().splitlines()
    ap_gates = ["ap_ipi_stub", "ap_spurious_stub", "ap_unexpected_stub"]
    for label in ap_gates:
        at = [i for i, line in enumerate(ap_boot) if line == label + ":"]
        require(len(at) == 1, f"ap_boot.S: {label} not uniquely located")
        require(begins_inline(ap_boot, at[0] + 1),
                f"ap_boot.S: {label} does not clear AC first")
    stubs = {l[:-1] for l in ap_boot if re.fullmatch(r"[a-z_0-9]+_stub:", l)}
    require(stubs <= set(ap_gates), f"ap_boot.S: unlisted stubs {sorted(stubs - set(ap_gates))}")
    ap = (root / "src/ap.rs").read_text()
    installed = set(re.findall(r"IdtGate::new\(\s*core::ptr::addr_of!\((\w+)\)", ap))
    require(installed and installed <= set(ap_gates),
            f"ap.rs installs unlisted gate targets {sorted(installed - set(ap_gates))}")
    # The fixture application processors' IDT takes its targets from
    # ap_user.S only: three named stubs, the stop entry and the table of
    # exception stubs, all listed above.
    smp = (root / "src/smp_user.rs").read_text()
    table = smp.split("fn install_ap_idt", 1)
    require(len(table) == 2, "smp_user.rs: install_ap_idt not located")
    table = table[1].split("\n}\n", 1)[0]
    used = set(re.findall(r"addr_of!\((\w+)\)", table))
    allowed = {"ap_user_syscall_stub", "ap_user_stop_stub", "ap_user_timer_stub",
               "ap_user_spurious_stub", "ap_user_exception_table"}
    require(used and used <= allowed,
            f"smp_user.rs installs unlisted gate targets {sorted(used - allowed)}")
    check_ap_exception_nesting(root)
    split = (root / "src/split_root.S").read_text().splitlines()
    at = [i for i, line in enumerate(split) if line.strip() == ".rept 256"]
    require(len(at) == 1, "split_root.S: entry thunk block not uniquely located")
    require(begins_inline(split, at[0] + 1),
            "split_root.S: an entry thunk does not clear AC first")
    udev = (root / "src/syscalls/udev.rs").read_text()
    stub = udev.split('"udev_interrupt_stub:",', 1)[1]
    code = [l.strip() for l in stub.splitlines() if l.strip().startswith('"')][:3]
    require(code == ['"    pushfq",', '"    andq $~0x40000, (%rsp)",', '"    popfq",'],
            "udev interrupt stub does not clear AC first")
    linux = (root / "src/arch/x86_64/linux_syscall.rs").read_text()
    mask = re.search(r"SYSCALL_FLAG_MASK: u64 = (0x[0-9a-f_]+)", linux)
    require(mask and int(mask.group(1).replace("_", ""), 16) & 0x40000,
            "SYSCALL flag mask does not clear AC")
    # The whole of `configure`, the only code that sets SYSCALL up, is
    # pinned by digest (comments and whitespace aside): its MSR write
    # helper, the per-feature target, the mask, and the read-back that
    # stops the boot unless the CPU holds that target and a mask with AC.
    # A change to any of it must come with a new digest here.
    def squash(text):
        text = re.sub(r"//[^\n]*", "", text)
        return re.sub(r"\s+", " ", text).strip()

    setup = linux.split("pub unsafe fn configure() {", 1)
    require(len(setup) == 2, "SYSCALL setup not located")
    setup = setup[1].split("#[cfg(test)]", 1)[0]
    import hashlib
    require(hashlib.sha256(squash(setup).encode()).hexdigest() == SYSCALL_SETUP,
            "SYSCALL setup differs from the checked text")
    for text in ("target == entry && mask == SYSCALL_FLAG_MASK && mask & 0x4_0000 != 0",
                 "read(0xc000_0082), read(0xc000_0084)"):
        require(text in setup, "SYSCALL setup lost its read-back")
    # A scan, not a proof: no other source spells either MSR's number in
    # hexadecimal or passes its constant.
    for name in ("IA32_FMASK", "IA32_LSTAR"):
        value = re.findall(rf"pub const {name}: u32 = (0x[0-9a-f_]+);", linux)
        require(len(value) == 1, f"{name} not defined exactly once")
        number = value[0].replace("_", "").lower()
        for path in sorted((root / "src").rglob("*")):
            if path.suffix not in (".rs", ".S") or path.name == "linux_syscall.rs":
                continue
            text = path.read_text().replace("_", "").lower()
            require(number not in text and name.lower().replace("_", "") + "," not in text
                    and name.lower().replace("_", "") + ")" not in text,
                    f"{path.name} names {name}")


SYSCALL_SETUP = "ff307ccd5074b10dd6181aeaf26e013f004035cea4f69879845a0e3b0616d63e"

# Every gate target this check knows, as docs/KERNEL-MAP.md must name it.
DOCUMENTED = [
    "breakpoint_stub", "page_fault_stub", "nmi_stub", "machine_check_stub",
    "exception_stub_N", "spurious_interrupt_stub", "syscall_stub",
    "double_fault_stub", "serial_stub", "block_stub", "bsp_ap_ack_stub",
    "xhci_interrupt_stub", "ps2_keyboard_stub", "timer_stub", "bsp_user_stop_stub",
    "udev_interrupt_stub", "linux_syscall_stub", "ap_user_spurious_stub",
    "ap_user_syscall_stub", "ap_user_exception_N", "ap_user_timer_stub",
    "ap_user_stop_stub", "ap_ipi_stub", "ap_spurious_stub",
    "ap_unexpected_stub", "split_syscall_entry",
]


def check_ap_exception_nesting(root):
    """Only pre-lookup and terminal AP RIPs take the nested path."""
    source = (root / "src/ap_user.S").read_text()
    code = [line.strip() for line in re.sub(r"/\*.*?\*/", "", source, flags=re.S).splitlines()
            if line.strip()]
    labels = [
        "ap_user_exception_kernel:", "ap_user_page_fault_lookup_end:",
        "ap_user_exception_common_lookup_end:", "ap_user_exception_kernel_lookup_end:",
        "ap_user_exception_nested:", "ap_user_exception_nested_end:",
    ]
    for label in labels:
        require(code.count(label) == 1, f"AP nesting boundary {label} not uniquely located")
    page_fault = code.index("ap_user_page_fault:")
    page_fault_end = code.index("ap_user_page_fault_lookup_end:")
    common = code.index("ap_user_exception_common:")
    common_end = code.index("ap_user_exception_common_lookup_end:")
    kernel = code.index("ap_user_exception_kernel:")
    kernel_end = code.index("ap_user_exception_kernel_lookup_end:")
    report = code.index("ap_user_exception_report:")
    nested = code.index("ap_user_exception_nested:")
    nested_end = code.index("ap_user_exception_nested_end:")
    stub = code.index("ap_user_exception_\\vector:")
    first_stub = code.index("ap_exception 0, 0")
    error_vectors = {8, 10, 11, 12, 13, 14, 17, 21, 29, 30}
    vectors = [f"ap_exception {vector}, {int(vector in error_vectors)}" for vector in range(32)]
    require(code[first_stub:first_stub + 32] == vectors and first_stub + 32 == page_fault,
            "AP linked entry range must begin with all 32 vector stubs")
    require(stub < first_stub < page_fault < page_fault_end < common < common_end
            < kernel < kernel_end < report < nested < nested_end,
            "AP pre-lookup and terminal ranges are out of order")
    require(code[page_fault + 1:page_fault + 6] == [
        "nway_epoch 16, 1", "testb $3, 16(%rsp)", "jnz .Lap_user_stack_fault",
        "pushq $14", "jmp ap_user_exception_common",
    ], "AP ring-0 page fault bypasses the nesting guard")
    require(code[common + 1:common + 5] == [
        "cld", "testb $3, 24(%rsp)", "jz ap_user_exception_kernel", "nway_epoch 24, 1",
    ], "AP normalized frame must send ring 0 to the guard before AP-local reads")
    ranges = [
        ("ap_user_exception_0", "ap_user_page_fault_lookup_end"),
        ("ap_user_exception_common", "ap_user_exception_common_lookup_end"),
        ("ap_user_exception_kernel", "ap_user_exception_kernel_lookup_end"),
        ("ap_user_exception_nested", "ap_user_exception_nested_end"),
    ]
    expected = ["movq 16(%rsp), %rax"]
    for number, (start, end) in enumerate(ranges, 1):
        expected += [
            f"leaq {start}(%rip), %rcx", "cmpq %rcx, %rax", f"jb {number}f",
            f"leaq {end}(%rip), %rcx", "cmpq %rcx, %rax",
            "jb ap_user_exception_nested", f"{number}:",
        ]
    expected += [
        "ap_local %r15", "ap_user_exception_kernel_lookup_end:",
        "movq (%rsp), %rdi", "movq 8(%rsp), %rsi", "movq 16(%rsp), %rdx",
    ]
    require(code[kernel + 1:kernel + 1 + len(expected)] == expected,
            "AP saved RIP ranges must end after each lookup and include the terminal path")
    require(code[page_fault_end - 1:page_fault_end + 1]
            == ["ap_local %r14", "ap_user_page_fault_lookup_end:"]
            and code[common_end - 1:common_end + 1]
            == ["ap_local %r15", "ap_user_exception_common_lookup_end:"],
            "AP pre-lookup ranges include post-lookup code")
    require(code[report - 1:report + 3] == [
        "leaq {cpu_report_stack_top}(%r15), %rsp", "ap_user_exception_report:",
        "call kernel_exception_report", "hlt",
    ], "AP ordinary report path lost its stack pivot")
    require(code[nested + 1:nested + 27] == [
        "cli", "movabsq $0x0a0d5453454e5041, %rbx", "1:", "movl $65536, %ecx",
        "movw $0x3fd, %dx", "2:", "inb %dx, %al", "testb $0x20, %al", "jnz 3f",
        "decl %ecx", "jnz 2b", "jmp 4f", "3:", "movw $0x3f8, %dx", "movb %bl, %al",
        "outb %al, %dx", "shrq $8, %rbx", "jnz 1b", "4:", "movl $42, %eax",
        "movw $0xf4, %dx", "outl %eax, %dx", "5:", "hlt", "jmp 5b",
        "ap_user_exception_nested_end:",
    ], "AP nested terminal path lost its bounded report, distinct status, IF-clear halt, or end")
    require(code[stub + 1:stub + 12] == [
        "clear_ac", ".if \\vector == 14", "jmp ap_user_page_fault", ".else",
        ".if \\has_error == 0", "pushq $0", ".endif", "pushq $\\vector",
        "jmp ap_user_exception_common", ".endif", ".endm",
    ], "AP exception vectors must normalize the frame and reach the guard")
    epoch = (root / "src/smp_epoch.S").read_text().split(".macro nway_epoch", 1)[1]
    require(epoch.splitlines()[1:3] == ["    testb $3, \\cs_offset(%rsp)", "    jz 9f"],
            "AP ring-0 page fault must skip epoch identity reads before the guard")


def check_doc(root):
    """The gate table in the contract names every gate, and no other."""
    text = (root / "docs/KERNEL-MAP.md").read_text()
    section = text.split("## Every gate and RFLAGS.AC", 1)
    require(len(section) == 2, "docs/KERNEL-MAP.md: gate table missing")
    section = section[1].split("\n## ", 1)[0]
    rows = [l for l in section.splitlines() if l.startswith("| `")]
    named = [n for l in rows for n in re.findall(r"`(\w+)`", l.split("|")[1])]
    require(sorted(named) == sorted(DOCUMENTED),
            "docs/KERNEL-MAP.md gate table differs from the checked set: "
            f"{sorted(set(named) ^ set(DOCUMENTED))}")
    listed = {l[:-1].replace("\\vector", "N") for ls in GATES.values() for l in ls}
    listed.discard("\\name")
    require(listed <= set(DOCUMENTED), f"undocumented gates {sorted(listed - set(DOCUMENTED))}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", type=Path, default=ROOT)
    parser.add_argument("--mutants", action="store_true")
    args = parser.parse_args()
    check(args.source_root)
    check_doc(args.source_root)
    if args.mutants:
        import shutil, tempfile
        killed = 0
        cases = [("boot.S", "\ntimer_stub:\n    clear_ac\n", "\ntimer_stub:\n"),
                 ("boot.S", "\nsyscall_stub:\n    clear_ac\n", "\nsyscall_stub:\n    nop\n    clear_ac\n"),
                 ("ap_user.S", "\nap_user_exception_\\vector:\n    clear_ac\n", "\nap_user_exception_\\vector:\n"),
                 ("ap_user.S", "    jb ap_user_exception_nested\n1:\n", "1:\n"),
                 ("ap_user.S", "leaq ap_user_exception_0(%rip), %rcx", "leaq ap_user_page_fault(%rip), %rcx"),
                 ("ap_user.S", "leaq ap_user_exception_common_lookup_end(%rip), %rcx", "leaq ap_user_exception_report(%rip), %rcx"),
                 ("ap_user.S", "leaq ap_user_exception_nested_end(%rip), %rcx", "leaq ap_user_exception_nested(%rip), %rcx"),
                 ("ap_user.S", "    movl $65536, %ecx\n", ""),
                 ("smp_epoch.S", "andq $~0x40000, (%rsp)", "andq $~0x200, (%rsp)"),
                 ("ap_boot.S", "\nap_ipi_stub:\n    pushfq", "\nap_ipi_stub:\n    nop\n    pushfq"),
                 ("ap_boot.S", "\nap_unexpected_stub:\n    pushfq", "\nap_unexpected_stub:\n    cld\n    pushfq"),
                 ("split_root.S", "    popfq\n    split_enter\n    jmpq", "    split_enter\n    popfq\n    jmpq"),
                 ("boot.S", ".quad exception_stub_4, exception_stub_5, exception_stub_6,", ".quad exception_stub_4, exception_stub_5, exception_common,"),
                 ("ap_user.S", "    .quad ap_user_exception_6\n", "    .quad ap_user_exception_common\n"),
                 ("arch/x86_64/linux_syscall.rs", "write(IA32_FMASK, SYSCALL_FLAG_MASK);", "write(IA32_FMASK, 0);"),
                 ("arch/x86_64/linux_syscall.rs", "write(IA32_FMASK, SYSCALL_FLAG_MASK);", "write(IA32_FMASK, SYSCALL_FLAG_MASK);\n        write(0xc000_0084, 0);"),
                 ("arch/x86_64/linux_syscall.rs", "core::ptr::addr_of!(split_syscall_entry) as u64 + crate::layout::KERNEL_ALIAS_BASE", "let _ = core::ptr::addr_of!(split_syscall_entry);\n            core::ptr::addr_of!(linux_syscall_stub) as u64"),
                 ("arch/x86_64/linux_syscall.rs", "let entry = core::ptr::addr_of!(linux_syscall_stub) as u64;", "let entry = core::ptr::addr_of!(linux_syscall_stub) as u64 + 3;"),
                 ("arch/x86_64/linux_syscall.rs", "in(\"eax\") value as u32,", "in(\"eax\") (value & !0x4_0000) as u32,"),
                 ("arch/x86_64/linux_syscall.rs", "target == entry && mask == SYSCALL_FLAG_MASK && mask & 0x4_0000 != 0", "target == entry"),
                 ("entry_ac.rs", "use core::sync::atomic", "const _STRAY: u32 = 0xc000_0084;\nuse core::sync::atomic"),
                 ("smp_user.rs", "v::AP_TIMER => core::ptr::addr_of!(ap_user_timer_stub)", "v::AP_TIMER => core::ptr::addr_of!(ap_user_unlisted)")]
        for name, old, new in cases:
            with tempfile.TemporaryDirectory(prefix="absd-ac-") as directory:
                copy = Path(directory)
                shutil.copytree(args.source_root / "src", copy / "src")
                target = copy / "src" / name
                text = target.read_text()
                require(text.count(old) == 1, f"mutant site missing in {name}")
                target.write_text(text.replace(old, new))
                try:
                    check(copy)
                except SystemExit:
                    killed += 1
        require(killed == len(cases), f"only {killed}/{len(cases)} mutants refused")
        print(f"ENTRY AC MUTANTS OK killed={killed}/{len(cases)}")
    print("ENTRY AC OK")


if __name__ == "__main__":
    main()
