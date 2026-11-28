#!/usr/bin/env python3
"""Host execution of the NX guard; CPUID, UART and HLT are substituted.

The real kernel build checks .code16/.code32 encodings; this fixture runs
the same guard in .code64. It proves control flow, not a successful boot.
"""
import argparse
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", type=Path, default=ROOT)
    root = parser.parse_args().source_root
    for file, entry, boundary in [
        ("boot.S", "multiboot_entry:", "mov $0xc0000080, %ecx"),
        ("ap_boot.S", "ap_trampoline_start:", "movl $0xc0000080, %ecx"),
    ]:
        source = (root / "src" / file).read_text().split(entry, 1)[1]
        source = re.sub(r"/\*.*?\*/", "", source, flags=re.S)
        require(source.count(boundary) == 1, file + ": EFER access not uniquely located")
        require("require_nx" in source.split(boundary, 1)[0],
                file + ": NX guard missing before EFER access")
        require('include_str!("boot_nx.S")' in
                (root / "src" / ("main.rs" if file == "boot.S" else "ap.rs")).read_text(),
                file + ": guard definition not included")
        if file == "boot.S":
            require(source.index("mov %ebx, %edi") < source.index("require_nx"),
                    "guard destroys Multiboot pointer")
        else:
            require(source.index("require_nx") < source.index("popw %bx"),
                    "guard destroys AP relocation base")

    guard = (root / "src/boot_nx.S").read_text()
    serial = (root / "src/serial.rs").read_text()
    divisor = re.findall(
        r"outb\(COM1 \+ 3, 0x80\);\s*"
        r"outb\(COM1, (0x[0-9a-fA-F]+|[0-9]+)\);\s*"
        r"outb\(COM1 \+ 1, (0x[0-9a-fA-F]+|[0-9]+)\);", serial)
    require(len(divisor) == 1, "serial.rs: UART divisor not uniquely located")
    divisor_low, divisor_high = (int(byte, 0) for byte in divisor[0])
    with tempfile.TemporaryDirectory(prefix="absd-nx-") as directory:
        work = Path(directory)
        for name, maximum, features, ready, expected in [
            ("no-leaf", 0x80000000, 0xffffffff, 0x20, 42),
            ("no-nx", 0x80000001, 0xffefffff, 0x20, 42),
            ("uart-stuck", 0x80000001, 0, 0, 42),
            ("nx", 0x80000008, 1 << 20, 0x20, 0),
        ]:
            # Leave all arithmetic, branches, register use and poll bounds
            # intact. Replace only instructions unavailable in userspace.
            body = re.sub(r"(?m)^(\s*)cpuid\s*$", "\\1fixture_cpuid", guard)
            body = re.sub(r"(?m)^(\s*)outb %al, %dx.*$", "\\1fixture_out", body)
            body = re.sub(r"(?m)^(\s*)inb %dx, %al.*$",
                          rf"\g<1>movb ${ready}, %al", body)
            body = re.sub(r"(?m)^(\s*)hlt\s*$", "\\1jmp fixture_halt", body)
            fixture = f"""
.macro fixture_cpuid
    cmpl $0x80000000, %eax
    je 91f
    cmpl $0x80000001, %eax
    jne fixture_bad
    movl ${features}, %edx
    jmp 92f
91: movl ${maximum}, %eax
92: movl $0xbad, %ebx
    movl $0xbad, %ecx
    incl %r9d
.endm
.macro fixture_out
    movzwl %dx, %r8d
    shll $8, %r8d
    movb %al, %r8b
    cmpw $0x3fb, %dx
    jne 93f
    movb %al, %r10b /* LCR, including DLAB */
93: testb $0x80, %r10b
    jz 95f
    cmpw $0x3f8, %dx
    jne 94f
    movzbl %al, %r11d /* divisor low */
94: cmpw $0x3f9, %dx
    jne 95f
    movzbl %al, %r12d /* divisor high */
95:
.endm
{body}
.text
.global _start
_start:
    movl $0x12345678, %edi
    movl $0x87654321, %esi
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    xorl %r10d, %r10d
    movl $-1, %r11d
    movl $-1, %r12d
    require_nx
    testl %r8d, %r8d
    jnz fixture_bad
    cmpl $2, %r9d
    jne fixture_bad
    cmpl $0x12345678, %edi
    jne fixture_bad
    cmpl $0x87654321, %esi
    jne fixture_bad
    xorl %edi, %edi
    jmp fixture_exit
fixture_halt:
    cmpl $0x3f84e, %r8d /* last port write: COM1 byte N */
    jne fixture_bad
    cmpl ${divisor_low}, %r11d
    jne fixture_bad_divisor
    cmpl ${divisor_high}, %r12d
    jne fixture_bad_divisor
    movl $42, %edi
    jmp fixture_exit
fixture_bad_divisor:
    movl $44, %edi /* UART divisor differs from serial.rs */
    jmp fixture_exit
fixture_bad:
    movl $43, %edi
fixture_exit:
    movl $60, %eax
    syscall
.section .note.GNU-stack,"",@progbits
"""
            source = work / "fixture.S"
            binary = work / "fixture"
            source.write_text(fixture)
            subprocess.run(["cc", "-nostdlib", "-no-pie", str(source),
                            "-o", str(binary)], check=True)
            result = subprocess.run([str(binary)], timeout=5)
            require(result.returncode != 44,
                    f"{name}: UART divisor differs from serial.rs "
                    f"({divisor_high:#x}:{divisor_low:#x})")
            require(result.returncode == expected,
                    f"{name}: got {result.returncode}, expected {expected}")
            print(f"boot-nx: {name} PASS")


if __name__ == "__main__":
    main()
