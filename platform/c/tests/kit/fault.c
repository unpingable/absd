/* Ends with a CPU fault on purpose, so the shell's fault report can be
   checked against the kernel's own USER FAULT line (#231). Each mode
   prints one line and flushes it before faulting. x86-64 only (ud2, divq).
   page:       a write to 0x10000000010: page fault "not mapped", error
               0x6, vector 14. The address is in PML4 entry 2, which no
               user root has: vm::create fills only entry 0 (the shared
               supervisor map) and entry 1 (the user region, at most
               3 GiB), so this is unmapped whatever the user maps.
   null-write: a write to 0x10: page fault "not permitted", error 0x7.
   null-read:  a read of 0x10: page fault "not permitted", error 0x5.
               Page 0 is in PML4 entry 0, a present supervisor mapping,
               not an unmapped null page: user mode can neither write
               nor read it.
   opcode:     ud2: invalid opcode, vector 6
   divide:     div by zero: divide error, vector 0
   The three memory modes fault at a global asm label and print its
   address first ("at pc 0x..."), so the shell's reported PC (kernel
   wait_outcome_pc) must equal the instruction the program names. */
#include <stdio.h>
#include <string.h>

/* The faulting instructions, defined by the asm below. */
extern const char absd_fault_page_insn[], absd_fault_null_write_insn[], absd_fault_null_read_insn[];

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "";
    if (strcmp(mode, "page") == 0) {
        printf("about to write 0x10000000010 at pc %#lx\n", (unsigned long)absd_fault_page_insn);
        fflush(stdout);
        __asm__ volatile(".globl absd_fault_page_insn\nabsd_fault_page_insn:\n\tmovl $1, (%0)"
                         : : "r"(0x0000010000000010UL) : "memory");
    } else if (strcmp(mode, "null-write") == 0) {
        printf("about to write 0x10 at pc %#lx\n", (unsigned long)absd_fault_null_write_insn);
        fflush(stdout);
        __asm__ volatile(".globl absd_fault_null_write_insn\nabsd_fault_null_write_insn:\n\tmovl $1, (%0)"
                         : : "r"(0x10UL) : "memory");
    } else if (strcmp(mode, "null-read") == 0) {
        int value;
        printf("about to read 0x10 at pc %#lx\n", (unsigned long)absd_fault_null_read_insn);
        fflush(stdout);
        __asm__ volatile(".globl absd_fault_null_read_insn\nabsd_fault_null_read_insn:\n\tmovl (%1), %0"
                         : "=r"(value) : "r"(0x10UL) : "memory");
        printf("read %d\n", value);
    } else if (strcmp(mode, "opcode") == 0) {
        printf("about to execute ud2\n"); fflush(stdout);
        __asm__ volatile("ud2");
    } else if (strcmp(mode, "divide") == 0) {
        printf("about to divide by zero\n"); fflush(stdout);
        unsigned long zero = 0;
        __asm__ volatile("xor %%edx, %%edx\n\tmov $1, %%eax\n\tdivq %0" : : "r"(zero) : "rax", "rdx", "cc");
    } else {
        fprintf(stderr, "fault: unknown mode %s (page, null-write, null-read, opcode or divide)\n", mode);
        return 2;
    }
    printf("still running\n");
    return 1;
}
