/* Split-root entry and return (`low-region` kernels, BSP only).

   A low-base address space is a root whose PML4 entry 0 is the process's own
   table; the kernel is not mapped at its identity addresses there. Every root
   maps the kernel, supervisor-only, at the alias (identity + ALIAS). The CPU
   tables (IDT, GDT, TSS) and every gate use alias addresses, so an interrupt
   or SYSCALL taken under any root starts on alias code and an alias stack.

   Entry: each gate lands on a thunk that leaves a split root for the boot
   root and moves an alias stack pointer back to identity, then jumps to the
   unchanged identity stub. The test is the loaded root itself (PML4 entry 0
   carries the user bit only in a split root), so no flag can disagree.

   Return: `load_user_root` never loads a split root from identity code. It
   records the root in SPLIT_USER_ROOT and stays on the boot root;
   `split_iretq` then moves to the alias stack and alias code, loads the
   root, and returns. SPLIT_USER_ROOT is written by `load_user_root`, which
   every path that selects a user root passes through, and cleared by
   `forget_user_root` where the kernel abandons a user context, so it names
   the root of the user context the next return resumes, or zero. A return
   to ring 3 with zero stays on the boot root, where a low address is the
   kernel's supervisor-only identity map: the process faults, the kernel is
   not exposed. */

.macro split_enter
    pushq %rax
    pushq %rcx
    movabsq $0xffff800000000000, %rcx
    movq %cr3, %rax
    testb $4, (%rax,%rcx)            /* this root's PML4 entry 0: user bit */
    jz 71f
    movq $boot_pml4, %rax
    movq %rax, %cr3
71:
    cmpq %rcx, %rsp
    jb 72f
    subq %rcx, %rsp                  /* alias stack to identity */
72:
    popq %rcx
    popq %rax
.endm

.macro load_user_root reg
    testb $4, (\reg)                 /* target root's PML4 entry 0 */
    jz 73f
    movq \reg, SPLIT_USER_ROOT(%rip)
    movq $boot_pml4, \reg
    jmp 74f
73:
    movq $0, SPLIT_USER_ROOT(%rip)
74:
    movq \reg, %cr3
.endm

/* The kernel has left the user context for good (reap, CPU switch): no
   return may reload its root until `load_user_root` selects one again. */
.macro forget_user_root
    movq $0, SPLIT_USER_ROOT(%rip)
.endm

.macro split_iretq
    testb $3, 8(%rsp)                /* returning to ring 3? */
    jz 79f
    cmpq $0, SPLIT_USER_ROOT(%rip)
    je 79f
    pushq %rax
    pushq %rcx
    movabsq $0xffff800000000000, %rcx
    /* The next entry from this root must find its stack through the alias. */
    movq BSP_CPU_LOCAL+{cpu_tss_rsp0}(%rip), %rax
    cmpq %rcx, %rax
    jae 77f
    addq %rcx, %rax
    movq %rax, BSP_CPU_LOCAL+{cpu_tss_rsp0}(%rip)
77:
    addq %rcx, %rsp
    leaq 78f(%rip), %rax
    addq %rcx, %rax
    jmpq *%rax
78:
    movq SPLIT_USER_ROOT(%rip), %rax
    movq %rax, %cr3
    popq %rcx
    popq %rax
79:
    iretq
.endm

.section .text
.balign 64
.global split_entry_thunks
split_entry_thunks:
.set split_vector, 0
.rept 256
    .balign 64
    pushfq                          /* a ring-3 AC must not suspend SMAP */
    andq $~0x40000, (%rsp)
    popfq
    split_enter
    jmpq *(split_entry_targets + 8 * split_vector)(%rip)
    .set split_vector, split_vector + 1
.endr
.balign 64
.global split_entry_thunks_end
split_entry_thunks_end:

/* SYSCALL does not switch stacks: take the kernel stack first, exactly as
   linux_syscall_stub does, then leave a split root. */
.global split_syscall_entry
.type split_syscall_entry, @function
split_syscall_entry:
    movq %rsp, BSP_CPU_LOCAL+{cpu_linux_user_rsp}(%rip)
    movq BSP_CPU_LOCAL+{cpu_tss_rsp0}(%rip), %rsp
    split_enter
    jmpq *split_syscall_target(%rip)

.section .rodata
.balign 8
split_syscall_target:
    .quad linux_syscall_stub_on_kernel_stack

.section .bss
.balign 8
.global split_entry_targets
split_entry_targets:
    .skip 256 * 8
.global SPLIT_USER_ROOT
SPLIT_USER_ROOT:
    .skip 8
.section .text
