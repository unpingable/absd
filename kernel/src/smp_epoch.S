/* Kernel entry from ring 3 keeps the interrupted RFLAGS.AC, which ring 3
   can set. With SMAP enabled a set AC would suspend it for the whole entry,
   so every gate target clears AC first. The kernel never needs AC set: it
   reaches user memory only through its own supervisor mappings. Balanced,
   so frame offsets after it are those of the hardware frame; valid on a
   CPU without SMAP, where AC is only the alignment-check enable. */
.macro clear_ac
    pushfq
    andq $~0x40000, (%rsp)
    popfq
.endm

/* Closed qualification telemetry: invalidate a user interval at the first
   vector instructions, before BKL/EOI/context handling. CS offsets refer to
   the unmodified hardware frame. Preserve every scratch register used by the identity decoder. */
.macro nway_epoch cs_offset, ap=0
    testb $3, \cs_offset(%rsp)
    jz 9f
    pushq %rax
    pushq %rbx
    pushq %rcx
    pushq %rdx
    movq SMP_NWAY_EPOCH_PTR(%rip), %rax
    testq %rax, %rax
    jz 8f
.if \ap
    pushq %rsi
    ap_local %rsi
    movzbl {cpu_identity_id}(%rsi), %ebx
    popq %rsi
    movq SMP_NWAY_EPOCH_PTR(%rip), %rax
.else
    xorl %ebx, %ebx
.endif
    lock incq (%rax,%rbx,8)
8:
    popq %rdx
    popq %rcx
    popq %rbx
    popq %rax
9:
.endm
