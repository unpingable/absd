/* #155 F1 guest regression child (docs/LOW-REGION.md). A raw, fixed-address
   ring-3 program for a low-base declared image: text at 2 MiB, everything
   else in [1 MiB, 2 MiB) and [2 MiB + 4 KiB, 20 MiB) declared writable.

   Those ranges are the kernel's own identity addresses: its image, IDT, GDT,
   TSS, per-CPU area and boot page tables. The child overwrites all of it
   with 0x66 from ring 3, spins so timer interrupts are delivered while its
   root is loaded, checks its bytes survived, makes one supervised call whose
   buffer and reply destination are low addresses, and exits 0. On a kernel
   with the #155 defect the first interrupt after the overwrite vectors
   through user bytes.

   Assembled bytes are pinned in user/src/bin/low_region.rs;
   scripts/test-low-region-fixture.py reassembles and compares. */
    .text
    .globl _start
_start:
    /* Hold RFLAGS.AC set for the whole run: every entry from this root,
       timer interrupts and SYSCALL, must reach the kernel with it clear. */
    pushfq
    orl $0x40000, (%rsp)
    popfq
    movabsq $0x6666666666666666, %rax
    movl $0x201000, %edi
    movl $((0x1400000 - 0x201000) / 8), %ecx
    cld
    rep stosq
    movl $0x100000, %edi
    movl $(0x100000 / 8), %ecx
    rep stosq
    /* Stay in ring 3 across many timer ticks. */
    movl $0x80000000, %ecx
1:
    decl %ecx
    jnz 1b
    /* The pages are still ours and still hold our bytes. */
    movl $0x100000, %esi
    movl $(0x100000 / 8), %ecx
2:
    cmpq %rax, (%rsi)
    jne fail
    addq $8, %rsi
    decl %ecx
    jnz 2b
    movl $0x201000, %esi
    movl $((0x1400000 - 0x201000) / 8), %ecx
3:
    cmpq %rax, (%rsi)
    jne fail
    addq $8, %rsi
    decl %ecx
    jnz 3b
    /* write(1, 0x500000, 16): the supervisor reads the buffer through the
       kernel and answers with eight bytes at 0x500100. */
    movl $1, %eax
    movl $1, %edi
    movl $0x500000, %esi
    movl $16, %edx
    syscall
    cmpq $16, %rax
    jne fail
    movabsq $0x4b4f574f4c4c4f46, %rax    /* "FOLLOWOK" */
    cmpq %rax, 0x500100
    jne fail
    movl $60, %eax
    xorl %edi, %edi
    syscall
fail:
    movl $60, %eax
    movl $1, %edi
    syscall
