/* Foreign wire v3 guest child (user/src/bin/foreign_v3.rs), linked at 2 MiB.
   It knows no operating system: it issues SYSCALL with numbers the kernel
   used to interpret (60 and 231) and others, and checks exactly what each
   reply changed. scripts/test-low-region-fixture.py pins the bytes.

     as --64 -o child.o child.S && ld -Ttext=0x200000 --oformat binary -o child.bin child.o */
    .text
    .globl _start
_start:
    /* A: result 0, result 1 and a clear carry are all written. */
    movl $4, %eax
    movl $0x11, %edi
    movl $0x22, %esi
    movl $0x33, %edx
    movl $0x44, %r10d
    movl $0x55, %r8d
    movl $0x66, %r9d
    stc
    syscall
    jc fail
    cmpq $5, %rax
    jne fail
    cmpq $0x1234, %rdx
    jne fail
    /* B: number 60 is data. Carry set, result 0 written, RDX not named. */
    movl $60, %eax
    movl $0x33, %edx
    clc
    syscall
    jnc fail
    cmpq $22, %rax
    jne fail
    cmpq $0x33, %rdx
    jne fail
    /* C: number 231 is data. The first reply restarts the call; RBX counts
       how often this instruction sequence ran after the restart point. */
    xorl %ebx, %ebx
    movl $231, %eax
    syscall
    incl %ebx
    cmpq $7, %rax
    jne fail
    cmpl $1, %ebx
    jne fail
    /* D: the supervisor's verdict ends the child; nothing after it runs. */
    movl $1, %eax
    movl $9, %edi
    syscall
fail:
    ud2
    /* Only reached when the supervisor resumes here: a child that never
       traps again, for the supervisor-loss case. */
spin:
    jmp spin
