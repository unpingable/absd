.ifndef FAULT_AFTER_RELEASE
.set FAULT_AFTER_RELEASE, 0
.endif
.ifndef ABSD_RULES
.set ABSD_RULES, 1
.endif
.ifndef REPEAT_PAIRS
.set REPEAT_PAIRS, 0
.endif

.section .note.gnu.property,"a",@note
.align 8
.long 4, 32, 5
.asciz "GNU"
.long 0xc0010001, 4, 11, 0
.long 0xc0010002, 4, 1, 0
.section .note.gnu.build-id,"a",@note
.align 4

.section .text
.global _start
_start:
    mov $12, %rax
    xor %edi, %edi
    syscall
    test %rax, %rax
    je failed
    mov %rax, %r12
    lea 0x2000(%r12), %rdi
    mov $12, %rax
    syscall
    lea 0x2000(%r12), %rcx
    cmp %rcx, %rax
    jne failed

    mov %r12, %rdi
    mov $4096, %rsi
    xor %edx, %edx
    mov $0x32, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %rax
    syscall
    cmp %r12, %rax
    jne failed
.if FAULT_AFTER_RELEASE
    mov (%r12), %rax
    ud2
.endif

    xor %edi, %edi
    mov $4096, %rsi
    mov $3, %rdx
    mov $0x22, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %rax
    syscall
    test %rax, %rax
    je failed
    mov %rax, %r13
    cmpq $0, (%r13)
    jne failed
    movq $0x255, (%r13)
    cmpq $0x255, (%r13)
    jne failed
    mov %r13, %rdi
    mov $4096, %rsi
    mov $11, %rax
    syscall
    test %rax, %rax
    jne failed

.if ABSD_RULES
    mov %r12, %rdi
    mov $4096, %rsi
    mov $3, %rdx
    mov $0x32, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %rax
    syscall
    cmp $-22, %rax
    jne failed
    lea 0x3000(%r12), %rdi
    mov $12, %rax
    syscall
    cmp $-12, %rax
    jne failed
    xor %edi, %edi
    mov $12, %rax
    syscall
    lea 0x2000(%r12), %rcx
    cmp %rcx, %rax
    jne failed

    xor %edi, %edi
    mov $4096, %rsi
    mov $3, %rdx
    mov $0x22, %r10d
    xor %r8d, %r8d
    xor %r9d, %r9d
    mov $9, %rax
    syscall
    cmp $-22, %rax
    jne failed

    xor %edi, %edi
    mov $4096, %rsi
    mov $3, %rdx
    mov $2, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %rax
    syscall
    cmp $-22, %rax
    jne failed

    mov %r12, %rdi
    mov $8192, %rsi
    xor %edx, %edx
    mov $0x32, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %rax
    syscall
    cmp $-22, %rax
    jne failed
.endif

    xor %edi, %edi
    mov $65536, %rsi
    mov $3, %rdx
    mov $0x22, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %rax
    syscall
    test %rax, %rax
    je failed
    mov %rax, %r13
    cmpq $0, (%r13)
    jne failed
    movq $0x256, (%r13)
    cmpq $0x256, (%r13)
    jne failed
    mov %r13, %rdi
    mov $65536, %rsi
    mov $11, %rax
    syscall
    test %rax, %rax
    jne failed

    mov $REPEAT_PAIRS, %r14
    test %r14, %r14
    je completed
repeat_pair:
    xor %edi, %edi
    mov $4096, %rsi
    mov $3, %rdx
    mov $0x22, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %rax
    syscall
    test %rax, %rax
    je failed
    mov %rax, %r13
    cmpq $0, (%r13)
    jne failed
    movq $0x257, (%r13)
    cmpq $0x257, (%r13)
    jne failed
    mov %r13, %rdi
    mov $4096, %rsi
    mov $11, %rax
    syscall
    test %rax, %rax
    jne failed
    dec %r14
    jne repeat_pair
completed:
    mov $60, %rax
    xor %edi, %edi
    syscall
failed:
    mov $60, %rax
    mov $1, %rdi
    syscall

.section .rodata
expected_execfn:
    .asciz "./memory_ops"
expected_random:
    .fill 16, 1, 0x5a
reloc_target:
    .quad 0x255
.section .data.rel.ro,"aw",@progbits
.align 8
relocated_word:
    .quad reloc_target
.section .note.GNU-stack,"",@progbits
