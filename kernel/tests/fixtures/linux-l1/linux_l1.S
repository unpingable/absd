.section .rodata
message:
    .ascii "LINUX L1 OK\n"
message_end:

.section .text
.global _start
.type _start, @function
.macro CHECK_RETURN stage
    pushfq
    pop %r13
    mov $\stage, %r15d
    cmp %r14, %r11
    jne failure
    cmp %r13, %r11
    jne failure
    test $0x200, %r13
    jz failure
    test $0x54100, %r13
    jnz failure
.endm
_start:
    mov $81, %r15d

    pushfq
    pop %r14
    mov $1, %eax
    mov $99, %edi
    lea message(%rip), %rsi
    mov $1, %edx
    syscall
    CHECK_RETURN 87
    cmp $-38, %rax
    je native_control
    cmp $-9, %rax
    jne failure

    mov $82, %r15d
    pushfq
    pop %r14
    mov $1, %eax
    mov $1, %edi
    mov $1, %esi
    mov $8, %edx
    syscall
    CHECK_RETURN 88
    cmp $-14, %rax
    jne failure

    mov $83, %r15d
    pushfq
    pop %r14
    mov $999, %eax
    mov $0x10, %edi
    mov $0x11, %esi
    mov $0x12, %edx
    mov $0x13, %r10d
    mov $0x14, %r8d
    mov $0x15, %r9d
    syscall
    CHECK_RETURN 89
    cmp $-38, %rax
    jne failure

    mov $84, %r15d
    pushfq
    pop %r14
    mov $1, %eax
    mov $1, %edi
    lea message(%rip), %rsi
    mov $(message_end - message), %edx
    syscall
return_point:
    CHECK_RETURN 90
    lea return_point(%rip), %r12
    cmp %r12, %rcx
    jne failure
    mov $85, %r15d
    cmp $(message_end - message), %rax
    jne failure

    xor %edi, %edi
    mov $231, %eax
    syscall

native_control:
    mov $91, %r15d
    cmp $-38, %rax
    jne failure
    pushfq
    orq $0x4000, (%rsp)
    popfq
    mov $999, %eax
    syscall
    pushfq
    pop %r13
    cmp $-38, %rax
    jne failure
    test $0x4000, %r13
    jnz failure
    test $0x200, %r13
    jz failure
    cmp %r13, %r11
    jne failure
    mov $81, %edi
    mov $3, %eax
    int $0x80
    hlt

failure:
    mov %r15, %rdi
    mov $60, %eax
    syscall
    mov $3, %eax
    int $0x80
    hlt
.size _start, .-_start
