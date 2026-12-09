.ifndef CONTROLLER_LOSS
.set CONTROLLER_LOSS, 0
.endif
.ifndef LINUX_ORACLE
.set LINUX_ORACLE, 0
.endif
.ifndef RELEASE_BEFORE_REPLY
.set RELEASE_BEFORE_REPLY, 0
.endif
.ifndef SHORT_NATIVE_WRITE
.set SHORT_NATIVE_WRITE, 0
.endif
.ifndef WRITE_ERRORS
.set WRITE_ERRORS, 0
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

.if RELEASE_BEFORE_REPLY
    mov %r12, %r13
.else
    lea good_buffer(%rip), %r13
.endif
    mov %r13, %rdi
    mov $0x11, %al
    mov $256, %rcx
    rep stosb
    xor %edi, %edi
    mov %r13, %rsi
    mov $256, %rdx
    xor %eax, %eax
    syscall
.if RELEASE_BEFORE_REPLY
    cmp $-14, %rax
    jne failed
.else
    cmp $256, %rax
    jne failed
    mov %r13, %rsi
    xor %r15d, %r15d
    call check_pattern
.endif
.if RELEASE_BEFORE_REPLY
    lea good_buffer(%rip), %r13
.endif

    xor %edi, %edi
    mov $1, %rsi
    mov $16, %rdx
    xor %eax, %eax
    syscall
    cmp $-14, %rax
    jne failed

    xor %edi, %edi
    lea readonly_bytes(%rip), %rsi
    mov $16, %rdx
    xor %eax, %eax
    syscall
    cmp $-14, %rax
    jne failed

.if RELEASE_BEFORE_REPLY
    xor %edi, %edi
    mov $1, %rsi
    mov $16, %rdx
    xor %eax, %eax
    syscall
    cmp $-14, %rax
    jne failed
    xor %edi, %edi
    mov $1, %rsi
    mov $16, %rdx
    xor %eax, %eax
    syscall
    cmp $-14, %rax
    jne failed
.else
    lea 3968(%r12), %rdi
    mov $0x11, %al
    mov $128, %rcx
    rep stosb
    lea 4096(%r12), %rdi
    mov $4096, %rsi
    xor %edx, %edx
    mov $0x32, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %rax
    syscall
    lea 4096(%r12), %rcx
    cmp %rcx, %rax
    jne failed
    xor %edi, %edi
    lea 3968(%r12), %rsi
    mov $256, %rdx
    xor %eax, %eax
    syscall
.if LINUX_ORACLE
    cmp $128, %rax
    jne failed
    lea 3968(%r12), %rsi
    mov $256, %r15d
    xor %r14d, %r14d
partial_pattern:
    mov %r14, %rax
    add %r15, %rax
    imul $37, %rax, %rax
    add $11, %rax
    movzbl (%rsi,%r14), %ecx
    cmp %al, %cl
    jne failed
    inc %r14
    cmp $128, %r14
    jne partial_pattern
.else
    cmp $-14, %rax
    jne failed
    lea 3968(%r12), %rsi
    mov $128, %rcx
check_partial:
    cmpb $0x11, (%rsi)
    jne failed
    inc %rsi
    dec %rcx
    jne check_partial
.endif
.endif

    mov %r13, %rdi
    mov $0x11, %al
    mov $256, %rcx
    rep stosb
    xor %edi, %edi
    mov %r13, %rsi
    mov $256, %rdx
    xor %eax, %eax
    syscall
    cmp $256, %rax
    jne failed
    mov %r13, %rsi
.if RELEASE_BEFORE_REPLY
    xor %r15d, %r15d
.elseif LINUX_ORACLE
    mov $384, %r15d
.else
    mov $256, %r15d
.endif
    call check_pattern

.if CONTROLLER_LOSS
    xor %edi, %edi
    mov %r13, %rsi
    mov $16, %rdx
    xor %eax, %eax
    syscall
    cmp $-5, %rax
    jne loss_read_failed
.if CONTROLLER_LOSS == 2
controller_spin:
    jmp controller_spin
.endif
    mov $1, %rdi
    mov %r13, %rsi
    mov $16, %rdx
    mov $1, %rax
    syscall
    cmp $-5, %rax
    jne loss_write_failed
.else
    mov $1, %rdi
    mov %r13, %rsi
    mov $256, %rdx
    mov $1, %rax
    syscall
    cmp $256, %rax
    jne failed
    mov $1, %rdi
    mov %r13, %rsi
    mov $40, %rdx
    mov $1, %rax
    syscall
    cmp $40, %rax
    jne failed
    mov $1, %rdi
    xor %esi, %esi
    xor %edx, %edx
    mov $256, %r10d
    mov $40, %rax
    syscall
.if SHORT_NATIVE_WRITE
    cmp $40, %rax
.else
    cmp $256, %rax
.endif
    jne failed
.endif
.if WRITE_ERRORS
    mov $1, %rdi
    mov %r13, %rsi
    mov $256, %rdx
    mov $1, %rax
    syscall
    cmp $-32, %rax
    jne failed
    mov $1, %rdi
    xor %esi, %esi
    xor %edx, %edx
    mov $256, %r10d
    mov $40, %rax
    syscall
    cmp $-32, %rax
    jne failed
.endif

    mov $60, %rax
    xor %edi, %edi
    syscall

check_pattern:
    xor %r14d, %r14d
pattern_loop:
    mov %r14, %rax
    add %r15, %rax
    imul $37, %rax, %rax
    add $11, %rax
    movzbl (%rsi,%r14), %ecx
    cmp %al, %cl
    jne failed
    inc %r14
    cmp $256, %r14
    jne pattern_loop
    ret

loss_read_failed:
    add $100, %rax
    mov %rax, %rdi
    mov $60, %rax
    syscall
loss_write_failed:
    mov $60, %rax
    mov $12, %rdi
    syscall
failed:
    mov $60, %rax
    mov $1, %rdi
    syscall

.section .rodata
readonly_bytes:
    .ascii "READ-ONLY-BUFFER"
reloc_target:
    .quad 0x255
.section .data.rel.ro,"aw",@progbits
.align 8
relocated_word:
    .quad reloc_target
.section .bss
.align 16
good_buffer:
    .fill 256, 1, 0
.section .note.GNU-stack,"",@progbits
