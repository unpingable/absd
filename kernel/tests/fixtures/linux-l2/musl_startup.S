.ifndef LINUX_ORACLE
.set LINUX_ORACLE, 0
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
    cmpq $1, (%rsp)
    jne failed
    lea 40(%rsp), %rsi
    xor %r12d, %r12d
auxv_loop:
    mov (%rsi), %rax
    mov 8(%rsi), %rcx
    add $16, %rsi
    cmp $25, %rax
    jne auxv_next
    mov %rcx, %r12
auxv_next:
    test %rax, %rax
    jne auxv_loop
    test %r12, %r12
    je auxv_failed
    mov $16, %rcx
    mov %r12, %rsi
random_check:
    lodsb
    dec %rcx
    jne random_check

    lea _start(%rip), %r12
    sub $0x1000, %r12
    lea _DYNAMIC(%rip), %rbx
find_relr:
    mov (%rbx), %rax
    test %rax, %rax
    je failed
    cmp $36, %rax
    je found_relr
    add $16, %rbx
    jmp find_relr
found_relr:
    mov 8(%rbx), %rbx
    add %r12, %rbx
    mov (%rbx), %rax
    test $1, %al
    jne failed
    lea (%r12,%rax), %rcx
    mov (%rcx), %rax
    add %r12, %rax
    mov %rax, (%rcx)

    lea tls_area(%rip), %r13
    mov relocated_word(%rip), %rax
    lea reloc_target(%rip), %rcx
    cmp %rcx, %rax
    jne reloc_failed
    cmpq $0x255, reloc_target(%rip)
    jne value_failed
    mov $0x1002, %rdi
    mov %r13, %rsi
    mov $158, %rax
    syscall
    test %rax, %rax
    jne failed
    movq $0x255, (%r13)
    mov %fs:0, %rax
    cmp $0x255, %rax
    jne failed
    mov $218, %rax
    xor %edi, %edi
    syscall
    test %rax, %rax
    jle failed

    lea mask_a(%rip), %rsi
    xor %edx, %edx
    mov $8, %r10d
    mov $14, %rax
    xor %edi, %edi
    syscall
    test %rax, %rax
    jne failed
    xor %esi, %esi
    lea old_mask(%rip), %rdx
    mov $8, %r10d
    mov $14, %rax
    mov $1, %rdi
    syscall
    test %rax, %rax
    jne failed
    mov mask_a(%rip), %rcx
    cmp %rcx, old_mask(%rip)
    jne failed
    lea mask_b(%rip), %rsi
    xor %edx, %edx
    mov $8, %r10d
    mov $14, %rax
    mov $2, %rdi
    syscall
    test %rax, %rax
    jne failed
    lea mask_a(%rip), %rsi
    lea old_mask(%rip), %rdx
    mov $8, %r10d
    mov $14, %rax
    xor %edi, %edi
    syscall
    test %rax, %rax
    jne failed
    mov mask_b(%rip), %rcx
    cmp %rcx, old_mask(%rip)
    jne failed
    xor %esi, %esi
    xor %edx, %edx
    mov $8, %r10d
    mov $14, %rax
    mov $1, %rdi
    syscall
    test %rax, %rax
    jne failed
    lea mask_zero(%rip), %rsi
    lea old_mask(%rip), %rdx
    mov $8, %r10d
    mov $14, %rax
    mov $2, %rdi
    syscall
    test %rax, %rax
    jne failed
    mov mask_a(%rip), %rcx
    or mask_b(%rip), %rcx
    cmp %rcx, old_mask(%rip)
    jne failed
    movq $0x5a, old_mask(%rip)
    lea mask_zero(%rip), %rsi
    lea old_mask(%rip), %rdx
    mov $8, %r10d
    mov $14, %rax
    mov $99, %rdi
    syscall
    cmp $-22, %rax
    jne failed
.if !LINUX_ORACLE
    cmpq $0x5a, old_mask(%rip)
    jne failed
.endif
    movq $0x5a, old_mask(%rip)
    xor %esi, %esi
    lea old_mask(%rip), %rdx
    mov $7, %r10d
    mov $14, %rax
    mov $2, %rdi
    syscall
    cmp $-22, %rax
    jne failed
    cmpq $0x5a, old_mask(%rip)
    jne failed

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

    mov $1, %rdi
    lea marker(%rip), %rsi
    mov $16, %rdx
    mov $1, %rax
    syscall
    cmp $16, %rax
    jne failed
    mov $60, %rax
    xor %edi, %edi
    syscall
auxv_failed:
    mov $60, %rax
    mov $2, %rdi
    syscall
reloc_failed:
    mov $60, %rax
    mov $3, %rdi
    syscall
value_failed:
    mov $60, %rax
    mov $4, %rdi
    syscall
failed:
    mov $60, %rax
    mov $1, %rdi
    syscall

.section .rodata
marker:
    .ascii "MUSL STARTUP OK\n"
mask_a:
    .quad 0x11
mask_b:
    .quad 0x22
mask_zero:
    .quad 0
reloc_target:
    .quad 0x255
.section .data.rel.ro,"aw",@progbits
.align 8
relocated_word:
    .quad reloc_target
.section .bss
.align 16
old_mask:
    .quad 0
tls_area:
    .quad 0
.section .note.GNU-stack,"",@progbits
