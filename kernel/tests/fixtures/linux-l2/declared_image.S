.ifndef LINUX_SUPERVISED
.set LINUX_SUPERVISED, 0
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
.type _start,@function
.macro zero reg
.if !LINUX_ORACLE
    test \reg, \reg
    jne failed
.endif
.endm
.macro zero_xmm reg
    movdqu \reg, -16(%rsp)
    cmpq $0, -16(%rsp)
    jne failed
    cmpq $0, -8(%rsp)
    jne failed
.endm
.macro exit status
.if LINUX_ORACLE + LINUX_SUPERVISED
    mov $60, %rax
.else
    mov $3, %rax
.endif
    mov \status, %rdi
.if LINUX_ORACLE + LINUX_SUPERVISED
    syscall
.else
    int $0x80
.endif
.endm
.macro tp_syscall
.if LINUX_ORACLE + LINUX_SUPERVISED
    syscall
.else
    int $0x80
.endif
.endm
_start:
    movabs $0x80083e0000, %rax
    cmp %rsp, %rax
    je fixed_stack_fault
    zero %rax
    zero %rbx
    zero %rcx
    zero %rdx
    zero %rsi
    zero %rdi
    zero %rbp
    zero %r8
    zero %r9
    zero %r10
    zero %r11
    zero %r12
    zero %r13
    zero %r14
    zero %r15
    test $15, %rsp
    jne failed
    pushfq
    pop %rax
    cmp $0x202, %rax
    jne failed
    fnstcw -2(%rsp)
    cmpw $0x037f, -2(%rsp)
    jne failed
    fnstsw -2(%rsp)
    cmpw $0, -2(%rsp)
    jne failed
    fnstenv -28(%rsp)
    cmpw $0, -20(%rsp)
    jne failed
    stmxcsr -4(%rsp)
    cmpl $0x1f80, -4(%rsp)
    jne failed
    zero_xmm %xmm0
    zero_xmm %xmm1
    zero_xmm %xmm2
    zero_xmm %xmm3
    zero_xmm %xmm4
    zero_xmm %xmm5
    zero_xmm %xmm6
    zero_xmm %xmm7
    zero_xmm %xmm8
    zero_xmm %xmm9
    zero_xmm %xmm10
    zero_xmm %xmm11
    zero_xmm %xmm12
    zero_xmm %xmm13
    zero_xmm %xmm14
    zero_xmm %xmm15

    mov $1, %r15d
    mov (%rsp), %rax
    cmp $1, %rax
    jne failed
    mov 8(%rsp), %rsi
    lea expected_execfn(%rip), %rdi
    call streq
    test %eax, %eax
    je failed
    cmpq $0, 16(%rsp)
    jne failed
    mov 24(%rsp), %rsi
    lea expected_path(%rip), %rdi
    call streq
    test %eax, %eax
    je failed
    cmpq $0, 32(%rsp)
    jne failed

    mov $2, %r15d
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
    mov relocated_word(%rip), %rax
    lea reloc_target(%rip), %rcx
    cmp %rcx, %rax
    jne failed

    mov $3, %r15d
    lea 40(%rsp), %rbx
    xor %r13d, %r13d
aux_loop:
    mov (%rbx), %rax
    test %rax, %rax
    je aux_done
    cmp $3, %rax
    je aux_phdr
    cmp $4, %rax
    je aux_phent
    cmp $5, %rax
    je aux_phnum
    cmp $6, %rax
    je aux_pagesz
    cmp $9, %rax
    je aux_entry
    cmp $25, %rax
    je aux_random
    cmp $31, %rax
    je aux_execfn
    jmp aux_next
aux_phdr:
    lea 64(%r12), %rcx
    cmp %rcx, 8(%rbx)
    jne failed
    or $1, %r13d
    jmp aux_next
aux_phent:
    cmpq $56, 8(%rbx)
    jne failed
    or $2, %r13d
    jmp aux_next
aux_phnum:
    cmpq $0, 8(%rbx)
    je failed
    or $4, %r13d
    jmp aux_next
aux_pagesz:
    cmpq $4096, 8(%rbx)
    jne failed
    or $8, %r13d
    jmp aux_next
aux_entry:
    lea _start(%rip), %rcx
    cmp %rcx, 8(%rbx)
    jne failed
    or $16, %r13d
    jmp aux_next
aux_random:
.if !LINUX_ORACLE
    mov 8(%rbx), %rsi
    mov $16, %rcx
    lea expected_random(%rip), %rdi
    repe cmpsb
    jne failed
.endif
    or $32, %r13d
    jmp aux_next
aux_execfn:
    mov 8(%rbx), %rsi
    lea expected_execfn(%rip), %rdi
    call streq
    test %eax, %eax
    je failed
    or $64, %r13d
aux_next:
    add $16, %rbx
    jmp aux_loop
aux_done:
    cmp $127, %r13
    jne failed
    cmpq $0, 8(%rbx)
    jne failed

    mov $4, %r15d
.if LINUX_ORACLE
    jmp linux_success
.endif
    mov %fs:0, %rax
    mov expected_execfn(%rip), %rcx
    cmp %rcx, %rax
    jne failed
    mov $70, %rax
    xor %edi, %edi
    xor %esi, %esi
    xor %edx, %edx
    tp_syscall
    cmp $-38, %rax
    je linux_success
    movabs $0x545053560001, %rcx
    cmp %rcx, %rax
    jne failed
    mov $70, %rax
    mov $1, %rdi
    mov %r12, %rsi
    xor %edx, %edx
    tp_syscall
    test %rax, %rax
    jne failed
    mov $70, %rax
    mov $2, %rdi
    xor %esi, %esi
    xor %edx, %edx
    tp_syscall
    cmp %r12, %rax
    jne failed
    mov $0x2000, %edx
    mov %fs:(%rdx), %rax
    mov expected_execfn(%rip), %rcx
    cmp %rcx, %rax
    jne failed
    mov $70, %rax
    mov $1, %rdi
    mov $1, %rsi
    xor %edx, %edx
    tp_syscall
    cmp $-22, %rax
    jne failed

linux_success:
    exit $0
.global publication_linux_exit
publication_linux_exit:
    ud2
.global supervised_tp_entry
supervised_tp_entry:
    lea _start(%rip), %r12
    sub $0x1000, %r12
    mov $70, %rax
    xor %edi, %edi
    xor %esi, %esi
    xor %edx, %edx
    syscall
    mov $70, %rax
    mov $1, %rdi
    mov %r12, %rsi
    xor %edx, %edx
    syscall
    mov $70, %rax
    mov $2, %rdi
    xor %esi, %esi
    xor %edx, %edx
    syscall
    mov $0x2000, %edx
    mov %fs:(%rdx), %rax
    mov expected_execfn(%rip), %rcx
    cmp %rcx, %rax
    jne failed
    mov $70, %rax
    mov $1, %rdi
    mov $1, %rsi
    xor %edx, %edx
    syscall
    cmp $-22, %rax
    jne failed
    mov $1024, %r14
supervised_tp_pair:
    mov $70, %rax
    mov $1, %rdi
    mov %r12, %rsi
    xor %edx, %edx
    syscall
    test %rax, %rax
    jne failed
    mov $70, %rax
    mov $2, %rdi
    mov $0x2000, %rsi
    xor %edx, %edx
    syscall
    test %rax, %rax
    jne failed
    mov %fs:(%rsi), %rax
    cmp %r12, %rax
    jne failed
    dec %r14
    jne supervised_tp_pair
    mov $60, %rax
    xor %edi, %edi
    syscall
fixed_stack_fault:
    mov -1(%rsp), %rax
    exit $1
failed:
    exit %r15

streq:
    xor %eax, %eax
1:
    mov (%rsi), %dl
    cmp (%rdi), %dl
    jne 2f
    test %dl, %dl
    je 3f
    inc %rsi
    inc %rdi
    jmp 1b
2:
    ret
3:
    mov $1, %eax
    ret
.size _start, .-_start

.section .rodata
expected_execfn:
    .asciz "./declared_image"
expected_path:
    .asciz "PATH=/usr/bin:/bin"
expected_random:
    .fill 16, 1, 0x5a
reloc_target:
    .quad 0x255

.section .data.rel.ro,"aw",@progbits
.align 8
relocated_word:
    .quad reloc_target

.section .note.GNU-stack,"",@progbits
