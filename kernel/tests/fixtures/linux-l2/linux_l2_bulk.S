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
    mov $1, %r15d
    cmpq $1, (%rsp)
    jne failed
    mov $2, %r15d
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
    je failed
    mov $16, %rcx
    mov %r12, %rsi
random_check:
    lodsb
    dec %rcx
    jne random_check

    lea _start(%rip), %r12
    sub $0x1000, %r12
    mov $3, %r15d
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
    mov $4, %r15d
    mov 8(%rbx), %rbx
    add %r12, %rbx
    mov (%rbx), %rax
    test $1, %al
    jne failed
    lea (%r12,%rax), %rcx
    mov (%rcx), %rax
    add %r12, %rax
    mov %rax, (%rcx)
    lea reloc_target(%rip), %rcx
    cmp %rcx, relocated_word(%rip)
    jne failed
    cmpq $0x255, reloc_target(%rip)
    jne failed

    mov $5, %r15d
    lea readv_a(%rip), %rax
    mov %rax, read_iovs(%rip)
    movq $7, read_iovs+8(%rip)
    lea readv_b(%rip), %rax
    mov %rax, read_iovs+16(%rip)
    movq $9, read_iovs+24(%rip)
    lea granted_name(%rip), %rdi
    mov $0x8000, %rsi
    xor %edx, %edx
    mov $2, %rax
    syscall
    test %rax, %rax
    js failed
    mov %rax, %r13
    mov $6, %r15d
    mov %r13, %rdi
    lea read_iovs(%rip), %rsi
    mov $2, %rdx
    mov $19, %rax
    syscall
    cmp $16, %rax
    jne failed
    mov $7, %r15d
    lea readv_a(%rip), %rsi
    lea expected_read_a(%rip), %rdi
    mov $7, %rcx
    repe cmpsb
    jne failed
    lea readv_b(%rip), %rsi
    lea expected_read_b(%rip), %rdi
    mov $9, %rcx
    repe cmpsb
    jne failed
    mov $8, %r15d
    mov %r13, %rdi
    mov $3, %rax
    syscall
    test %rax, %rax
    jne failed

    mov $9, %r15d
    lea writable_a(%rip), %rax
    mov %rax, write_iovs(%rip)
    movq $5, write_iovs+8(%rip)
    lea writable_b(%rip), %rax
    mov %rax, write_iovs+16(%rip)
    movq $8, write_iovs+24(%rip)
    lea writable_read_a(%rip), %rax
    mov %rax, writable_read_iovs(%rip)
    movq $4, writable_read_iovs+8(%rip)
    lea writable_read_b(%rip), %rax
    mov %rax, writable_read_iovs+16(%rip)
    movq $9, writable_read_iovs+24(%rip)
    lea writable_name(%rip), %rdi
    mov $0x8002, %rsi
    xor %edx, %edx
    mov $2, %rax
    syscall
    test %rax, %rax
    js failed
    mov %rax, %r12
    mov $10, %r15d
    mov %r12, %rdi
    lea write_iovs(%rip), %rsi
    mov $2, %rdx
    mov $20, %rax
    syscall
    cmp $13, %rax
    jne failed
    mov $11, %r15d
    mov %r12, %rdi
    xor %esi, %esi
    xor %edx, %edx
    mov $8, %rax
    syscall
    test %rax, %rax
    jne failed
    mov $12, %r15d
    mov %r12, %rdi
    lea writable_read_iovs(%rip), %rsi
    mov $2, %rdx
    mov $19, %rax
    syscall
    cmp $13, %rax
    jne failed
    mov $13, %r15d
    lea writable_read_a(%rip), %rsi
    lea expected_writable_read_a(%rip), %rdi
    mov $4, %rcx
    repe cmpsb
    jne failed
    lea writable_read_b(%rip), %rsi
    lea expected_writable_read_b(%rip), %rdi
    mov $9, %rcx
    repe cmpsb
    jne failed
    mov $14, %r15d
    mov %r12, %rdi
    lea writable_bang(%rip), %rsi
    mov $1, %rdx
    mov $1, %rax
    syscall
    cmp $1, %rax
    jne failed
    mov $15, %r15d
    mov %r12, %rdi
    xor %esi, %esi
    xor %edx, %edx
    mov $8, %rax
    syscall
    test %rax, %rax
    jne failed
    mov $16, %r15d
    mov %r12, %rdi
    lea writable_full(%rip), %rsi
    mov $14, %rdx
    xor %eax, %eax
    syscall
    cmp $14, %rax
    jne failed
    mov $17, %r15d
    lea writable_full(%rip), %rsi
    lea expected_writable_full(%rip), %rdi
    mov $14, %rcx
    repe cmpsb
    jne failed
    mov $18, %r15d
    mov %r12, %rdi
    mov $3, %rax
    syscall
    test %rax, %rax
    jne failed

    lea bulk_buffer(%rip), %rdi
    lea alphabet(%rip), %rsi
    mov $65536, %rcx
    xor %edx, %edx
bulk_fill:
    mov %rdx, %rax
    shr $8, %rax
    add %rdx, %rax
    and $63, %eax
    mov (%rsi,%rax), %al
    mov %al, (%rdi)
    inc %rdi
    inc %rdx
    loop bulk_fill
    lea bulk_buffer(%rip), %rdi
    xor %edx, %edx
tag_blocks:
    mov %rdx, (%rdi)
    add $256, %rdi
    inc %rdx
    cmp $256, %rdx
    jne tag_blocks
    movb $10, (%rdi)
    mov $19, %r15d
    mov $1, %rdi
    lea bulk_buffer(%rip), %rsi
    mov $65537, %rdx
bulk_write:
    mov $1, %rax
    syscall
    test %rax, %rax
    jle failed
    cmp %rdx, %rax
    ja failed
    add %rax, %rsi
    sub %rax, %rdx
    jne bulk_write
    mov $20, %r15d
    mov $1, %rdi
    lea marker(%rip), %rsi
    mov $32, %rdx
    mov $1, %rax
    syscall
    cmp $32, %rax
    jne failed
    mov $60, %rax
    xor %edi, %edi
    syscall
failed:
    lea hex_digits(%rip), %rsi
    mov %r15d, %eax
    shr $4, %eax
    and $15, %eax
    mov (%rsi,%rax), %al
    mov %al, failure_message+33(%rip)
    mov %r15d, %eax
    and $15, %eax
    mov (%rsi,%rax), %al
    mov %al, failure_message+34(%rip)
    mov $1, %rax
    mov $1, %rdi
    lea failure_message(%rip), %rsi
    mov $36, %rdx
    syscall
    mov $60, %rax
    mov $1, %rdi
    syscall

.section .rodata
granted_name:
    .asciz "granted.txt"
writable_name:
    .asciz "writable.txt"
expected_read_a:
    .ascii "ABSD Li"
expected_read_b:
    .ascii "nux L2 Al"
writable_a:
    .ascii "ABSD "
writable_b:
    .ascii "WRITABLE"
expected_writable_read_a:
    .ascii "ABSD"
expected_writable_read_b:
    .ascii " WRITABLE"
writable_bang:
    .ascii "!"
expected_writable_full:
    .ascii "ABSD WRITABLE!"
alphabet:
    .ascii "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
hex_digits:
    .ascii "0123456789ABCDEF"
marker:
    .ascii "LINUX L2 BULK READV WRITABLE OK\n"
reloc_target:
    .quad 0x255
.section .data,"aw",@progbits
failure_message:
    .ascii "LINUX L2 BULK CHILD FAILED stage=01\n"
.section .data.rel.ro,"aw",@progbits
.align 8
relocated_word:
    .quad reloc_target
.section .bss
.align 16
read_iovs:
    .zero 32
write_iovs:
    .zero 32
writable_read_iovs:
    .zero 32
readv_a:
    .zero 7
readv_b:
    .zero 9
writable_read_a:
    .zero 4
writable_read_b:
    .zero 9
writable_full:
    .zero 14
bulk_buffer:
    .zero 65537
.section .note.GNU-stack,"",@progbits
