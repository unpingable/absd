.global _start
.section .text
_start:
    mov $39, %eax
    syscall
    test %rax, %rax
    js .failed
    jz .live
    xorl %edi, %edi
    jmp .exit
.live:
    pause
    jmp .live
.failed:
    mov $1, %edi
.exit:
    mov $231, %eax
    syscall
    ud2
.section .note.GNU-stack,"",@progbits
