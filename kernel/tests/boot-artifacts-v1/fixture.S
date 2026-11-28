
.section .text,"ax"
.global _start
_start: xor %eax, %eax
ret
.section .multiboot,""
.balign 8
.long 0xe85250d6, 0, 48, -(0xe85250d6 + 48)
.short 5, 1
.long 20, 1024, 768, 32, 0
.short 0, 0
.long 8
.section .note.fixture,"",@note
.balign 4
.long 4, 4, 1
.ascii "ABSD"
.long 0x12345678
