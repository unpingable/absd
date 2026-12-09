/* Ordinary kernel: every user root shares the kernel's PML4 entry 0, so the
   return paths load the root and return directly. See split_root.S. */
.macro load_user_root reg
    movq \reg, %cr3
.endm
.macro split_iretq
    iretq
.endm
.macro forget_user_root
.endm
