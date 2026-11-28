/* Intel SDM Vol. 3A sections 4.1.4 and 5.13.1: EFER.NXE may be set only
   when CPUID.80000001H:EDX[20] advertises NX. Firmware may hide it through
   IA32_MISC_ENABLE.XD_DISABLE; refuse rather than change firmware policy.
   https://www.intel.com/content/dam/www/public/us/en/documents/manuals/64-ia-32-architectures-software-developer-vol-3a-part-1-manual.pdf

   Usable in .code16 and .code32, with interrupts already disabled. Clobbers
   EAX/EBX/ECX/EDX; no stack or data references. Run before AP BX relocation
   setup, and after preserving the BSP's Multiboot EBX in EDI. */
.macro require_nx
    movl $0x80000000, %eax
    cpuid
    cmpl $0x80000001, %eax
    jb .Lnx_refuse\@
    movl $0x80000001, %eax
    cpuid
    testl $0x100000, %edx
    jnz .Lnx_ready\@
.Lnx_refuse\@:
    /* No IDT or Rust console yet. COM1 38400 8N1, interrupts off.
       The single byte 'N' means NX unavailable; this CPU never proceeds. */
    movw $0x3f9, %dx
    xorb %al, %al
    outb %al, %dx                  /* IER = 0 */
    movw $0x3fb, %dx
    movb $0x80, %al
    outb %al, %dx                  /* DLAB = 1 */
    movw $0x3f8, %dx
    movb $3, %al
    outb %al, %dx                  /* divisor low = 3, matching serial::init */
    movw $0x3f9, %dx
    xorb %al, %al
    outb %al, %dx                  /* divisor high = 0 */
    movw $0x3fb, %dx
    movb $3, %al
    outb %al, %dx                  /* 8N1, DLAB = 0 */
    movw $0x3fc, %dx
    outb %al, %dx                  /* DTR | RTS */
    movl $65536, %ecx
    movw $0x3fd, %dx
.Lnx_poll\@:
    inb %dx, %al
    testb $0x20, %al               /* transmitter holding register empty */
    jnz .Lnx_emit\@
    decl %ecx
    jnz .Lnx_poll\@
.Lnx_emit\@:
    movw $0x3f8, %dx
    movb $'N', %al                 /* best effort if UART never became ready */
    outb %al, %dx
.Lnx_halt\@:
    hlt
    jmp .Lnx_halt\@
.Lnx_ready\@:
.endm
