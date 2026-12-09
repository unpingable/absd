/* test-init only: one access each, so that a refused access faults on an
   instruction whose return address is on top of the stack. The armed
   page-fault stub (boot.S) then resumes at page_fault_recover, a `ret`,
   which returns to the caller as if the access had completed. Arguments:
   the address, and for the store the byte to store. */
.section .text
.code64
.global kernel_map_probe_read
.type kernel_map_probe_read, @function
kernel_map_probe_read:
    movb (%rdi), %al
    ret
/* A store and nothing else: a fault here is a fault on the write. */
.global kernel_map_probe_write
.type kernel_map_probe_write, @function
kernel_map_probe_write:
    movb %sil, (%rdi)
    ret
/* The target holds a `ret`: if the fetch is permitted, control returns to
   the caller through it. */
.global kernel_map_probe_execute
.type kernel_map_probe_execute, @function
kernel_map_probe_execute:
    jmpq *%rdi
