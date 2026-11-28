.section .text.ap_entry,"ax",@progbits
.code64
/* Called on AP-owned RSP with IF=0. Save only that AP return pointer, then
   make victim RSP/CR3/TSS.rsp0 genuinely active. The gate runs with IF=0
   on victim RSP and suppresses callback if a stop was already requested.
   After callback, never return through a victim frame: pivot RSP first,
   boot CR3 second, AP entry TSS.rsp0 third, then return to AP Rust. */
.global ap_enter_victim
.type ap_enter_victim, @function
ap_enter_victim:
    cli
    movq %rsp, AP_SAVED_RSP(%rip)
    movq AP_TSS_RSP0_ADDRESS(%rip), %r9
    movq %rdx, (%r9)
    movq %rdi, %cr3
    movq %rsi, %rsp
    andq $-16, %rsp
    call ap_victim_entry_gate
    testq %rax, %rax
    jz .Lap_victim_done
    sti
    call ap_fixture_run_current
.Lap_victim_done:
    cli
    movq AP_SAVED_RSP(%rip), %rsp
    movq AP_BOOT_CR3(%rip), %rax
    movq %rax, %cr3
    movq AP_TSS_RSP0_ADDRESS(%rip), %r9
    movq AP_ENTRY_STACK_TOP(%rip), %rax
    movq %rax, (%r9)
    xorq %rdi, %rdi
    xorq %rsi, %rsi
    xorq %rdx, %rdx
    ret
