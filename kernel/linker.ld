OUTPUT_FORMAT(elf64-x86-64)
OUTPUT_ARCH(i386:x86-64)
ENTRY(multiboot_entry)

SECTIONS
{
  . = 1M;
  __kernel_start = .;
  /* Keep the Multiboot header in the first loadable segment. Rust's linker
     otherwise leaves this custom section as an unloaded orphan at address 0. */
  .text : ALIGN(4K) { KEEP(*(.multiboot)) *(.text .text.*) __text_end = .; }
  .rodata : ALIGN(4K) { KEEP(*(.rodata.smp_user_test_profile)) *(.rodata .rodata.*) }
  .absd_bsp_profile : { KEEP(*(.absd_bsp_profile)) }
  /* The linker's own read-only sections, named so they precede
     __read_only_end rather than land wherever orphans go. */
  .gcc_except_table : { *(.gcc_except_table .gcc_except_table.*) }
  .eh_frame_hdr : { *(.eh_frame_hdr) }
  .eh_frame : { KEEP(*(.eh_frame)) }
  .got : { *(.got) *(.got.plt) }
  /* Everything from the page after __text_end up to here is read-only data
     (.rodata and the linker's own read-only sections, .got included: the
     kernel is static, so nothing relocates at run time). */
  /* Firmware reset-read window (absd_kernel::firmware_window::RESET_READ).
     edk2 OVMF reads fixed pages in [0x800000, 0x820000) after a warm reset
     before writing them, and RAM keeps the kernel's bytes across the reset:
     a stale table entry at 0x8120c0 became its boot CPU count. No loaded
     segment may reach the window, so read-only data ends below it and
     writable data starts above it; boot checks both (check_image). */
  __read_only_end = .;
  ASSERT(__read_only_end <= 0x800000, "kernel read-only data reaches the firmware reset window at 0x800000")
  . = MAX(., 0x820000);
  .data : ALIGN(4K) { __data_start = .; *(.data .data.*) }
  .bss : ALIGN(4K) {
    *(COMMON)
    *(.bss .bss.*)
  }
  __kernel_end = .;
  /* OPERATOR_FRAME_BOUND budgets one directory per image-backed grant. */
  ASSERT(__kernel_end <= 0x40000000, "AMD-Vi image grants exceed one directory")
}
