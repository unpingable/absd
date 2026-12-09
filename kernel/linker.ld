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
  /* Everything from the page after __text_end up to here is read-only data
     (.rodata and the linker's own read-only sections, .got included: the
     kernel is static, so nothing relocates at run time). */
  .data : ALIGN(4K) { __data_start = .; *(.data .data.*) }
  .bss : ALIGN(4K) {
    *(COMMON)
    *(.bss .bss.*)
  }
  __kernel_end = .;
}
