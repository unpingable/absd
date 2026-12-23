/* Emulator C++ runtime: static ET_EXEC with bare-metal unwind discovery. */
OUTPUT_FORMAT(elf64-x86-64)
OUTPUT_ARCH(i386:x86-64)
ENTRY(_start)

PHDRS
{
  text PT_LOAD FLAGS(5);
  data PT_LOAD FLAGS(6);
}

SECTIONS
{
  . = 0x0000008000400000;
  .text : ALIGN(0x1000) { *(.text .text.* .ltext .ltext.*) } :text
  .rodata : ALIGN(16) { *(.rodata .rodata.* .lrodata .lrodata.*) } :text
  .gcc_except_table : {
    KEEP(*(.gcc_except_table*))
  } :text
  .eh_frame : ALIGN(8) {
    __eh_frame_start = .;
    KEEP(*(.eh_frame))
    __eh_frame_end = .;
  } :text
  .eh_frame_hdr : {
    KEEP(*(.eh_frame_hdr))
  } :text
  __eh_frame_hdr_start = SIZEOF(.eh_frame_hdr) > 0 ? ADDR(.eh_frame_hdr) : 0;
  __eh_frame_hdr_end = SIZEOF(.eh_frame_hdr) > 0 ? . : 0;
  .data : ALIGN(0x1000) {
    *(.data .data.* .ldata .ldata.* .got .got.* .lgot .lgot.*)
    . = ALIGN(8);
    __preinit_array_start = .;
    __bothinit_array_start = .;
    KEEP(*(.preinit_array))
    __preinit_array_end = .;
    __init_array_start = .;
    KEEP(*(SORT_BY_INIT_PRIORITY(.init_array.*)))
    KEEP(*(.init_array))
    __init_array_end = .;
    __bothinit_array_end = .;
    __fini_array_start = .;
    KEEP(*(SORT_BY_INIT_PRIORITY(.fini_array.*)))
    KEEP(*(.fini_array))
    KEEP(*(.fini_array*))
    __fini_array_end = .;
  } :data
  .bss (NOLOAD) : ALIGN(0x1000) { *(.bss .bss.* .lbss .lbss.* COMMON) } :data
  /DISCARD/ : { *(.note*) *(.comment*) }
}
