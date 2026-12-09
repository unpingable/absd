ENTRY(_start)
PHDRS
{
  image PT_LOAD FLAGS(5);
}
SECTIONS
{
  . = 0x0000008000400000;
  .text : { *(.text*) } :image
  .rodata : { *(.rodata*) } :image
  . = ALIGN(4096);
  .data : { *(.data*) *(.bss*) } :image
}
