ENTRY(_start)
PHDRS { code PT_LOAD FLAGS(5); }
SECTIONS {
 . = 0x100000; .text : { *(.text) } :code
 .multiboot 0 : { *(.multiboot) } :NONE
 .note.fixture 0 : { *(.note.fixture) } :NONE
}
