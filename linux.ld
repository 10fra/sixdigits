PHDRS { code PT_LOAD FILEHDR PHDRS FLAGS(5); data PT_LOAD FLAGS(6); }
ENTRY(_start)
SECTIONS {
    . = 0x400000 + SIZEOF_HEADERS;
    .text : { *(.text*) *(.rodata*) } :code
    . = ALIGN(0x1000);
    .bss : { *(.data*) *(.bss*) } :data
    /DISCARD/ : { *(.comment*) *(.eh_frame*) *(.note*) }
}
