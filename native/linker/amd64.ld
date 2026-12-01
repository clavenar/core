ENTRY(pvh_entry)

PHDRS {
    text PT_LOAD FLAGS(5);
    rodata PT_LOAD FLAGS(4);
    note PT_NOTE FLAGS(4);
    data PT_LOAD FLAGS(6);
}

SECTIONS {
    . = 0x100000;
    __kernel_start = .;
    .text : { KEEP(*(.text.entry)) *(.text .text.*) } :text
    . = ALIGN(0x1000);
    __rodata_start = .;
    .rodata : { *(.rodata .rodata.* .data.rel.ro .data.rel.ro.*) } :rodata
    .note.Xen : { KEEP(*(.note.Xen)) } :rodata :note
    . = ALIGN(0x1000);
    __writable_start = .;
    .data : { *(.data .data.* .got .got.*) } :data
    .bss (NOLOAD) : { *(.bss .bss.* COMMON) } :data
    __kernel_end = ALIGN(0x1000);
    /DISCARD/ : { *(.eh_frame* .comment .note.GNU-stack) }
}
