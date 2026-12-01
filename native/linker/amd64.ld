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
    .stacks ALIGN(0x1000) (NOLOAD) : {
        __boot_guard = .;
        . += 0x1000 + 0x4000;
        stack_top = .;
        __privilege_guard = .;
        . += 0x1000 + 0x4000;
        privilege_stack_top = .;
        __double_fault_guard = .;
        . += 0x1000 + 0x2000;
        double_fault_stack_top = .;
    } :data
    __kernel_end = ALIGN(0x1000);
    /DISCARD/ : { *(.eh_frame* .comment .note.GNU-stack) }
}
