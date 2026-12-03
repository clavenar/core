ENTRY(pvh_entry)

PHDRS {
    text PT_LOAD FLAGS(5);
    rodata PT_LOAD FLAGS(4);
    note PT_NOTE FLAGS(4);
    data PT_LOAD FLAGS(6);
}

SECTIONS {
    /* Keep identity-mapped kernel frames above user text and the user stack. */
    . = 0x01000000;
    __kernel_start = .;
    .text : { KEEP(*(.multiboot2)) KEEP(*(.text.entry)) *(.text .text.*) } :text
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
        /* Boot retains initramfs assets while recovering journals and preparing tasks. */
        . += 4K + 512K;
        stack_top = .;
        __privilege_guard = .;
        . += 4K + 160K;
        privilege_stack_top = .;
        __double_fault_guard = .;
        . += 4K + 8K;
        double_fault_stack_top = .;
    } :data
    __kernel_end = ALIGN(0x1000);
    ASSERT(__kernel_end <= 0x40000000, "kernel exceeds bootstrap mappings")
    /DISCARD/ : { *(.eh_frame* .comment .note.GNU-stack) }
}
