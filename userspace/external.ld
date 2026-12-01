ENTRY(_start)

MEMORY
{
    user_image : ORIGIN = 0x00400000, LENGTH = USER_IMAGE_MAX_BYTES
}

PHDRS
{
    text PT_LOAD FLAGS(5);
    data PT_LOAD FLAGS(6);
}

SECTIONS
{
    .text : {
        *(.rodata .rodata.* .srodata .srodata.*)
        . = ALIGN(4);
        KEEP(*(.text.entry))
        *(.text .text.*)
    } >user_image :text

    .data ALIGN(0x1000) : {
        *(.data .data.* .sdata .sdata.* .got .got.*)
    } >user_image :data

    .bss (NOLOAD) : {
        *(.bss .bss.* .sbss .sbss.* COMMON)
    } >user_image :data

    /DISCARD/ : {
        *(.eh_frame .eh_frame.*)
    }
}
