// QEMU's PVH loader reads this ELF note for the physical 32-bit entry.
.section .note.Xen,"a",@note
.balign 4
.long 4, 4, 18
.asciz "Xen"
.long pvh_entry

// Multiboot2 searches the first 32 KiB of the ELF for an aligned header.
.section .multiboot2,"a",@progbits
.balign 8
multiboot_header:
    .long 0xe85250d6, 0, multiboot_header_end - multiboot_header
    .long -(0xe85250d6 + multiboot_header_end - multiboot_header)
    // The alternate physical entry is distinct from the PVH ELF entry.
    .short 3, 0
    .long 12, multiboot_entry
    .balign 8
    // Require the boot loader's E820-style memory map.
    .short 1, 0
    .long 12, 6
    .balign 8
    .short 0, 0
    .long 8
multiboot_header_end:

.section .text.entry,"ax"
.code32
.global pvh_entry
pvh_entry:
    xor esi, esi
    jmp enter_long_mode

multiboot_entry:
    cli
    cmp eax, 0x36d76289
    jne invalid_boot
    mov esi, eax

enter_long_mode:
    cli
    cld
    mov edi, ebx
    lgdt [gdt_pointer]
    mov eax, cr4
    or eax, 1 << 5
    mov cr4, eax
    mov eax, offset pml4
    mov cr3, eax
    mov ecx, 0xc0000080
    rdmsr
    or eax, 1 << 8
    wrmsr
    mov eax, cr0
    or eax, 1 << 31
    mov cr0, eax

    // Reload CS from our long-mode GDT with a 32-bit far jump.
    .byte 0xea
    .long long_mode
    .short 8

invalid_boot:
    hlt
    jmp invalid_boot

.code64
long_mode:
    mov ax, 16
    mov ds, ax
    mov es, ax
    mov ss, ax
    lea rsp, [rip + stack_top]
    xor ebp, ebp
    call amd64_main
    ud2

.section .rodata,"a"
.balign 8
gdt:
    .quad 0, 0x00af9a000000ffff, 0x00cf92000000ffff
gdt_pointer:
    .short gdt_pointer - gdt - 1
    .long gdt

// Bootstrap identity mapping of the low GiB with supervisor-only 2 MiB pages.
.section .data,"aw"
.balign 4096
pml4:
    .quad pdpt + 3
    .zero 4088
.balign 4096
pdpt:
    .quad directory + 3
    .zero 4088
.balign 4096
directory:
.set address, 0
.rept 512
    .quad address + 0x83
    .set address, address + 0x200000
.endr
