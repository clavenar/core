// QEMU's PVH loader reads this ELF note for the physical 32-bit entry.
.section .note.Xen,"a",@note
.balign 4
.long 4, 4, 18
.asciz "Xen"
.long pvh_entry

.section .text.entry,"ax"
.code32
.global pvh_entry
pvh_entry:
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

.section .bss,"aw",@nobits
.balign 16
    .skip 16384
stack_top:

.balign 16
    .skip 16384
.global privilege_stack_top
privilege_stack_top:
    .skip 8192
.global double_fault_stack_top
double_fault_stack_top:
