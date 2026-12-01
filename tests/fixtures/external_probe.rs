#![no_std]
#![no_main]

use core::arch::global_asm;
use core::panic::PanicInfo;

global_asm!(
    r#"
    .section .text.entry, "ax"
    .global _start
_start:
    .if {read_file}
    li t0, 2
    bne a2, t0, .Lbad_data
    mv s0, a1
    mv a0, s0
    la a1, .Lmessage
    li a2, 18
    li a3, 0
    li a7, 6
    ecall
    li t0, -1
    bne a0, t0, .Lbad_data

    mv a0, s0
    la a1, .Lfile_bytes
    li a2, 18
    li a3, 0
    li a7, 6
    ecall
    li t0, 18
    bne a0, t0, .Lbad_data
    mv a1, a0
    la a0, .Lfile_bytes
    li a7, 2
    ecall
    li t0, 18
    bne a0, t0, .Lbad_data
    .endif

    .if {writable}
    la t1, .Linitial
    ld t0, 0(t1)
    li t2, 77
    bne t0, t2, .Lbad_data
    sd zero, 0(t1)
    la t1, .Lscratch
    ld t0, 0(t1)
    bnez t0, .Lbad_data
    sd t2, 0(t1)
    la a0, .Ldata_message
    li a1, 15
    li a7, 2
    ecall
    li t0, 15
    bne a0, t0, .Lbad_data
    .endif

    la a0, .Lmessage
    li a1, 14
    li a7, 2
    ecall
    li t0, 14
    bne a0, t0, .Lbad_data
    li a0, 42
    li a7, 1
    ecall

.Lbad_data:
    li a0, 1
    li a7, 1
    ecall

    .if {writable}
    .data
    .balign 8
.Linitial:
    .dword 77
.Ldata_message:
    .ascii "external data\r\n"

    .bss
    .balign 8
.Lscratch:
    .zero 8
    .if {read_file}
.Lfile_bytes:
    .zero 18
    .endif
    .endif

    .section .rodata
    .balign 8
.Lmessage:
    .ascii "external ELF\r\n"
    "#,
    writable = const cfg!(external_data) as usize,
    read_file = const cfg!(external_file) as usize,
);

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
