#![no_std]
#![no_main]

use core::arch::global_asm;
use core::panic::PanicInfo;

global_asm!(
    r#"
    .section .text.entry, "ax"
    .global _start
_start:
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
    .endif

    addi sp, sp, -16
    la t1, .Lmessage
    ld t0, 0(t1)
    sd t0, 0(sp)
    ld t0, 8(t1)
    sd t0, 8(sp)
    mv a0, sp
    li a1, 14
    li a7, 2
    ecall
    li a0, 42
    li a7, 1
    ecall

    .if {writable}
.Lbad_data:
    li a0, 1
    li a7, 1
    ecall

    .data
    .balign 8
.Linitial:
    .dword 77

    .bss
    .balign 8
.Lscratch:
    .zero 8
    .endif

    .section .rodata
    .balign 8
.Lmessage:
    .ascii "external ELF\r\n"
    .zero 2
    "#,
    writable = const cfg!(external_data) as usize,
);

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
