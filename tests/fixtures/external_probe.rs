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
    .endif

    .section .rodata
    .balign 8
.Lmessage:
    .ascii "external ELF\r\n"
    "#,
    writable = const cfg!(external_data) as usize,
);

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
