#![no_std]
#![no_main]

use core::arch::global_asm;
use core::panic::PanicInfo;

global_asm!(
    r#"
    .section .text.entry, "ax"
    .global _start
_start:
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

    .section .rodata
    .balign 8
.Lmessage:
    .ascii "external ELF\r\n"
    .zero 2
    "#,
);

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
