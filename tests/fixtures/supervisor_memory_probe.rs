#![no_std]
#![no_main]

use core::arch::global_asm;
use core::panic::PanicInfo;

global_asm!(
    r#"
    .section .text.entry, "ax"
    .globl _start
_start:
    # The test kernel supplies the marker address and access kind.
    beqz a1, 2f
    bnez a2, 1f
    ld t0, 0(a1)
    j 2f
1:
    sd zero, 0(a1)
2:
    li a0, 1
    li a7, {exit}
    ecall
3:
    j 3b
"#,
    exit = const clv_abi::SYS_EXIT,
);

#[panic_handler]
fn panic(_: &PanicInfo<'_>) -> ! {
    clv::exit(1);
}
