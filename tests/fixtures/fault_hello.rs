#![no_std]
#![no_main]

use core::arch::global_asm;
use core::panic::PanicInfo;

#[cfg(target_arch = "riscv64")]
global_asm!(
    r#"
    .section .text.entry, "ax"
    .globl _start
_start:
    ebreak
1:
    j 1b
"#
);

#[cfg(target_arch = "x86_64")]
global_asm!(
    ".section .text.entry, \"ax\"",
    ".global _start",
    "_start: ud2",
);

#[panic_handler]
fn panic(_: &PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
