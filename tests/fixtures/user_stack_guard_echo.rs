#![no_std]
#![no_main]

use core::arch::global_asm;
use core::panic::PanicInfo;

global_asm!(
    r#"
    .section .text.entry, "ax"
    .globl _start
_start:
    # The echo slot has one stack page, with one guard page below it.
    li t0, {guard_offset}
    sub t0, sp, t0

    # Verify that the kernel rejects the guard as a syscall buffer.
    mv a0, t0
    li a1, 1
    li a7, {write_console}
    ecall
    li t1, {syscall_error}
    bne a0, t1, 1f

    # A direct user read must fault on the same page.
    lbu t1, 0(t0)
1:
    li a0, 1
    li a7, {exit}
    ecall
2:
    j 2b

    # Force a two-page image so the test exercises the new gap.
    .zero 4096
"#,
    guard_offset = const (2 * 4096),
    write_console = const clv_abi::SYS_WRITE_CONSOLE,
    syscall_error = const (clv_abi::SYSCALL_ERROR as isize),
    exit = const clv_abi::SYS_EXIT,
);

#[panic_handler]
fn panic(_: &PanicInfo<'_>) -> ! {
    clv::exit(1);
}
