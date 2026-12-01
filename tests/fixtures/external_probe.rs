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

    .macro verified_read length, digest, result
    mv a0, s0
    la a1, .Lfile_bytes
    li a2, \length
    li a3, 2
    la a4, \digest
    li a7, 6
    ecall
    li t0, \result
    bne a0, t0, .Lbad_data
    .endm

    verified_read 17, .Lfile_digest, -1
    verified_read 18, .Lwrong_digest, -3
    la t0, .Lfile_bytes
    lbu t1, 0(t0)
    bnez t1, .Lbad_data
    verified_read 18, .Lfile_digest, 18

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
    .if {read_file}
    .Lfile_digest:
    .byte 0x8f, 0xae, 0x1d, 0xdb, 0x38, 0x7a, 0xe4, 0xbb, 0x94, 0x34, 0x41, 0x67, 0x11, 0xdb, 0xa3, 0x2a
    .byte 0x03, 0x0b, 0x43, 0x1c, 0x9c, 0x04, 0x11, 0x16, 0x27, 0xef, 0x56, 0x64, 0xe0, 0xc3, 0xc1, 0xf0
    .Lwrong_digest:
    .zero 32
    .endif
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
