#![no_std]
#![no_main]

use core::arch::asm;

// This executable links without libclv. Exercise the public register convention
// and validate the memory backing of an independently loaded native image.
fn syscall(
    number: usize,
    first: usize,
    second: usize,
    third: usize,
    fourth: usize,
    fifth: usize,
) -> usize {
    let result;
    #[cfg(target_arch = "riscv64")]
    unsafe {
        asm!("ecall", in("a7") number, inlateout("a0") first => result,
             inlateout("a1") second => _, inlateout("a2") third => _, inlateout("a3") fourth => _,
             in("a4") fifth, options(nostack));
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        asm!("syscall", inlateout("rax") number => result, in("rdi") first,
             inlateout("rsi") second => _, inlateout("rdx") third => _, inlateout("r10") fourth => _,
             in("r8") fifth, lateout("rcx") _, lateout("r11") _, options(nostack));
    }
    result
}

fn print(bytes: &[u8]) -> bool {
    syscall(2, bytes.as_ptr().addr(), bytes.len(), 0, 0, 0) == bytes.len()
}

const MESSAGE: &[u8] = b"external ELF\r\n";

#[cfg(external_file)]
fn check_file(handle: usize, kind: usize) -> bool {
    static mut FILE: [u8; 18] = [0; 18];
    const DIGEST: [u8; 32] = [
        0x8f, 0xae, 0x1d, 0xdb, 0x38, 0x7a, 0xe4, 0xbb, 0x94, 0x34, 0x41, 0x67, 0x11, 0xdb, 0xa3,
        0x2a, 0x03, 0x0b, 0x43, 0x1c, 0x9c, 0x04, 0x11, 0x16, 0x27, 0xef, 0x56, 0x64, 0xe0, 0xc3,
        0xc1, 0xf0,
    ];
    let buffer = (&raw mut FILE).cast::<u8>();
    let read =
        |size, pin: &[u8; 32]| syscall(6, handle, buffer.addr(), size, 2, pin.as_ptr().addr());
    kind == 2
        && syscall(6, handle, MESSAGE.as_ptr().addr(), 18, 0, 0) == usize::MAX
        && read(17, &DIGEST) == usize::MAX
        && read(18, &[0; 32]) == usize::MAX - 2
        && unsafe { buffer.read_volatile() } == 0
        && read(18, &DIGEST) == 18
        && print(unsafe { core::slice::from_raw_parts(buffer, 18) })
}

#[cfg(external_data)]
fn check_data() -> bool {
    static mut INITIAL: usize = 77;
    static mut SCRATCH: usize = 0;
    unsafe {
        if (&raw const INITIAL).read_volatile() != 77 || (&raw const SCRATCH).read_volatile() != 0 {
            return false;
        }
        (&raw mut INITIAL).write_volatile(0);
        (&raw mut SCRATCH).write_volatile(77);
    }
    print(b"external data\r\n")
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
extern "C" fn _start(_task: usize, _handle: usize, _kind: usize) -> ! {
    #[cfg(external_file)]
    if !check_file(_handle, _kind) {
        exit(1);
    }
    #[cfg(external_data)]
    if !check_data() {
        exit(1);
    }
    exit(if print(MESSAGE) { 42 } else { 1 })
}

fn exit(status: usize) -> ! {
    syscall(1, status, 0, 0, 0, 0);
    loop {
        core::hint::spin_loop();
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    exit(1)
}
