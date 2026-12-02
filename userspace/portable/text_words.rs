//! Count words separated by bytes at or below ASCII space in bounded WASI stdin.
#![no_std]

use core::ptr::{addr_of, addr_of_mut};

#[repr(C)]
struct Iovec {
    base: *mut u8,
    length: usize,
}

#[link(wasm_import_module = "wasi_snapshot_preview1")]
unsafe extern "C" {
    fn fd_read(fd: u32, iovecs: *const Iovec, count: usize, read: *mut usize) -> i32;
}

const INPUT_BYTES: usize = 40;
static mut BUFFER: [u8; INPUT_BYTES + 1] = [0; INPUT_BYTES + 1];
static mut IOVEC: Iovec = Iovec {
    base: addr_of_mut!(BUFFER).cast(),
    length: INPUT_BYTES + 1,
};
static mut READ: usize = 0;

#[unsafe(no_mangle)]
pub extern "C" fn run() -> i32 {
    // WASI fills the bounded buffer and count in this single-threaded instance.
    let status = unsafe { fd_read(0, addr_of!(IOVEC), 1, addr_of_mut!(READ)) };
    if status != 0 {
        return status.wrapping_neg();
    }
    // fd_read reported success after writing the count.
    let count = unsafe { READ };
    if count > INPUT_BYTES {
        return i32::MIN;
    }
    let mut cursor = addr_of!(BUFFER).cast::<u8>();
    let end = cursor.wrapping_add(count);
    let mut previous = 0;
    let mut words = 0;
    while cursor != end {
        // cursor is within the initialized prefix established by fd_read.
        let word = (unsafe { *cursor } > b' ') as i32;
        cursor = cursor.wrapping_add(1);
        words += word & (previous ^ 1);
        previous = word;
    }
    words
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}
