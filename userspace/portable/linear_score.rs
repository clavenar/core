//! Runs one quantized inference over sealed WASI stdin.
//!
//! The input contains 64 little-endian i16 weights followed by 64 i16
//! features. Stdout carries the wrapping little-endian i32 score.

#![no_std]

const TERMS: usize = 64;
const VECTOR_BYTES: usize = TERMS * size_of::<i16>();

#[repr(C)]
struct Iovec {
    base: *mut u8,
    length: usize,
}

#[link(wasm_import_module = "wasi_snapshot_preview1")]
unsafe extern "C" {
    fn fd_read(fd: u32, iovecs: *const Iovec, count: usize, read: *mut usize) -> i32;
    fn fd_write(fd: u32, iovecs: *const Iovec, count: usize, written: *mut usize) -> i32;
    fn proc_exit(status: u32) -> !;
}

#[link(wasm_import_module = "clavenar_math")]
unsafe extern "C" {
    fn dot_i16(weights: *const u8, features: *const u8, count: usize) -> i32;
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() {
    let mut input = [0; VECTOR_BYTES * 2];
    let source = Iovec {
        base: input.as_mut_ptr(),
        length: input.len(),
    };
    let mut read = 0;
    // Both destinations live for the duration of fd_read.
    if unsafe { fd_read(0, &source, 1, &mut read) } != 0 || read != input.len() {
        unsafe { proc_exit(2) }
    }

    let (weights, features) = input.split_at(VECTOR_BYTES);
    // Each half contains exactly TERMS little-endian i16 values.
    let mut score = unsafe { dot_i16(weights.as_ptr(), features.as_ptr(), TERMS) }.to_le_bytes();
    let destination = Iovec {
        base: score.as_mut_ptr(),
        length: score.len(),
    };
    let mut written = 0;
    // fd_write reads at most the four bytes in score.
    if unsafe { fd_write(1, &destination, 1, &mut written) } != 0 || written != score.len() {
        unsafe { proc_exit(1) }
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}
