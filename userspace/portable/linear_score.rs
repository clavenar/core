//! Runs one linear inference over sealed WASI stdin.
//!
//! The default build uses 64 little-endian i16 weights and 64 i16 features.
//! The `float_model` build uses 32 little-endian f32 values in each vector.
//! Stdout carries the four-byte score, in the chosen format's result type.

#![no_std]

use core::mem::MaybeUninit;

const INPUT_BYTES: usize = 256;
const VECTOR_BYTES: usize = INPUT_BYTES / 2;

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
#[cfg(not(float_model))]
unsafe extern "C" {
    fn dot_i16(weights: *const u8, features: *const u8, count: usize) -> i32;
}

#[cfg(not(float_model))]
fn score(weights: &[u8; VECTOR_BYTES], features: &[u8; VECTOR_BYTES]) -> [u8; 4] {
    // Both vectors contain the same number of little-endian i16 values.
    unsafe {
        dot_i16(
            weights.as_ptr(),
            features.as_ptr(),
            VECTOR_BYTES / size_of::<i16>(),
        )
    }
    .to_le_bytes()
}

#[cfg(float_model)]
fn score(weights: &[u8; VECTOR_BYTES], features: &[u8; VECTOR_BYTES]) -> [u8; 4] {
    let pairs = weights
        .as_chunks::<16>()
        .0
        .iter()
        .zip(features.as_chunks::<16>().0);
    let mut result = 0.0;
    for (weight, feature) in pairs {
        // Process four terms at a time to keep the loop within the goal fuel limit.
        result += product::<0>(weight, feature);
        result += product::<4>(weight, feature);
        result += product::<8>(weight, feature);
        result += product::<12>(weight, feature);
    }
    result.to_le_bytes()
}

#[cfg(float_model)]
#[inline(always)]
fn product<const OFFSET: usize>(weights: &[u8; 16], features: &[u8; 16]) -> f32 {
    let weight = f32::from_le_bytes(weights[OFFSET..OFFSET + 4].try_into().unwrap());
    let feature = f32::from_le_bytes(features[OFFSET..OFFSET + 4].try_into().unwrap());
    weight * feature
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() {
    let mut input = MaybeUninit::<[u8; INPUT_BYTES]>::uninit();
    let source = Iovec {
        base: input.as_mut_ptr().cast(),
        length: INPUT_BYTES,
    };
    let mut read = 0;
    // Both destinations live for the duration of fd_read.
    if unsafe { fd_read(0, &source, 1, &mut read) } != 0 || read != INPUT_BYTES {
        unsafe { proc_exit(2) }
    }

    // SAFETY: fd_read initialized the entire input vector before reporting its byte count.
    let input = unsafe { input.assume_init_ref() };
    let vectors = input.as_chunks::<VECTOR_BYTES>().0;
    let mut score = score(&vectors[0], &vectors[1]);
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
