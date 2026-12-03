//! Runs bounded linear inference over sealed WASI stdin.
//!
//! The default build uses 64 little-endian i16 weights and up to three
//! vectors of 64 i16 features each.
//! The `float_model` build accepts one or two vectors of 32 little-endian
//! f32 values, or one vector of 64 values.
//! Add `float_dot` to load the weights once per batch in the interpreter and
//! also accept four 32-value feature vectors.
//! Stdout carries one four-byte score per feature vector.

#![no_std]

use core::mem::MaybeUninit;

const BASE_INPUT_BYTES: usize = 256;
const WIDE_FLOAT_INPUT_BYTES: usize = 2 * BASE_INPUT_BYTES;
const LARGE_FLOAT_BATCH_BYTES: usize = 5 * (BASE_INPUT_BYTES / 2);
#[cfg(float_model)]
const FLOAT_BATCH_INPUT_BYTES: usize = 3 * (BASE_INPUT_BYTES / 2);
const QUANTIZED_VECTOR_BYTES: usize = 64 * size_of::<i16>();
const MAX_QUANTIZED_VECTORS: usize = 3;
const INPUT_CAPACITY: usize = if cfg!(all(float_model, float_dot)) {
    LARGE_FLOAT_BATCH_BYTES
} else if cfg!(float_model) {
    WIDE_FLOAT_INPUT_BYTES
} else {
    (1 + MAX_QUANTIZED_VECTORS) * QUANTIZED_VECTOR_BYTES
};
const OUTPUT_CAPACITY: usize = if cfg!(all(float_model, float_dot)) {
    16
} else if cfg!(float_model) {
    8
} else {
    MAX_QUANTIZED_VECTORS * 4
};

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
fn score(weights: &[u8], features: &[u8]) -> [u8; 4] {
    // Both vectors contain the same number of little-endian i16 values.
    unsafe {
        dot_i16(
            weights.as_ptr(),
            features.as_ptr(),
            weights.len() / size_of::<i16>(),
        )
    }
    .to_le_bytes()
}

#[link(wasm_import_module = "clavenar_math")]
#[cfg(all(float_model, float_dot))]
unsafe extern "C" {
    fn dot_f32_batch(
        weights: *const u8,
        features: *const u8,
        count: usize,
        rows: usize,
        output: *mut u8,
    );
}

#[cfg(all(float_model, not(float_dot)))]
fn score(weights: &[u8], features: &[u8]) -> [u8; 4] {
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

#[cfg(all(float_model, not(float_dot)))]
#[inline(always)]
fn product<const OFFSET: usize>(weights: &[u8; 16], features: &[u8; 16]) -> f32 {
    let weight = f32::from_le_bytes(weights[OFFSET..OFFSET + 4].try_into().unwrap());
    let feature = f32::from_le_bytes(features[OFFSET..OFFSET + 4].try_into().unwrap());
    weight * feature
}

#[cfg(not(float_model))]
fn scores(input: &[u8], output: &mut [u8; OUTPUT_CAPACITY]) -> Option<usize> {
    let (weights, features) = input.split_at_checked(QUANTIZED_VECTOR_BYTES)?;
    let (vectors, remainder) = features.as_chunks::<QUANTIZED_VECTOR_BYTES>();
    if vectors.is_empty() || !remainder.is_empty() {
        return None;
    }
    for (features, result) in vectors.iter().zip(output.as_chunks_mut::<4>().0) {
        *result = score(weights, features);
    }
    Some(vectors.len() * 4)
}

#[cfg(all(float_model, not(float_dot)))]
fn scores(input: &[u8], output: &mut [u8; OUTPUT_CAPACITY]) -> Option<usize> {
    let vector_bytes = match input.len() {
        BASE_INPUT_BYTES | FLOAT_BATCH_INPUT_BYTES => BASE_INPUT_BYTES / 2,
        INPUT_CAPACITY => BASE_INPUT_BYTES,
        _ => return None,
    };
    let (weights, features) = input.split_at_checked(vector_bytes)?;
    let (first, second) = features.split_at_checked(vector_bytes)?;
    output[..4].copy_from_slice(&score(weights, first));
    if second.is_empty() {
        return Some(4);
    }
    output[4..].copy_from_slice(&score(weights, second));
    Some(output.len())
}

#[cfg(all(float_model, float_dot))]
fn scores(input: &[u8], output: &mut [u8; OUTPUT_CAPACITY]) -> Option<usize> {
    let vector_bytes = match input.len() {
        BASE_INPUT_BYTES | FLOAT_BATCH_INPUT_BYTES | LARGE_FLOAT_BATCH_BYTES => {
            BASE_INPUT_BYTES / 2
        }
        WIDE_FLOAT_INPUT_BYTES => BASE_INPUT_BYTES,
        _ => return None,
    };
    let (weights, features) = input.split_at_checked(vector_bytes)?;
    let rows = features.len() / vector_bytes;
    // The accepted input sizes provide complete vectors and fit the output buffer.
    unsafe {
        dot_f32_batch(
            weights.as_ptr(),
            features.as_ptr(),
            vector_bytes / size_of::<f32>(),
            rows,
            output.as_mut_ptr(),
        );
    }
    Some(rows * size_of::<f32>())
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() {
    let mut input = MaybeUninit::<[u8; INPUT_CAPACITY + 1]>::uninit();
    let source = Iovec {
        base: input.as_mut_ptr().cast(),
        length: INPUT_CAPACITY + 1,
    };
    let mut read = 0;
    // Both destinations live for the duration of fd_read.
    let status = unsafe { fd_read(0, &source, 1, &mut read) };
    if status != 0 || read > INPUT_CAPACITY {
        unsafe { proc_exit(2) }
    }

    // SAFETY: The reported length is within the buffer and fd_read initialized that prefix.
    let input = unsafe { core::slice::from_raw_parts(input.as_ptr().cast(), read) };
    let mut output = [0; OUTPUT_CAPACITY];
    let Some(length) = scores(input, &mut output) else {
        unsafe { proc_exit(2) }
    };
    let destination = Iovec {
        base: output.as_mut_ptr(),
        length,
    };
    let mut written = 0;
    if unsafe { fd_write(1, &destination, 1, &mut written) } != 0 || written != length {
        unsafe { proc_exit(1) }
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}
