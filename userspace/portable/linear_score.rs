//! Runs bounded inference with sealed WASI inputs.
//!
//! The default build uses 64 little-endian i16 weights and up to five
//! vectors of 64 i16 features each.
//! The `simd_model` build evaluates the same inputs with WebAssembly integer SIMD.
//! Both integer builds also accept a four-unit, three-class quantized network.
//! The `network_files` build reads the network and features from the default
//! filenames or two relative paths supplied as command arguments. It can score
//! a range by appending the first feature vector index and a count up to five.
//! The `compact_network` build uses signed eight-bit hidden weights.
//! The `float_model` build accepts one or two vectors of 32 little-endian
//! f32 values, or one vector of 64 values.
//! The `float_dot` and `float_simd` builds also accept four 32-value feature
//! vectors. The former uses the Clavenar dot import and the latter uses
//! standard WebAssembly SIMD with the same ordered reduction.
//! Stdout carries four-byte scores in feature-vector or class order.

#![no_std]

#[cfg(all(network_files, float_model))]
compile_error!("network_files requires an integer score build");

#[cfg(not(network_files))]
use core::mem::MaybeUninit;
#[cfg(all(network_files, not(float_model)))]
use quantized_network::scores_from_files as score_input;

#[cfg(not(float_model))]
mod quantized_network;

#[cfg(not(network_files))]
const BASE_INPUT_BYTES: usize = 256;
#[cfg(not(network_files))]
const WIDE_FLOAT_INPUT_BYTES: usize = 2 * BASE_INPUT_BYTES;
#[cfg(not(network_files))]
const LARGE_FLOAT_BATCH_BYTES: usize = 5 * (BASE_INPUT_BYTES / 2);
#[cfg(not(network_files))]
const FLOAT_BATCHED: bool = cfg!(any(float_dot, float_simd));
#[cfg(all(float_model, not(network_files)))]
const FLOAT_BATCH_INPUT_BYTES: usize = 3 * (BASE_INPUT_BYTES / 2);
const QUANTIZED_VECTOR_BYTES: usize = 64 * size_of::<i16>();
#[cfg(not(network_files))]
const MAX_QUANTIZED_VECTORS: usize = 5;
#[cfg(not(network_files))]
const INPUT_CAPACITY: usize = if cfg!(float_model) {
    if FLOAT_BATCHED {
        LARGE_FLOAT_BATCH_BYTES
    } else {
        WIDE_FLOAT_INPUT_BYTES
    }
} else {
    (1 + MAX_QUANTIZED_VECTORS) * QUANTIZED_VECTOR_BYTES
};
#[cfg(network_files)]
const OUTPUT_CAPACITY: usize = quantized_network::FILE_OUTPUT_BYTES;
#[cfg(not(network_files))]
const OUTPUT_CAPACITY: usize = if cfg!(float_model) {
    if FLOAT_BATCHED { 16 } else { 8 }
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
#[cfg(all(not(float_model), not(simd_model)))]
unsafe extern "C" {
    fn dot_i16_batch(
        weights: *const u8,
        features: *const u8,
        count: usize,
        rows: usize,
        output: *mut u8,
    );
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
#[cfg_attr(float_simd, target_feature(enable = "simd128"))]
fn score(weights: &[u8], features: &[u8]) -> [u8; 4] {
    let pairs = weights
        .as_chunks::<16>()
        .0
        .iter()
        .zip(features.as_chunks::<16>().0);
    let mut result = 0.0;
    for (weight, feature) in pairs {
        #[cfg(float_simd)]
        let [first, second, third, fourth] = {
            use core::arch::wasm32::{f32x4_extract_lane, f32x4_mul, v128_load};

            // SAFETY: Each block contains 16 initialized bytes and the loads may be unaligned.
            let (weight, feature) = unsafe {
                (
                    v128_load(weight.as_ptr().cast()),
                    v128_load(feature.as_ptr().cast()),
                )
            };
            let products = f32x4_mul(weight, feature);
            [
                f32x4_extract_lane::<0>(products),
                f32x4_extract_lane::<1>(products),
                f32x4_extract_lane::<2>(products),
                f32x4_extract_lane::<3>(products),
            ]
        };
        #[cfg(not(float_simd))]
        let [first, second, third, fourth] = [
            product::<0>(weight, feature),
            product::<4>(weight, feature),
            product::<8>(weight, feature),
            product::<12>(weight, feature),
        ];
        result += first;
        result += second;
        result += third;
        result += fourth;
    }
    result.to_le_bytes()
}

#[cfg(all(float_model, not(any(float_dot, float_simd))))]
#[inline(always)]
fn product<const OFFSET: usize>(weights: &[u8; 16], features: &[u8; 16]) -> f32 {
    let weight = f32::from_le_bytes(weights[OFFSET..OFFSET + 4].try_into().unwrap());
    let feature = f32::from_le_bytes(features[OFFSET..OFFSET + 4].try_into().unwrap());
    weight * feature
}

#[cfg(all(not(float_model), not(network_files)))]
fn scores(input: &[u8], output: &mut [u8; OUTPUT_CAPACITY]) -> Option<usize> {
    if input.len() == quantized_network::INPUT_BYTES {
        return quantized_network::scores(input, output);
    }
    let (weights, features) = input.split_at_checked(QUANTIZED_VECTOR_BYTES)?;
    let (vectors, remainder) = features.as_chunks::<QUANTIZED_VECTOR_BYTES>();
    if vectors.is_empty() || !remainder.is_empty() {
        return None;
    }
    dot_rows(weights, vectors, output);
    Some(vectors.len() * 4)
}

#[cfg(not(float_model))]
fn dot_rows(left: &[u8], rows: &[[u8; QUANTIZED_VECTOR_BYTES]], output: &mut [u8]) {
    #[cfg(simd_model)]
    for (right, score) in rows.iter().zip(output.chunks_exact_mut(4)) {
        let sum = simd_score(left, right);
        score.copy_from_slice(&sum.to_le_bytes());
    }
    // SAFETY: Both operands contain complete vectors and the scores fit the output.
    #[cfg(not(simd_model))]
    unsafe {
        dot_i16_batch(
            left.as_ptr(),
            rows.as_ptr().cast(),
            QUANTIZED_VECTOR_BYTES / size_of::<i16>(),
            rows.len(),
            output.as_mut_ptr(),
        );
    }
}

#[cfg(all(not(float_model), simd_model))]
#[target_feature(enable = "simd128")]
fn simd_score(weights: &[u8], features: &[u8]) -> i32 {
    use core::arch::wasm32::{
        i32x4_add, i32x4_dot_i16x8, i32x4_extract_lane, i32x4_splat, v128_load,
    };

    let mut total = i32x4_splat(0);
    let weights = weights.as_chunks::<16>().0;
    let features = features.as_chunks::<16>().0;
    for (weights, features) in weights.iter().zip(features) {
        // SAFETY: Each block contains 16 initialized bytes, and v128_load accepts unaligned addresses.
        let (weights, features) = unsafe {
            (
                v128_load(weights.as_ptr().cast()),
                v128_load(features.as_ptr().cast()),
            )
        };
        total = i32x4_add(total, i32x4_dot_i16x8(weights, features));
    }
    i32x4_extract_lane::<0>(total)
        .wrapping_add(i32x4_extract_lane::<1>(total))
        .wrapping_add(i32x4_extract_lane::<2>(total))
        .wrapping_add(i32x4_extract_lane::<3>(total))
}

#[cfg(all(float_model, not(network_files)))]
fn scores(input: &[u8], output: &mut [u8; OUTPUT_CAPACITY]) -> Option<usize> {
    let vector_bytes = match input.len() {
        BASE_INPUT_BYTES | FLOAT_BATCH_INPUT_BYTES => BASE_INPUT_BYTES / 2,
        LARGE_FLOAT_BATCH_BYTES if FLOAT_BATCHED => BASE_INPUT_BYTES / 2,
        WIDE_FLOAT_INPUT_BYTES => BASE_INPUT_BYTES,
        _ => return None,
    };
    let (weights, features) = input.split_at_checked(vector_bytes)?;
    let rows = features.len() / vector_bytes;
    #[cfg(not(float_dot))]
    for (features, result) in features
        .chunks_exact(vector_bytes)
        .zip(output.chunks_exact_mut(4))
    {
        result.copy_from_slice(&score(weights, features));
    }
    #[cfg(float_dot)]
    // SAFETY: The accepted input sizes provide complete vectors and the result fits the output buffer.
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

#[cfg(not(network_files))]
fn score_input(output: &mut [u8; OUTPUT_CAPACITY]) -> Option<usize> {
    let mut input = MaybeUninit::<[u8; INPUT_CAPACITY + 1]>::uninit();
    let source = Iovec {
        base: input.as_mut_ptr().cast(),
        length: INPUT_CAPACITY + 1,
    };
    let mut read = 0;
    // Both destinations live for the duration of fd_read.
    let status = unsafe { fd_read(0, &source, 1, &mut read) };
    if status != 0 || read > INPUT_CAPACITY {
        return None;
    }

    // SAFETY: The reported length is within the buffer and fd_read initialized that prefix.
    let input = unsafe { core::slice::from_raw_parts(input.as_ptr().cast(), read) };
    scores(input, output)
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() {
    let mut output = [0; OUTPUT_CAPACITY];
    let Some(length) = score_input(&mut output) else {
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
