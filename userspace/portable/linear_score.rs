//! Runs bounded linear inference over sealed WASI stdin.
//!
//! The default build uses 64 little-endian i16 weights and up to five
//! vectors of 64 i16 features each.
//! The `simd_model` build evaluates the same inputs with WebAssembly integer SIMD.
//! Both integer builds also accept a four-unit, three-class quantized network.
//! The `float_model` build accepts one or two vectors of 32 little-endian
//! f32 values, or one vector of 64 values.
//! The `float_dot` and `float_simd` builds also accept four 32-value feature
//! vectors. The former uses the Clavenar dot import and the latter uses
//! standard WebAssembly SIMD with the same ordered reduction.
//! Stdout carries one four-byte score per feature vector.

#![no_std]

use core::mem::MaybeUninit;

const BASE_INPUT_BYTES: usize = 256;
const WIDE_FLOAT_INPUT_BYTES: usize = 2 * BASE_INPUT_BYTES;
const LARGE_FLOAT_BATCH_BYTES: usize = 5 * (BASE_INPUT_BYTES / 2);
const FLOAT_BATCHED: bool = cfg!(any(float_dot, float_simd));
#[cfg(float_model)]
const FLOAT_BATCH_INPUT_BYTES: usize = 3 * (BASE_INPUT_BYTES / 2);
const QUANTIZED_VECTOR_BYTES: usize = 64 * size_of::<i16>();
const MAX_QUANTIZED_VECTORS: usize = 5;
#[cfg(not(float_model))]
const NETWORK_TAG: &[u8; 8] = b"CLVQNN01";
#[cfg(not(float_model))]
const NETWORK_HIDDEN: usize = 4;
#[cfg(not(float_model))]
const NETWORK_CLASSES: usize = 3;
#[cfg(not(float_model))]
const NETWORK_INPUT_BYTES: usize = NETWORK_TAG.len()
    + (1 + NETWORK_HIDDEN) * QUANTIZED_VECTOR_BYTES
    + (NETWORK_HIDDEN + NETWORK_CLASSES) * size_of::<i32>()
    + NETWORK_CLASSES * NETWORK_HIDDEN * size_of::<i16>();
const INPUT_CAPACITY: usize = if cfg!(float_model) {
    if FLOAT_BATCHED {
        LARGE_FLOAT_BATCH_BYTES
    } else {
        WIDE_FLOAT_INPUT_BYTES
    }
} else {
    (1 + MAX_QUANTIZED_VECTORS) * QUANTIZED_VECTOR_BYTES
};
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

#[cfg(not(float_model))]
fn scores(input: &[u8], output: &mut [u8; OUTPUT_CAPACITY]) -> Option<usize> {
    if input.len() == NETWORK_INPUT_BYTES {
        return input
            .strip_prefix(NETWORK_TAG)
            .map(|model| network_scores(model, output));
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

#[cfg(not(float_model))]
fn network_scores(model: &[u8], output: &mut [u8; OUTPUT_CAPACITY]) -> usize {
    let (features, model) = model.split_at(QUANTIZED_VECTOR_BYTES);
    let (weights, model) = model.split_at(NETWORK_HIDDEN * QUANTIZED_VECTOR_BYTES);
    let (biases, model) = model.split_at(NETWORK_HIDDEN * size_of::<i32>());
    let (class_weights, class_biases) =
        model.split_at(NETWORK_CLASSES * NETWORK_HIDDEN * size_of::<i16>());

    let mut hidden_scores = [0; NETWORK_HIDDEN * size_of::<i32>()];
    dot_rows(
        features,
        weights.as_chunks::<QUANTIZED_VECTOR_BYTES>().0,
        &mut hidden_scores,
    );
    let mut hidden = [0; NETWORK_HIDDEN];
    for ((value, bias), unit) in hidden_scores
        .as_chunks::<4>()
        .0
        .iter()
        .zip(biases.as_chunks::<4>().0)
        .zip(&mut hidden)
    {
        let score = i32::from_le_bytes(*value).wrapping_add(i32::from_le_bytes(*bias));
        *unit = (score >> 8).clamp(0, i32::from(i16::MAX)) as i16;
    }
    for ((weights, bias), result) in class_weights
        .as_chunks::<{ NETWORK_HIDDEN * size_of::<i16>() }>()
        .0
        .iter()
        .zip(class_biases.as_chunks::<4>().0)
        .zip(output.chunks_exact_mut(4))
    {
        let score = weights.as_chunks::<2>().0.iter().zip(hidden).fold(
            i32::from_le_bytes(*bias),
            |score, (weight, unit)| {
                score.wrapping_add(i32::from(i16::from_le_bytes(*weight)) * i32::from(unit))
            },
        );
        result.copy_from_slice(&score.to_le_bytes());
    }
    NETWORK_CLASSES * size_of::<i32>()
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

#[cfg(float_model)]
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
