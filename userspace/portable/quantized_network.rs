#[cfg(network_files)]
use super::{Iovec, fd_read};
use super::{OUTPUT_CAPACITY, QUANTIZED_VECTOR_BYTES, dot_rows};
#[cfg(network_files)]
use core::mem::MaybeUninit;

const TAG: &[u8; 8] = if cfg!(compact_network) {
    b"CLVQNN02"
} else {
    b"CLVQNN01"
};
const HIDDEN_UNITS: usize = 4;
const CLASSES: usize = 3;
const SCORE_BYTES: usize = CLASSES * size_of::<i32>();
const FEATURES: usize = QUANTIZED_VECTOR_BYTES / size_of::<i16>();
const HIDDEN_ROW_BYTES: usize = if cfg!(compact_network) {
    FEATURES
} else {
    QUANTIZED_VECTOR_BYTES
};
const MODEL_BYTES: usize = TAG.len()
    + HIDDEN_UNITS * HIDDEN_ROW_BYTES
    + (HIDDEN_UNITS + CLASSES) * size_of::<i32>()
    + CLASSES * HIDDEN_UNITS * size_of::<i16>();
#[cfg(not(network_files))]
pub(super) const INPUT_BYTES: usize = MODEL_BYTES + QUANTIZED_VECTOR_BYTES;
#[cfg(network_files)]
const FILE_VECTORS: usize = 5;
#[cfg(network_files)]
pub(super) const FILE_OUTPUT_BYTES: usize = FILE_VECTORS * SCORE_BYTES;

#[cfg(network_files)]
const FD_READ: u64 = 1 << 1;
#[cfg(network_files)]
const FD_SEEK: u64 = 1 << 2;

#[cfg(network_files)]
struct FeatureWindow {
    first: usize,
    count: usize,
}

#[cfg(not(network_files))]
pub(super) fn scores(input: &[u8], output: &mut [u8; OUTPUT_CAPACITY]) -> Option<usize> {
    if input.len() != INPUT_BYTES {
        return None;
    }
    let (features, model) = input.strip_prefix(TAG)?.split_at(QUANTIZED_VECTOR_BYTES);
    classify(features, model, output);
    Some(SCORE_BYTES)
}

fn classify(features: &[u8], model: &[u8], output: &mut [u8]) {
    let (weights, model) = model.split_at(HIDDEN_UNITS * HIDDEN_ROW_BYTES);
    let (biases, model) = model.split_at(HIDDEN_UNITS * size_of::<i32>());
    let (class_weights, class_biases) = model.split_at(CLASSES * HIDDEN_UNITS * size_of::<i16>());

    let mut hidden_scores = [0; HIDDEN_UNITS * size_of::<i32>()];
    if cfg!(compact_network) {
        // SAFETY: The admitted model has complete packed rows and one feature vector.
        unsafe {
            dot_i16_i8_batch(
                features.as_ptr(),
                weights.as_ptr(),
                FEATURES,
                HIDDEN_UNITS,
                hidden_scores.as_mut_ptr(),
            );
        }
    } else {
        dot_rows(
            features,
            weights.as_chunks::<QUANTIZED_VECTOR_BYTES>().0,
            &mut hidden_scores,
        );
    }
    let mut hidden = [0; HIDDEN_UNITS];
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
        .as_chunks::<{ HIDDEN_UNITS * size_of::<i16>() }>()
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
}

#[link(wasm_import_module = "clavenar_math")]
unsafe extern "C" {
    fn dot_i16_i8_batch(
        vector: *const u8,
        matrix: *const u8,
        count: usize,
        rows: usize,
        output: *mut u8,
    );
}

#[cfg(network_files)]
#[link(wasm_import_module = "wasi_snapshot_preview1")]
unsafe extern "C" {
    fn args_sizes_get(count: *mut u32, length: *mut u32) -> u32;
    fn args_get(pointers: *mut *mut u8, buffer: *mut u8) -> u32;
    fn fd_seek(fd: u32, offset: i64, origin: u32, position: *mut u64) -> u32;
    fn path_open(
        directory: u32,
        lookup: u32,
        path: *const u8,
        length: usize,
        create: u32,
        rights: u64,
        inheriting: u64,
        flags: u32,
        opened: *mut u32,
    ) -> u32;
}

#[cfg(network_files)]
pub(super) fn scores_from_files(output: &mut [u8; OUTPUT_CAPACITY]) -> Option<usize> {
    const SEEK_SET: u32 = 0;
    const SEEK_END: u32 = 2;

    let (model_fd, features_fd, window) = open_input_files()?;
    // The spare byte detects a model with trailing data.
    let mut model = MaybeUninit::<[u8; MODEL_BYTES + 1]>::uninit();
    let model = read(model_fd, &mut model)?;
    if model.len() != MODEL_BYTES {
        return None;
    }
    let model = model.strip_prefix(TAG)?;

    let vectors = if let Some(window) = &window {
        let length = seek(features_fd, 0, SEEK_END)?;
        let end = (window.first + window.count) * QUANTIZED_VECTOR_BYTES;
        if length % QUANTIZED_VECTOR_BYTES as u64 != 0 || (end as u64) > length {
            return None;
        }
        seek(
            features_fd,
            (window.first * QUANTIZED_VECTOR_BYTES) as i64,
            SEEK_SET,
        )?;
        window.count
    } else {
        FILE_VECTORS
    };

    let mut features = MaybeUninit::<[u8; QUANTIZED_VECTOR_BYTES]>::uninit();
    let mut written = 0;
    for result in output.chunks_exact_mut(SCORE_BYTES).take(vectors) {
        let vector = read(features_fd, &mut features)?;
        match vector.len() {
            0 if window.is_none() => return (written != 0).then_some(written),
            QUANTIZED_VECTOR_BYTES => classify(vector, model, result),
            _ => return None,
        }
        written += SCORE_BYTES;
    }
    if window.is_some() || read(features_fd, &mut MaybeUninit::<[u8; 1]>::uninit())?.is_empty() {
        Some(written)
    } else {
        None
    }
}

#[cfg(network_files)]
fn open_input_files() -> Option<(u32, u32, Option<FeatureWindow>)> {
    let mut count = 0;
    let mut length = 0;
    // SAFETY: Both destinations hold one initialized u32.
    if unsafe { args_sizes_get(&mut count, &mut length) } != 0 {
        return None;
    }
    if count == 0 {
        return Some((
            open_file(b"model.bin", FD_READ)?,
            open_file(b"features.bin", FD_READ)?,
            None,
        ));
    }

    let mut pointers = [core::ptr::null_mut(); 4];
    let mut bytes = [0; 64];
    if !matches!(count, 2 | 4) || length as usize > bytes.len() {
        return None;
    }
    // SAFETY: The runtime reported at most four pointers and 64 argument bytes.
    if unsafe { args_get(pointers.as_mut_ptr(), bytes.as_mut_ptr()) } != 0 {
        return None;
    }
    let bytes = bytes.get(..length as usize)?.strip_suffix(b"\0")?;
    let mut arguments = bytes.split(|&byte| byte == 0);
    let model = arguments.next()?;
    let features = arguments.next()?;
    let window = if count == 4 {
        let first = index(arguments.next()?)?;
        let count = index(arguments.next()?)?;
        if !(1..=FILE_VECTORS).contains(&count) {
            return None;
        }
        Some(FeatureWindow { first, count })
    } else {
        None
    };
    let feature_rights = if window.is_some() {
        FD_READ | FD_SEEK
    } else {
        FD_READ
    };
    Some((
        open_file(model, FD_READ)?,
        open_file(features, feature_rights)?,
        window,
    ))
}

#[cfg(network_files)]
fn index(bytes: &[u8]) -> Option<usize> {
    match bytes {
        &[digit] if digit.is_ascii_digit() => Some((digit - b'0') as usize),
        &[first, second] if first.is_ascii_digit() && second.is_ascii_digit() => {
            Some((first - b'0') as usize * 10 + (second - b'0') as usize)
        }
        _ => None,
    }
}

#[cfg(network_files)]
fn open_file(name: &[u8], rights: u64) -> Option<u32> {
    const PREOPEN: u32 = 3;
    let mut fd = 0;
    // SAFETY: The name and descriptor destination remain valid for path_open.
    let status = unsafe {
        path_open(
            PREOPEN,
            0,
            name.as_ptr(),
            name.len(),
            0,
            rights,
            0,
            0,
            &mut fd,
        )
    };
    (status == 0).then_some(fd)
}

#[cfg(network_files)]
fn seek(fd: u32, offset: i64, origin: u32) -> Option<u64> {
    let mut position = 0;
    // SAFETY: The position destination holds one writable u64.
    let status = unsafe { fd_seek(fd, offset, origin, &mut position) };
    (status == 0).then_some(position)
}

#[cfg(network_files)]
fn read<const N: usize>(fd: u32, buffer: &mut MaybeUninit<[u8; N]>) -> Option<&[u8]> {
    let iovec = Iovec {
        base: buffer.as_mut_ptr().cast(),
        length: N,
    };
    let mut read = 0;
    // SAFETY: The buffer and byte count destination remain valid for fd_read.
    let status = unsafe { fd_read(fd, &iovec, 1, &mut read) };
    if status != 0 || read > N {
        return None;
    }
    // SAFETY: fd_read initialized the reported prefix within the destination buffer.
    Some(unsafe { core::slice::from_raw_parts(buffer.as_ptr().cast(), read) })
}
