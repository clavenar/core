#[cfg(network_files)]
use super::{Iovec, fd_read};
use super::{OUTPUT_CAPACITY, QUANTIZED_VECTOR_BYTES, dot_rows};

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
const FILE_VECTORS: usize = 2;
#[cfg(network_files)]
pub(super) const FILE_OUTPUT_BYTES: usize = FILE_VECTORS * SCORE_BYTES;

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
    let (model_fd, features_fd) = open_input_files()?;
    // The spare byte detects a model with trailing data.
    let mut model = [0; MODEL_BYTES + 1];
    if read(model_fd, &mut model)? != MODEL_BYTES {
        return None;
    }
    let model = model[..MODEL_BYTES].strip_prefix(TAG)?;

    let mut features = [0; QUANTIZED_VECTOR_BYTES];
    let mut written = 0;
    for result in output.chunks_exact_mut(SCORE_BYTES) {
        match read(features_fd, &mut features)? {
            0 => return (written != 0).then_some(written),
            QUANTIZED_VECTOR_BYTES => classify(&features, model, result),
            _ => return None,
        }
        written += SCORE_BYTES;
    }
    (read(features_fd, &mut [0])? == 0).then_some(written)
}

#[cfg(network_files)]
fn open_input_files() -> Option<(u32, u32)> {
    let mut count = 0;
    let mut length = 0;
    // SAFETY: Both destinations hold one initialized u32.
    if unsafe { args_sizes_get(&mut count, &mut length) } != 0 {
        return None;
    }
    if count == 0 {
        return Some((open_file(b"model.bin")?, open_file(b"features.bin")?));
    }

    let mut pointers = [core::ptr::null_mut(); 2];
    let mut bytes = [0; 64];
    if count != pointers.len() as u32 || length as usize > bytes.len() {
        return None;
    }
    // SAFETY: The runtime reported two pointers and at most 64 argument bytes.
    if unsafe { args_get(pointers.as_mut_ptr(), bytes.as_mut_ptr()) } != 0 {
        return None;
    }
    // The second pointer locates the boundary between the terminated paths.
    let second = pointers[1].addr().checked_sub(bytes.as_ptr().addr())?;
    let bytes = bytes.get(..length as usize)?.strip_suffix(b"\0")?;
    let (model, features) = bytes.split_at_checked(second)?;
    Some((open_file(model.strip_suffix(b"\0")?)?, open_file(features)?))
}

#[cfg(network_files)]
fn open_file(name: &[u8]) -> Option<u32> {
    const PREOPEN: u32 = 3;
    const FD_READ: u64 = 1 << 1;
    let mut fd = 0;
    // SAFETY: The name and descriptor destination remain valid for path_open.
    let status = unsafe {
        path_open(
            PREOPEN,
            0,
            name.as_ptr(),
            name.len(),
            0,
            FD_READ,
            0,
            0,
            &mut fd,
        )
    };
    (status == 0).then_some(fd)
}

#[cfg(network_files)]
fn read(fd: u32, buffer: &mut [u8]) -> Option<usize> {
    let iovec = Iovec {
        base: buffer.as_mut_ptr(),
        length: buffer.len(),
    };
    let mut read = 0;
    // SAFETY: The buffer and byte count destination remain valid for fd_read.
    let status = unsafe { fd_read(fd, &iovec, 1, &mut read) };
    (status == 0 && read <= buffer.len()).then_some(read)
}
