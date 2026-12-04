#[cfg(network_files)]
use super::{Iovec, fd_read};
use super::{OUTPUT_CAPACITY, QUANTIZED_VECTOR_BYTES, dot_rows};

const TAG: &[u8; 8] = b"CLVQNN01";
const HIDDEN_UNITS: usize = 4;
const CLASSES: usize = 3;
pub(super) const INPUT_BYTES: usize = TAG.len()
    + (1 + HIDDEN_UNITS) * QUANTIZED_VECTOR_BYTES
    + (HIDDEN_UNITS + CLASSES) * size_of::<i32>()
    + CLASSES * HIDDEN_UNITS * size_of::<i16>();

pub(super) fn scores(input: &[u8], output: &mut [u8; OUTPUT_CAPACITY]) -> Option<usize> {
    if input.len() != INPUT_BYTES {
        return None;
    }
    let (features, model) = input.strip_prefix(TAG)?.split_at(QUANTIZED_VECTOR_BYTES);
    let (weights, model) = model.split_at(HIDDEN_UNITS * QUANTIZED_VECTOR_BYTES);
    let (biases, model) = model.split_at(HIDDEN_UNITS * size_of::<i32>());
    let (class_weights, class_biases) = model.split_at(CLASSES * HIDDEN_UNITS * size_of::<i16>());

    let mut hidden_scores = [0; HIDDEN_UNITS * size_of::<i32>()];
    dot_rows(
        features,
        weights.as_chunks::<QUANTIZED_VECTOR_BYTES>().0,
        &mut hidden_scores,
    );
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
    Some(CLASSES * size_of::<i32>())
}

#[cfg(network_files)]
#[link(wasm_import_module = "wasi_snapshot_preview1")]
unsafe extern "C" {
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
    let mut input = [0; INPUT_BYTES];
    let (tag, body) = input.split_at_mut(TAG.len());
    let (features, model) = body.split_at_mut(QUANTIZED_VECTOR_BYTES);
    read_file(b"model.bin", tag, model)?;
    read_file(b"features.bin", features, &mut [])?;
    scores(&input, output)
}

#[cfg(network_files)]
fn read_file(name: &[u8], first: &mut [u8], second: &mut [u8]) -> Option<()> {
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
    if status != 0 {
        return None;
    }
    let mut extra = [0];
    let buffers = [
        Iovec {
            base: first.as_mut_ptr(),
            length: first.len(),
        },
        Iovec {
            base: second.as_mut_ptr(),
            length: second.len(),
        },
        // Read one extra byte to reject a file with trailing data.
        Iovec {
            base: extra.as_mut_ptr(),
            length: extra.len(),
        },
    ];
    let mut read = 0;
    // SAFETY: Every buffer and the byte count destination remain valid for fd_read.
    let status = unsafe { fd_read(fd, buffers.as_ptr(), buffers.len(), &mut read) };
    (status == 0 && read == first.len() + second.len()).then_some(())
}
