use crate::{Error, Fuel, Memory};

const MAX_DOT_INPUTS: usize = 64;
const INPUT_BYTES: usize = size_of::<i16>();

pub(super) fn dot_i16(
    &[left, right, count]: &[i64; 3],
    memory: &Memory,
    fuel: &mut Fuel,
) -> Result<i32, Error> {
    let count = count as u32 as usize;
    if count > MAX_DOT_INPUTS {
        return Err(Error::Trap);
    }

    let bytes = count * INPUT_BYTES;
    memory.check_range(left as u32, bytes)?;
    memory.check_range(right as u32, bytes)?;
    // Charge for both input loads and one multiply-accumulate per pair.
    fuel.charge(2 * bytes + count)?;
    let mut left_bytes = [0; MAX_DOT_INPUTS * INPUT_BYTES];
    let mut right_bytes = [0; MAX_DOT_INPUTS * INPUT_BYTES];
    let left_bytes = &mut left_bytes[..bytes];
    let right_bytes = &mut right_bytes[..bytes];
    memory.read(left as u32, 0, left_bytes)?;
    memory.read(right as u32, 0, right_bytes)?;
    Ok(dot_bytes(left_bytes, right_bytes))
}

fn dot_bytes(left: &[u8], right: &[u8]) -> i32 {
    #[cfg(all(target_arch = "x86_64", any(target_os = "linux", target_os = "none")))]
    {
        let vectors = left.len().min(right.len()) / 16;
        if vectors != 0 {
            // SAFETY: Both slices hold `vectors` full blocks. SSE2 is part of AMD64
            // and the native kernel preserves the XMM registers on traps.
            let packed = unsafe { clavenar_wasm_dot_sse2(left.as_ptr(), right.as_ptr(), vectors) };
            let rest = vectors * 16;
            return packed.wrapping_add(scalar_dot(&left[rest..], &right[rest..]));
        }
    }
    scalar_dot(left, right)
}

fn scalar_dot(left: &[u8], right: &[u8]) -> i32 {
    left.as_chunks::<INPUT_BYTES>()
        .0
        .iter()
        .zip(right.as_chunks::<INPUT_BYTES>().0)
        .fold(0_i32, |sum, (&left, &right)| {
            let left = i32::from(i16::from_le_bytes(left));
            let right = i32::from(i16::from_le_bytes(right));
            sum.wrapping_add(left * right)
        })
}

#[cfg(all(target_arch = "x86_64", any(target_os = "linux", target_os = "none")))]
unsafe extern "sysv64" {
    /// Reads `vectors` pairs of 16-byte blocks, with at least one pair.
    fn clavenar_wasm_dot_sse2(left: *const u8, right: *const u8, vectors: usize) -> i32;
}

// Keep the vector code behind an integer-only ABI. Rust's freestanding
// AMD64 target selects a software floating-point ABI.
#[cfg(all(target_arch = "x86_64", any(target_os = "linux", target_os = "none")))]
core::arch::global_asm!(
    r#"
    .pushsection .text.clavenar_wasm_dot_sse2, "ax", @progbits
    .global clavenar_wasm_dot_sse2
    .hidden clavenar_wasm_dot_sse2
    .type clavenar_wasm_dot_sse2, @function
clavenar_wasm_dot_sse2:
    pxor xmm0, xmm0
2:
    movdqu xmm1, [rdi]
    movdqu xmm2, [rsi]
    pmaddwd xmm1, xmm2
    paddd xmm0, xmm1
    add rdi, 16
    add rsi, 16
    dec rdx
    jnz 2b

    movdqa xmm1, xmm0
    psrldq xmm1, 8
    paddd xmm0, xmm1
    movdqa xmm1, xmm0
    psrldq xmm1, 4
    paddd xmm0, xmm1
    movd eax, xmm0
    ret
    .size clavenar_wasm_dot_sse2, . - clavenar_wasm_dot_sse2
    .popsection
"#
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MemoryLimits;

    #[test]
    #[ignore = "compares local CPU timings"]
    fn measure_dot_backends() {
        extern crate std;
        use std::{hint::black_box, time::Instant};

        const REPEATS: usize = 200_000;
        let left: [u8; MAX_DOT_INPUTS * INPUT_BYTES] =
            core::array::from_fn(|i| (i * 13 + 19) as u8);
        let right: [u8; MAX_DOT_INPUTS * INPUT_BYTES] =
            core::array::from_fn(|i| (i * 53 + 7) as u8);
        let baseline = scalar_dot(&left, &right);
        assert_eq!(dot_bytes(&left, &right), baseline);
        let functions = [scalar_dot as fn(&[u8], &[u8]) -> i32, dot_bytes];
        let mut samples = [[0; 7]; 2];
        // Alternate the order so both backends see the same warm cache conditions.
        for sample in 0..7 {
            for index in [sample % 2, 1 - sample % 2] {
                let operation = functions[index];
                let start = Instant::now();
                for _ in 0..REPEATS {
                    black_box(operation(black_box(&left), black_box(&right)));
                }
                samples[index][sample] = start.elapsed().as_nanos();
            }
        }
        for (name, samples) in ["scalar", "selected"].into_iter().zip(&mut samples) {
            samples.sort_unstable();
            std::println!(
                "{name} median {:.2} ns per 64-pair dot product",
                samples[3] as f64 / REPEATS as f64
            );
        }
    }

    #[test]
    fn dot_product_matches_wrapping_scalar_arithmetic() {
        let mut left = [0; MAX_DOT_INPUTS * INPUT_BYTES];
        let mut right = [0; MAX_DOT_INPUTS * INPUT_BYTES];
        for index in 0..MAX_DOT_INPUTS {
            let left_value = (index as i16).wrapping_mul(12321).wrapping_sub(23451);
            let right_value = (index as i16).wrapping_mul(21673).wrapping_sub(28391);
            let offset = index * INPUT_BYTES;
            left[offset..offset + INPUT_BYTES].copy_from_slice(&left_value.to_le_bytes());
            right[offset..offset + INPUT_BYTES].copy_from_slice(&right_value.to_le_bytes());
        }
        // A pair of these products overflows a single SSE2 accumulator lane.
        left[..4].copy_from_slice(&[0, 128, 0, 128]);
        right[..4].copy_from_slice(&[0, 128, 0, 128]);
        for count in 0..=MAX_DOT_INPUTS {
            let bytes = count * INPUT_BYTES;
            assert_eq!(
                dot_bytes(&left[..bytes], &right[..bytes]),
                scalar_dot(&left[..bytes], &right[..bytes])
            );
        }
    }

    #[test]
    fn dot_product_validates_both_ranges_and_charges_the_same_fuel() {
        let mut memory = Memory::new(Some(MemoryLimits {
            initial: 1,
            maximum: 1,
        }));
        memory.write(1, 0, &[2, 0, 253, 255]).unwrap();
        memory.write(9, 0, &[4, 0, 1, 0]).unwrap();
        let mut fuel = Fuel::new(10).unwrap();
        assert_eq!(
            dot_i16(&[1, 65534, 2], &memory, &mut fuel),
            Err(Error::Trap)
        );
        assert_eq!(dot_i16(&[1, 9, 65], &memory, &mut fuel), Err(Error::Trap));
        assert_eq!(fuel.remaining(), 10);
        assert_eq!(dot_i16(&[1, 9, 2], &memory, &mut fuel), Ok(5));
        assert_eq!(
            dot_i16(&[1, 9, 2], &memory, &mut fuel),
            Err(Error::FuelExhausted)
        );
    }
}
