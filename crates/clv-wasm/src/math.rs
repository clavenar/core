use crate::{Error, Fuel, Memory, float};

const MAX_DOT_INPUTS: usize = 64;
const MAX_I16_BATCH_ROWS: usize = 5;
const MAX_F32_BATCH_ROWS: usize = 4;
const INPUT_BYTES: usize = size_of::<i16>();
const FLOAT_BYTES: usize = size_of::<f32>();
const RESULT_BYTES: usize = size_of::<i32>();

fn charge_dot_inputs(
    &[left, right, count]: &[i128; 3],
    memory: &Memory,
    fuel: &mut Fuel,
    element_bytes: usize,
    operations: usize,
) -> Result<usize, Error> {
    let count = count as u32 as usize;
    if count > MAX_DOT_INPUTS {
        return Err(Error::Trap);
    }

    let bytes = count * element_bytes;
    memory.check_range(left as u32, bytes)?;
    memory.check_range(right as u32, bytes)?;
    fuel.charge(2 * bytes + count * operations)?;
    Ok(bytes)
}

fn charge_dot_batch(
    &[vector, matrix, count, rows, output]: &[i128; 5],
    memory: &Memory,
    fuel: &mut Fuel,
    (vector_width, matrix_width): (usize, usize),
    operations: usize,
    maximum_rows: usize,
) -> Result<(usize, usize), Error> {
    let count = count as u32 as usize;
    let rows = rows as u32 as usize;
    if !(1..=MAX_DOT_INPUTS).contains(&count) || !(1..=maximum_rows).contains(&rows) {
        return Err(Error::Trap);
    }
    let vector_bytes = count * vector_width;
    let row_bytes = count * matrix_width;
    memory.check_range(vector as u32, vector_bytes)?;
    memory.check_range(matrix as u32, row_bytes * rows)?;
    memory.check_range(output as u32, rows * RESULT_BYTES)?;
    fuel.charge(vector_bytes + rows * (row_bytes + count * operations + RESULT_BYTES))?;
    Ok((count, rows))
}

pub(super) fn dot_i16(
    arguments: &[i128; 3],
    memory: &Memory,
    fuel: &mut Fuel,
    riscv_vector: bool,
) -> Result<i32, Error> {
    let bytes = charge_dot_inputs(arguments, memory, fuel, INPUT_BYTES, 1)?;
    let mut left = I16Inputs([0; MAX_DOT_INPUTS * INPUT_BYTES]);
    let mut right = I16Inputs([0; MAX_DOT_INPUTS * INPUT_BYTES]);
    memory.read(arguments[0] as u32, 0, &mut left.0[..bytes])?;
    memory.read(arguments[1] as u32, 0, &mut right.0[..bytes])?;
    Ok(dot_i16_values(&left, &right, bytes, riscv_vector))
}

pub(super) fn dot_i16_batch(
    arguments: &[i128; 5],
    memory: &mut Memory,
    fuel: &mut Fuel,
    riscv_vector: bool,
    compact_rows: bool,
) -> Result<(), Error> {
    let (row_width, operations) = if compact_rows {
        (size_of::<i8>(), 2)
    } else {
        (INPUT_BYTES, 1)
    };
    let (count, rows) = charge_dot_batch(
        arguments,
        memory,
        fuel,
        (INPUT_BYTES, row_width),
        operations,
        MAX_I16_BATCH_ROWS,
    )?;
    let [vector, matrix, _, _, output] = *arguments;
    let bytes = count * INPUT_BYTES;
    let row_bytes = count * row_width;
    let output_bytes = rows * RESULT_BYTES;
    let mut left = I16Inputs([0; MAX_DOT_INPUTS * INPUT_BYTES]);
    let mut right = I16Inputs([0; MAX_DOT_INPUTS * INPUT_BYTES]);
    let mut packed = [0; MAX_DOT_INPUTS];
    memory.read(vector as u32, 0, &mut left.0[..bytes])?;
    let mut results = [0; MAX_I16_BATCH_ROWS * RESULT_BYTES];
    for (row, result) in results[..output_bytes]
        .chunks_exact_mut(RESULT_BYTES)
        .enumerate()
    {
        let offset = (row_bytes * row) as u32;
        if compact_rows {
            memory.read(matrix as u32, offset, &mut packed[..row_bytes])?;
            for (value, widened) in packed[..row_bytes]
                .iter()
                .zip(right.0[..bytes].as_chunks_mut::<INPUT_BYTES>().0)
            {
                *widened = i16::from(*value as i8).to_le_bytes();
            }
        } else {
            memory.read(matrix as u32, offset, &mut right.0[..bytes])?;
        }
        result.copy_from_slice(&dot_i16_values(&left, &right, bytes, riscv_vector).to_le_bytes());
    }
    memory.write(output as u32, 0, &results[..output_bytes])
}

#[repr(align(2))]
struct I16Inputs([u8; MAX_DOT_INPUTS * INPUT_BYTES]);

fn dot_i16_values(left: &I16Inputs, right: &I16Inputs, bytes: usize, _riscv_vector: bool) -> i32 {
    let left = &left.0[..bytes];
    let right = &right.0[..bytes];
    #[cfg(all(target_arch = "riscv64", target_os = "none"))]
    if _riscv_vector {
        // SAFETY: Both slices hold count aligned i16 values and the worker
        // confirmed that the kernel enables and preserves V state.
        return unsafe {
            clavenar_wasm_dot_i16_rvv(left.as_ptr(), right.as_ptr(), bytes / INPUT_BYTES)
        };
    }
    dot_bytes(left, right)
}

#[repr(align(4))]
struct FloatInputs([u8; MAX_DOT_INPUTS * FLOAT_BYTES]);

pub(super) fn dot_f32(
    arguments: &[i128; 3],
    memory: &Memory,
    fuel: &mut Fuel,
    riscv_vector: bool,
) -> Result<i32, Error> {
    // Float multiplication and addition round independently.
    let bytes = charge_dot_inputs(arguments, memory, fuel, FLOAT_BYTES, 2)?;
    let mut left = FloatInputs([0; MAX_DOT_INPUTS * FLOAT_BYTES]);
    let mut right = FloatInputs([0; MAX_DOT_INPUTS * FLOAT_BYTES]);
    memory.read(arguments[0] as u32, 0, &mut left.0[..bytes])?;
    memory.read(arguments[1] as u32, 0, &mut right.0[..bytes])?;
    Ok(dot_f32_values(&left, &right, bytes, riscv_vector))
}

pub(super) fn dot_f32_batch(
    arguments: &[i128; 5],
    memory: &mut Memory,
    fuel: &mut Fuel,
    riscv_vector: bool,
) -> Result<(), Error> {
    let (count, rows) = charge_dot_batch(
        arguments,
        memory,
        fuel,
        (FLOAT_BYTES, FLOAT_BYTES),
        2,
        MAX_F32_BATCH_ROWS,
    )?;
    let bytes = count * FLOAT_BYTES;
    let [weights, features, _, _, output] = *arguments;
    let output_bytes = rows * RESULT_BYTES;

    let mut left = FloatInputs([0; MAX_DOT_INPUTS * FLOAT_BYTES]);
    let mut right = FloatInputs([0; MAX_DOT_INPUTS * FLOAT_BYTES]);
    memory.read(weights as u32, 0, &mut left.0[..bytes])?;
    let mut results = [0; MAX_F32_BATCH_ROWS * RESULT_BYTES];
    for (row, result) in results[..output_bytes]
        .chunks_exact_mut(RESULT_BYTES)
        .enumerate()
    {
        memory.read(features as u32, (bytes * row) as u32, &mut right.0[..bytes])?;
        result.copy_from_slice(&dot_f32_values(&left, &right, bytes, riscv_vector).to_le_bytes());
    }
    memory.write(output as u32, 0, &results[..output_bytes])
}

fn dot_f32_values(
    left: &FloatInputs,
    right: &FloatInputs,
    bytes: usize,
    _riscv_vector: bool,
) -> i32 {
    let left = &left.0[..bytes];
    let right = &right.0[..bytes];
    #[cfg(all(target_arch = "riscv64", target_os = "none"))]
    if _riscv_vector {
        // SAFETY: Both slices hold `count` aligned f32 values, and the worker
        // confirmed that the kernel enables and preserves V and F state.
        let result = unsafe {
            clavenar_wasm_dot_f32_rvv(left.as_ptr(), right.as_ptr(), bytes / FLOAT_BYTES)
        };
        return float::f32_result(result);
    }
    #[cfg(any(
        target_arch = "riscv64",
        all(target_arch = "x86_64", any(target_os = "linux", target_os = "none"))
    ))]
    // SAFETY: Both slices are aligned and contain exactly the admitted number of f32 values.
    // Native workers check floating-point support before evaluating the module.
    let result =
        unsafe { clavenar_wasm_dot_f32(left.as_ptr(), right.as_ptr(), bytes / FLOAT_BYTES) };
    #[cfg(not(any(
        target_arch = "riscv64",
        all(target_arch = "x86_64", any(target_os = "linux", target_os = "none"))
    )))]
    let result = left
        .as_chunks::<FLOAT_BYTES>()
        .0
        .iter()
        .zip(right.as_chunks::<FLOAT_BYTES>().0)
        .fold(0.0_f32, |sum, (&left, &right)| {
            sum + f32::from_le_bytes(left) * f32::from_le_bytes(right)
        })
        .to_bits();
    float::f32_result(result)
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
    fn clavenar_wasm_dot_f32(left: *const u8, right: *const u8, count: usize) -> u32;
}

#[cfg(target_arch = "riscv64")]
unsafe extern "C" {
    fn clavenar_wasm_dot_f32(left: *const u8, right: *const u8, count: usize) -> u32;

    #[cfg(target_os = "none")]
    fn clavenar_wasm_dot_i16_rvv(left: *const u8, right: *const u8, count: usize) -> i32;

    #[cfg(target_os = "none")]
    fn clavenar_wasm_dot_f32_rvv(left: *const u8, right: *const u8, count: usize) -> u32;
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

    .pushsection .text.clavenar_wasm_dot_f32, "ax", @progbits
    .global clavenar_wasm_dot_f32
    .hidden clavenar_wasm_dot_f32
    .type clavenar_wasm_dot_f32, @function
clavenar_wasm_dot_f32:
    sub rsp, 16
    stmxcsr [rsp]
    mov dword ptr [rsp + 4], 0x1f80
    ldmxcsr [rsp + 4]
    xorps xmm0, xmm0
.Ldot_f32_vectors:
    cmp rdx, 4
    jb .Ldot_f32_tail
    movups xmm1, [rdi]
    movups xmm2, [rsi]
    mulps xmm1, xmm2
    # Add the rounded products in the same order as the scalar loop.
    addss xmm0, xmm1
    psrldq xmm1, 4
    addss xmm0, xmm1
    psrldq xmm1, 4
    addss xmm0, xmm1
    psrldq xmm1, 4
    addss xmm0, xmm1
    add rdi, 16
    add rsi, 16
    sub rdx, 4
    jmp .Ldot_f32_vectors
.Ldot_f32_tail:
    test rdx, rdx
    jz .Ldot_f32_done
    movss xmm1, [rdi]
    mulss xmm1, [rsi]
    addss xmm0, xmm1
    add rdi, 4
    add rsi, 4
    dec rdx
    jmp .Ldot_f32_tail
.Ldot_f32_done:
    movd eax, xmm0
    ldmxcsr [rsp]
    add rsp, 16
    ret
    .size clavenar_wasm_dot_f32, . - clavenar_wasm_dot_f32
    .popsection
"#
);

#[cfg(target_arch = "riscv64")]
core::arch::global_asm!(
    r#"
    .pushsection .text.clavenar_wasm_dot_f32, "ax", @progbits
    .global clavenar_wasm_dot_f32
    .hidden clavenar_wasm_dot_f32
    .type clavenar_wasm_dot_f32, @function
clavenar_wasm_dot_f32:
    frcsr t0
    fmv.w.x ft0, zero
    beqz a2, .Ldot_f32_done
.Ldot_f32_loop:
    flw ft1, 0(a0)
    flw ft2, 0(a1)
    fmul.s ft1, ft1, ft2, rne
    fadd.s ft0, ft0, ft1, rne
    addi a0, a0, 4
    addi a1, a1, 4
    addi a2, a2, -1
    bnez a2, .Ldot_f32_loop
.Ldot_f32_done:
    fmv.x.w a0, ft0
    fscsr t0
    ret
    .size clavenar_wasm_dot_f32, . - clavenar_wasm_dot_f32
    .popsection
"#
);

#[cfg(all(target_arch = "riscv64", target_os = "none"))]
core::arch::global_asm!(
    r#"
    .pushsection .text.clavenar_wasm_dot_i16_rvv, "ax", @progbits
    .option push
    .option arch, +v
    .global clavenar_wasm_dot_i16_rvv
    .hidden clavenar_wasm_dot_i16_rvv
    .type clavenar_wasm_dot_i16_rvv, @function
clavenar_wasm_dot_i16_rvv:
    beqz a2, .Ldot_i16_rvv_empty
    vsetivli zero, 1, e32, m1, ta, ma
    vmv.s.x v2, zero
.Ldot_i16_rvv_loop:
    vsetvli t0, a2, e16, m1, ta, ma
    vle16.v v0, (a0)
    vle16.v v1, (a1)
    vwmul.vv v4, v0, v1
    # Widen the products to i32 and keep the reduction modulo 2^32.
    vsetvli zero, t0, e32, m2, ta, ma
    vredsum.vs v2, v4, v2
    slli t1, t0, 1
    add a0, a0, t1
    add a1, a1, t1
    sub a2, a2, t0
    bnez a2, .Ldot_i16_rvv_loop
    vmv.x.s a0, v2
    ret
.Ldot_i16_rvv_empty:
    li a0, 0
    ret
    .size clavenar_wasm_dot_i16_rvv, . - clavenar_wasm_dot_i16_rvv
    .popsection

    .pushsection .text.clavenar_wasm_dot_f32_rvv, "ax", @progbits
    .global clavenar_wasm_dot_f32_rvv
    .hidden clavenar_wasm_dot_f32_rvv
    .type clavenar_wasm_dot_f32_rvv, @function
clavenar_wasm_dot_f32_rvv:
    beqz a2, .Ldot_f32_rvv_empty
    frcsr t0
    csrwi frm, 0
    vsetivli zero, 1, e32, m1, ta, ma
    vmv.s.x v2, zero
.Ldot_f32_rvv_loop:
    vsetvli t1, a2, e32, m1, ta, ma
    vle32.v v0, (a0)
    vle32.v v1, (a1)
    vfmul.vv v0, v0, v1
    # Accumulate in input order and carry the last rounded sum to the next group.
    vfredosum.vs v2, v0, v2
    slli t2, t1, 2
    add a0, a0, t2
    add a1, a1, t2
    sub a2, a2, t1
    bnez a2, .Ldot_f32_rvv_loop
    vmv.x.s a0, v2
    fscsr t0
    ret
.Ldot_f32_rvv_empty:
    li a0, 0
    ret
    .size clavenar_wasm_dot_f32_rvv, . - clavenar_wasm_dot_f32_rvv
    .option pop
    .popsection
"#,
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
            dot_i16(&[1, 65534, 2], &memory, &mut fuel, false),
            Err(Error::Trap)
        );
        assert_eq!(
            dot_i16(&[1, 9, 65], &memory, &mut fuel, false),
            Err(Error::Trap)
        );
        assert_eq!(fuel.remaining(), 10);
        assert_eq!(dot_i16(&[1, 9, 2], &memory, &mut fuel, false), Ok(5));
        assert_eq!(
            dot_i16(&[1, 9, 2], &memory, &mut fuel, false),
            Err(Error::FuelExhausted)
        );
    }

    #[test]
    fn float_dot_product_meters_input_and_preserves_accumulation_order() {
        let mut memory = Memory::new(Some(MemoryLimits {
            initial: 1,
            maximum: 1,
        }));
        let left = [1.0e20_f32, 1.0, -1.0e20, 1.0, 2.0].map(f32::to_le_bytes);
        let right = [1.0_f32.to_le_bytes(); 5];
        memory.write(1, 0, left.as_flattened()).unwrap();
        memory.write(33, 0, right.as_flattened()).unwrap();
        let mut fuel = Fuel::new(54).unwrap();
        assert_eq!(
            dot_f32(&[1, 65_534, 2], &memory, &mut fuel, false),
            Err(Error::Trap)
        );
        assert_eq!(
            dot_f32(&[1, 33, 65], &memory, &mut fuel, false),
            Err(Error::Trap)
        );
        assert_eq!(fuel.remaining(), 54);
        assert_eq!(
            dot_f32(&[1, 33, 5], &memory, &mut fuel, false),
            Ok(3.0_f32.to_bits() as i32)
        );
        assert_eq!(fuel.remaining(), 4);
        assert_eq!(
            dot_f32(&[1, 33, 1], &memory, &mut fuel, false),
            Err(Error::FuelExhausted)
        );
        memory.write(1, 0, &0x7f80_0001_u32.to_le_bytes()).unwrap();
        let mut fuel = Fuel::new(10).unwrap();
        assert_eq!(
            dot_f32(&[1, 33, 1], &memory, &mut fuel, false),
            Ok(0x7fc0_0000)
        );
    }

    #[test]
    fn float_batch_meters_shared_weights_and_stages_results_before_writing() {
        let mut memory = Memory::new(Some(MemoryLimits {
            initial: 1,
            maximum: 1,
        }));
        let weights = [2.0_f32, -3.0].map(f32::to_le_bytes);
        let features = [1.0_f32, 4.0, 5.0, 2.0].map(f32::to_le_bytes);
        memory.write(4, 0, weights.as_flattened()).unwrap();
        memory.write(20, 0, features.as_flattened()).unwrap();
        let mut budget = Fuel::new(40).unwrap();
        assert_eq!(
            dot_f32_batch(&[4, 20, 2, 2, 65_532], &mut memory, &mut budget, false),
            Err(Error::Trap)
        );
        assert_eq!(
            dot_f32_batch(&[4, 20, 2, 5, 4], &mut memory, &mut budget, false),
            Err(Error::Trap)
        );
        assert_eq!(budget.remaining(), 40);
        let mut short = Fuel::new(39).unwrap();
        assert_eq!(
            dot_f32_batch(&[4, 20, 2, 2, 4], &mut memory, &mut short, false),
            Err(Error::FuelExhausted)
        );
        let mut received = [0; 8];
        memory.read(4, 0, &mut received).unwrap();
        assert_eq!(&received, weights.as_flattened());

        dot_f32_batch(&[4, 20, 2, 2, 4], &mut memory, &mut budget, false).unwrap();
        memory.read(4, 0, &mut received).unwrap();
        assert_eq!(
            &received,
            [-10.0_f32, 4.0].map(f32::to_le_bytes).as_flattened()
        );
        assert_eq!(budget.remaining(), 0);
    }

    #[test]
    fn integer_batches_widen_signed_rows_and_meter_each_result() {
        let mut memory = Memory::new(Some(MemoryLimits {
            initial: 1,
            maximum: 1,
        }));
        let weights = [-2_i16, 3].map(i16::to_le_bytes);
        let rows = [-128_i8, 127, 1, -1];
        let wide = rows.map(|value| i16::from(value).to_le_bytes());
        let compact = rows.map(|value| value as u8);
        for (matrix, packed) in [(wide.as_flattened(), false), (&compact[..], true)] {
            memory.write(4, 0, weights.as_flattened()).unwrap();
            memory.write(20, 0, matrix).unwrap();
            let mut fuel = Fuel::new(24).unwrap();
            dot_i16_batch(&[4, 20, 2, 2, 4], &mut memory, &mut fuel, false, packed).unwrap();
            let mut result = [0; 8];
            memory.read(4, 0, &mut result).unwrap();
            assert_eq!(&result, [637_i32, -5].map(i32::to_le_bytes).as_flattened());
            assert_eq!(fuel.remaining(), 0);
        }
    }
}
