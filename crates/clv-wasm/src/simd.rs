use crate::{
    Error, Execution, F32, F64, I32, I64, Module, OperandType, Reader, V128, memory_offset,
};

const VECTOR_BYTES: usize = 16;
pub(super) const CONST: u32 = 0x0c;

#[derive(Clone, Copy)]
pub(super) enum Load {
    Full,
    Widen { lane_bytes: u8, signed: bool },
    Splat(u8),
    Zero(u8),
}

impl Load {
    fn width(self) -> u8 {
        match self {
            Self::Full => VECTOR_BYTES as u8,
            Self::Widen { .. } => 8,
            Self::Splat(width) | Self::Zero(width) => width,
        }
    }

    fn value(self, bytes: [u8; VECTOR_BYTES]) -> i128 {
        let value = match self {
            Self::Full | Self::Zero(_) => bytes,
            Self::Splat(width) => {
                let width = usize::from(width);
                core::array::from_fn(|byte| bytes[byte % width])
            }
            Self::Widen { lane_bytes, signed } => {
                let lane_bytes = usize::from(lane_bytes);
                let mut value = [0; VECTOR_BYTES];
                for (input, output) in bytes[..8]
                    .chunks_exact(lane_bytes)
                    .zip(value.chunks_exact_mut(lane_bytes * 2))
                {
                    let extension = if signed && input[lane_bytes - 1] & 0x80 != 0 {
                        0xff
                    } else {
                        0
                    };
                    output[..lane_bytes].copy_from_slice(input);
                    output[lane_bytes..].fill(extension);
                }
                value
            }
        };
        i128::from_le_bytes(value)
    }
}

#[derive(Clone, Copy)]
pub(super) enum Instruction {
    Load {
        offset: u32,
        kind: Load,
    },
    Store(u32),
    LaneMemory {
        offset: u32,
        lane: u8,
        width: u8,
        store: bool,
    },
    Const([u8; VECTOR_BYTES]),
    Shuffle([u8; VECTOR_BYTES]),
    Swizzle,
    Splat(u8),
    Extract {
        width: u8,
        lane: u8,
        signed: bool,
    },
    Replace {
        width: u8,
        lane: u8,
    },
    AddI32,
    DotI16,
}

impl Instruction {
    pub(super) fn decode(
        body: &mut Reader<'_>,
        module: &Module,
    ) -> Result<(Self, &'static [OperandType], Option<OperandType>), Error> {
        let opcode = body.leb32(false)?;
        Ok(match opcode {
            0x00..=0x0a | 0x5c | 0x5d => {
                let kind = match opcode {
                    0x00 => Load::Full,
                    0x01..=0x06 => Load::Widen {
                        lane_bytes: 1 << ((opcode - 1) / 2),
                        signed: opcode % 2 == 1,
                    },
                    0x07..=0x0a => Load::Splat(1 << (opcode - 0x07)),
                    0x5c => Load::Zero(4),
                    _ => Load::Zero(8),
                };
                let offset = memory_offset(body, module, kind.width())?;
                (Self::Load { offset, kind }, &[I32], Some(V128))
            }
            0x0b => (
                Self::Store(memory_offset(body, module, VECTOR_BYTES as u8)?),
                &[I32, V128],
                None,
            ),
            CONST => (
                Self::Const(body.take(VECTOR_BYTES)?.try_into().unwrap()),
                &[],
                Some(V128),
            ),
            0x0d => {
                let lanes: [u8; VECTOR_BYTES] = body.take(VECTOR_BYTES)?.try_into().unwrap();
                if lanes
                    .iter()
                    .any(|lane| usize::from(*lane) >= VECTOR_BYTES * 2)
                {
                    return Err(Error::InvalidModule);
                }
                (Self::Shuffle(lanes), &[V128, V128], Some(V128))
            }
            0x0e => (Self::Swizzle, &[V128, V128], Some(V128)),
            0x0f..=0x14 => {
                let (width, input): (u8, &'static [OperandType]) = match opcode {
                    0x0f => (1, &[I32]),
                    0x10 => (2, &[I32]),
                    0x11 => (4, &[I32]),
                    0x12 => (8, &[I64]),
                    0x13 => (4, &[F32]),
                    _ => (8, &[F64]),
                };
                (Self::Splat(width), input, Some(V128))
            }
            0x15 | 0x16 | 0x18 | 0x19 | 0x1b | 0x1d | 0x1f | 0x21 => {
                let (width, output) = match opcode {
                    0x15 | 0x16 => (1, I32),
                    0x18 | 0x19 => (2, I32),
                    0x1b => (4, I32),
                    0x1d => (8, I64),
                    0x1f => (4, F32),
                    _ => (8, F64),
                };
                let signed = !matches!(opcode, 0x16 | 0x19);
                let lane = lane_index(body, width)?;
                (
                    Self::Extract {
                        width,
                        lane,
                        signed,
                    },
                    &[V128],
                    Some(output),
                )
            }
            0x17 | 0x1a | 0x1c | 0x1e | 0x20 | 0x22 => {
                let (width, inputs): (u8, &'static [OperandType]) = match opcode {
                    0x17 => (1, &[V128, I32]),
                    0x1a => (2, &[V128, I32]),
                    0x1c => (4, &[V128, I32]),
                    0x1e => (8, &[V128, I64]),
                    0x20 => (4, &[V128, F32]),
                    _ => (8, &[V128, F64]),
                };
                let lane = lane_index(body, width)?;
                (Self::Replace { width, lane }, inputs, Some(V128))
            }
            0x54..=0x5b => {
                let width = 1 << ((opcode - 0x54) % 4);
                let offset = memory_offset(body, module, width)?;
                let lane = lane_index(body, width)?;
                let store = opcode >= 0x58;
                let result = if store { None } else { Some(V128) };
                (
                    Self::LaneMemory {
                        offset,
                        lane,
                        width,
                        store,
                    },
                    &[I32, V128],
                    result,
                )
            }
            0xae => (Self::AddI32, &[V128, V128], Some(V128)),
            0xba => (Self::DotI16, &[V128, V128], Some(V128)),
            _ => return Err(Error::UnsupportedModule),
        })
    }

    pub(super) fn execute(
        self,
        operands: &mut [i128],
        depth: &mut usize,
        execution: &mut Execution<'_>,
    ) -> Result<(), Error> {
        match self {
            Self::Load { offset, kind } => {
                let top = &mut operands[*depth - 1];
                let mut bytes = [0; VECTOR_BYTES];
                let width = usize::from(kind.width());
                execution.fuel.charge(width)?;
                execution
                    .memory
                    .read(*top as u32, offset, &mut bytes[..width])?;
                *top = kind.value(bytes);
            }
            Self::Store(offset) => {
                *depth -= 2;
                let address = operands[*depth] as u32;
                let value = operands[*depth + 1].to_le_bytes();
                execution.fuel.charge(VECTOR_BYTES)?;
                execution.memory.write(address, offset, &value)?;
            }
            Self::LaneMemory {
                offset,
                lane,
                width,
                store,
            } => {
                *depth -= 2;
                let address = operands[*depth] as u32;
                let mut value = operands[*depth + 1].to_le_bytes();
                let width = usize::from(width);
                let start = usize::from(lane) * width;
                execution.fuel.charge(width)?;
                if store {
                    execution
                        .memory
                        .write(address, offset, &value[start..start + width])?;
                } else {
                    execution
                        .memory
                        .read(address, offset, &mut value[start..start + width])?;
                    operands[*depth] = i128::from_le_bytes(value);
                    *depth += 1;
                }
            }
            Self::Const(bytes) => {
                operands[*depth] = i128::from_le_bytes(bytes);
                *depth += 1;
            }
            Self::Shuffle(_) | Self::Swizzle => {
                *depth -= 1;
                let left = *depth - 1;
                let input = operands[left].to_le_bytes();
                let indices = operands[*depth].to_le_bytes();
                execution.fuel.charge(VECTOR_BYTES)?;
                let output = if let Self::Shuffle(lanes) = self {
                    let inputs = [input, indices];
                    lanes.map(|lane| inputs.as_flattened()[usize::from(lane)])
                } else {
                    indices.map(|lane| input.get(usize::from(lane)).copied().unwrap_or(0))
                };
                operands[left] = i128::from_le_bytes(output);
            }
            Self::Splat(width) => {
                let top = &mut operands[*depth - 1];
                let value = top.to_le_bytes();
                let width = usize::from(width);
                *top = i128::from_le_bytes(core::array::from_fn(|byte| value[byte % width]));
            }
            Self::Extract {
                width,
                lane,
                signed,
            } => {
                let top = &mut operands[*depth - 1];
                let bits = u32::from(width) * 8;
                let shift = i128::BITS - bits;
                let value = (*top >> (u32::from(lane) * bits)) << shift;
                *top = if signed {
                    value >> shift
                } else {
                    ((value as u128) >> shift) as i128
                };
            }
            Self::Replace { width, lane } => {
                *depth -= 1;
                let left = *depth - 1;
                let mut value = operands[left].to_le_bytes();
                let width = usize::from(width);
                let start = usize::from(lane) * width;
                value[start..start + width]
                    .copy_from_slice(&operands[*depth].to_le_bytes()[..width]);
                operands[left] = i128::from_le_bytes(value);
            }
            Self::AddI32 => {
                *depth -= 1;
                let left = *depth - 1;
                let left_lanes = i32_lanes(operands[left]);
                let right_lanes = i32_lanes(operands[*depth]);
                operands[left] = from_i32_lanes(core::array::from_fn(|lane| {
                    left_lanes[lane].wrapping_add(right_lanes[lane])
                }));
            }
            Self::DotI16 => {
                *depth -= 1;
                let left = *depth - 1;
                execution.fuel.charge(8)?;
                #[cfg(all(target_arch = "riscv64", target_os = "none"))]
                if execution.riscv_vector {
                    // SAFETY: The caller selected the backend after checking OS support.
                    operands[left] = unsafe { dot_i16_rvv(operands[left], operands[*depth]) };
                    return Ok(());
                }
                operands[left] = dot_i16(operands[left], operands[*depth]);
            }
        }
        Ok(())
    }
}

fn lane_index(body: &mut Reader<'_>, width: u8) -> Result<u8, Error> {
    let lane = body.byte()?;
    if lane >= VECTOR_BYTES as u8 / width {
        return Err(Error::InvalidModule);
    }
    Ok(lane)
}

fn from_i32_lanes(lanes: [i32; 4]) -> i128 {
    i128::from_le_bytes(
        lanes
            .map(i32::to_le_bytes)
            .as_flattened()
            .try_into()
            .unwrap(),
    )
}

fn i32_lanes(value: i128) -> [i32; 4] {
    let bytes = value.to_le_bytes();
    core::array::from_fn(|lane| {
        i32::from_le_bytes(bytes[lane * 4..lane * 4 + 4].try_into().unwrap())
    })
}

fn dot_i16(left: i128, right: i128) -> i128 {
    let left = left.to_le_bytes();
    let right = right.to_le_bytes();
    #[cfg(all(target_arch = "x86_64", any(target_os = "linux", target_os = "none")))]
    {
        let mut result = [0; VECTOR_BYTES];
        // SAFETY: Each input and the output hold one complete 16-byte vector.
        // AMD64 supplies SSE2, and the native task switch preserves XMM state.
        unsafe {
            clavenar_wasm_i16x8_dot(left.as_ptr(), right.as_ptr(), result.as_mut_ptr());
        }
        i128::from_le_bytes(result)
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "linux", target_os = "none"))))]
    {
        scalar_dot_i16(&left, &right)
    }
}

#[cfg(all(target_arch = "riscv64", target_os = "none"))]
unsafe fn dot_i16_rvv(left: i128, right: i128) -> i128 {
    #[repr(align(16))]
    struct AlignedVector([u8; VECTOR_BYTES]);

    let left = AlignedVector(left.to_le_bytes());
    let right = AlignedVector(right.to_le_bytes());
    let mut result = AlignedVector([0; VECTOR_BYTES]);
    // SAFETY: The vectors are aligned and the caller confirmed RVV support.
    unsafe {
        clavenar_wasm_i16x8_dot_rvv(left.0.as_ptr(), right.0.as_ptr(), result.0.as_mut_ptr());
    }
    i128::from_le_bytes(result.0)
}

#[cfg(all(target_arch = "riscv64", target_os = "none"))]
unsafe extern "C" {
    fn clavenar_wasm_i16x8_dot_rvv(left: *const u8, right: *const u8, result: *mut u8);
}

#[cfg(all(target_arch = "riscv64", target_os = "none"))]
core::arch::global_asm!(
    r#"
    .pushsection .text.clavenar_wasm_i16x8_dot_rvv, "ax", @progbits
    .option push
    .option arch, +v
    .global clavenar_wasm_i16x8_dot_rvv
    .hidden clavenar_wasm_i16x8_dot_rvv
    .type clavenar_wasm_i16x8_dot_rvv, @function
clavenar_wasm_i16x8_dot_rvv:
    vsetivli zero, 8, e16, m1, ta, ma
    vle16.v v0, (a0)
    vle16.v v1, (a1)
    vwmul.vv v2, v0, v1
    vsetivli zero, 8, e32, m2, ta, ma
    vslidedown.vi v4, v2, 1
    vadd.vv v4, v2, v4
    # Keep the four even lanes, each of which holds one pair's wrapping sum.
    li t0, 0x55
    vmv.s.x v0, t0
    vcompress.vm v6, v4, v0
    vsetivli zero, 4, e32, m1, ta, ma
    vse32.v v6, (a2)
    ret
    .size clavenar_wasm_i16x8_dot_rvv, . - clavenar_wasm_i16x8_dot_rvv
    .option pop
    .popsection
"#,
);

#[cfg(any(
    test,
    not(all(target_arch = "x86_64", any(target_os = "linux", target_os = "none")))
))]
fn scalar_dot_i16(left: &[u8; VECTOR_BYTES], right: &[u8; VECTOR_BYTES]) -> i128 {
    let left = left.as_chunks::<2>().0;
    let right = right.as_chunks::<2>().0;
    from_i32_lanes(core::array::from_fn(|lane| {
        let pair = lane * 2;
        let first =
            i32::from(i16::from_le_bytes(left[pair])) * i32::from(i16::from_le_bytes(right[pair]));
        let second = i32::from(i16::from_le_bytes(left[pair + 1]))
            * i32::from(i16::from_le_bytes(right[pair + 1]));
        first.wrapping_add(second)
    }))
}

#[cfg(all(target_arch = "x86_64", any(target_os = "linux", target_os = "none")))]
unsafe extern "sysv64" {
    fn clavenar_wasm_i16x8_dot(left: *const u8, right: *const u8, result: *mut u8);
}

// An integer-only call boundary also works with the freestanding soft-float ABI.
#[cfg(all(target_arch = "x86_64", any(target_os = "linux", target_os = "none")))]
core::arch::global_asm!(
    r#"
    .pushsection .text.clavenar_wasm_i16x8_dot, "ax", @progbits
    .global clavenar_wasm_i16x8_dot
    .hidden clavenar_wasm_i16x8_dot
    .type clavenar_wasm_i16x8_dot, @function
clavenar_wasm_i16x8_dot:
    movdqu xmm0, [rdi]
    movdqu xmm1, [rsi]
    pmaddwd xmm0, xmm1
    movdqu [rdx], xmm0
    ret
    .size clavenar_wasm_i16x8_dot, . - clavenar_wasm_i16x8_dot
    .popsection
"#,
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selected_dot_backend_matches_signed_scalar_lanes() {
        for seed in 0..64 {
            let mut left = core::array::from_fn(|byte| (seed * 11 + byte * 17) as u8);
            let mut right = core::array::from_fn(|byte| (seed * 19 + byte * 59) as u8);
            left[..4].copy_from_slice(&[0, 0x80, 0, 0x80]);
            right[..4].copy_from_slice(&[0, 0x80, 0, 0x80]);
            let actual = dot_i16(i128::from_le_bytes(left), i128::from_le_bytes(right));
            assert_eq!(actual, scalar_dot_i16(&left, &right));
            assert_eq!(i32_lanes(actual)[0], i32::MIN);
        }
    }
}
