use crate::{Error, Execution, OperandType, V128, float};

use super::{VECTOR_BYTES, lane_value};

#[derive(Clone, Copy)]
enum Operation {
    Absolute,
    Negate,
    Compare(u8),
    Unary(u8),
    Binary(u8),
    PseudoExtremum { less_than: u8, maximum: bool },
}

#[derive(Clone, Copy)]
pub(crate) struct Lanes {
    width: u8,
    operation: Operation,
}

impl Lanes {
    pub(super) fn decode(opcode: u32) -> Option<(Self, &'static [OperandType])> {
        let (width, operation) = match opcode {
            0x41..=0x46 => (4, Operation::Compare(opcode as u8 - 0x41 + 0x5b)),
            0x47..=0x4c => (8, Operation::Compare(opcode as u8 - 0x47 + 0x61)),
            0x67..=0x6a => (4, Operation::Unary(opcode as u8 - 0x67 + 0x8d)),
            0x74 | 0x75 => (8, Operation::Unary(opcode as u8 - 0x74 + 0x9b)),
            0x7a => (8, Operation::Unary(0x9d)),
            0x94 => (8, Operation::Unary(0x9e)),
            0xe0 => (4, Operation::Absolute),
            0xe1 => (4, Operation::Negate),
            0xe3 => (4, Operation::Unary(0x91)),
            0xe4..=0xe9 => (4, Operation::Binary(opcode as u8 - 0xe4 + 0x92)),
            0xea | 0xeb => (
                4,
                Operation::PseudoExtremum {
                    less_than: 0x5d,
                    maximum: opcode == 0xeb,
                },
            ),
            0xec => (8, Operation::Absolute),
            0xed => (8, Operation::Negate),
            0xef => (8, Operation::Unary(0x9f)),
            0xf0..=0xf5 => (8, Operation::Binary(opcode as u8 - 0xf0 + 0xa0)),
            0xf6 | 0xf7 => (
                8,
                Operation::PseudoExtremum {
                    less_than: 0x63,
                    maximum: opcode == 0xf7,
                },
            ),
            _ => return None,
        };
        let inputs: &'static [OperandType] = if operation.binary() {
            &[V128, V128]
        } else {
            &[V128]
        };
        Some((Self { width, operation }, inputs))
    }

    pub(super) fn requires_float_arithmetic(self) -> bool {
        matches!(self.operation, Operation::Binary(0x92..=0x95 | 0xa0..=0xa3))
    }

    pub(super) fn execute(
        self,
        operands: &mut [i128],
        depth: &mut usize,
        execution: &mut Execution<'_>,
    ) -> Result<(), Error> {
        let lanes = VECTOR_BYTES as u8 / self.width;
        execution.fuel.charge(usize::from(lanes))?;
        let binary = self.operation.binary();
        *depth -= usize::from(binary);
        let left = *depth - 1;
        let first = operands[left];
        let second = if binary { operands[*depth] } else { 0 };
        #[cfg(any(
            all(target_arch = "x86_64", any(target_os = "linux", target_os = "none")),
            all(target_arch = "riscv64", target_os = "none"),
        ))]
        if let Operation::Binary(opcode @ (0x92..=0x95 | 0xa0..=0xa3)) = self.operation {
            #[cfg(target_arch = "x86_64")]
            let supported = true;
            #[cfg(target_arch = "riscv64")]
            let supported = execution.riscv_vector;
            if supported {
                // SAFETY: AMD64 supplies SSE2. The RV64 caller confirmed V, F and D state.
                operands[left] = unsafe { packed_arithmetic(opcode, first, second) };
                return Ok(());
            }
        }
        let bits = u32::from(self.width) * 8;
        let mask = (1_i128 << bits) - 1;
        let sign = (1_u64 << (bits - 1)) as i64;
        let mut result = 0;
        for lane in 0..lanes {
            let a = lane_value(first, self.width, lane, true) as i64;
            let b = lane_value(second, self.width, lane, true) as i64;
            let value = match self.operation {
                Operation::Absolute => a & !sign,
                Operation::Negate => a ^ sign,
                Operation::Compare(opcode) => -float::binary(opcode, a, b),
                Operation::Unary(opcode) => float::unary(opcode, a),
                Operation::Binary(opcode) => float::binary(opcode, a, b),
                Operation::PseudoExtremum { less_than, maximum } => {
                    let (left, right) = if maximum { (a, b) } else { (b, a) };
                    if float::binary(less_than, left, right) != 0 {
                        b
                    } else {
                        a
                    }
                }
            };
            result |= (i128::from(value) & mask) << (u32::from(lane) * bits);
        }
        operands[left] = result;
        Ok(())
    }
}

#[cfg(any(
    all(target_arch = "x86_64", any(target_os = "linux", target_os = "none")),
    all(target_arch = "riscv64", target_os = "none"),
))]
unsafe fn packed_arithmetic(opcode: u8, left: i128, right: i128) -> i128 {
    let operation = u32::from(if opcode < 0xa0 {
        opcode - 0x92
    } else {
        opcode - 0xa0 + 4
    });
    use super::AlignedVector;

    let left = AlignedVector(left.to_le_bytes());
    let right = AlignedVector(right.to_le_bytes());
    let mut result = AlignedVector([0; VECTOR_BYTES]);
    // SAFETY: Each pointer covers one aligned vector. The caller selected a
    // supported backend and the decoded opcode maps to an operation from 0 through 7.
    unsafe {
        clavenar_wasm_packed_float(
            operation,
            left.0.as_ptr(),
            right.0.as_ptr(),
            result.0.as_mut_ptr(),
        );
    }
    i128::from_le_bytes(result.0)
}

#[cfg(any(
    all(target_arch = "x86_64", any(target_os = "linux", target_os = "none")),
    all(target_arch = "riscv64", target_os = "none"),
))]
unsafe extern "C" {
    fn clavenar_wasm_packed_float(
        operation: u32,
        left: *const u8,
        right: *const u8,
        result: *mut u8,
    );
}

// Match the scalar arithmetic's rounding, subnormal handling and canonical NaNs.
#[cfg(all(target_arch = "x86_64", any(target_os = "linux", target_os = "none")))]
core::arch::global_asm!(
    r#"
    .pushsection .text.clavenar_wasm_packed_float, "ax", @progbits
    .global clavenar_wasm_packed_float
    .hidden clavenar_wasm_packed_float
    .type clavenar_wasm_packed_float, @function
clavenar_wasm_packed_float:
    sub rsp, 16
    stmxcsr [rsp]
    mov dword ptr [rsp + 4], 0x1f80
    ldmxcsr [rsp + 4]
    movdqu xmm0, [rsi]
    movdqu xmm1, [rdx]
    cmp edi, 4
    jae 5f
    test edi, edi
    jz 1f
    cmp edi, 1
    je 2f
    cmp edi, 2
    je 3f
    divps xmm0, xmm1
    jmp 4f
1:
    addps xmm0, xmm1
    jmp 4f
2:
    subps xmm0, xmm1
    jmp 4f
3:
    mulps xmm0, xmm1
4:
    movaps xmm2, xmm0
    cmpunordps xmm2, xmm0
    mov eax, 0x7fc00000
    movd xmm1, eax
    pshufd xmm1, xmm1, 0
    jmp 9f
5:
    je 6f
    cmp edi, 5
    je 7f
    cmp edi, 6
    je 8f
    divpd xmm0, xmm1
    jmp 0f
6:
    addpd xmm0, xmm1
    jmp 0f
7:
    subpd xmm0, xmm1
    jmp 0f
8:
    mulpd xmm0, xmm1
0:
    movapd xmm2, xmm0
    cmpunordpd xmm2, xmm0
    movabs rax, 0x7ff8000000000000
    movq xmm1, rax
    punpcklqdq xmm1, xmm1
9:
    pand xmm1, xmm2
    pandn xmm2, xmm0
    por xmm2, xmm1
    movdqu [rcx], xmm2
    ldmxcsr [rsp]
    add rsp, 16
    ret
    .size clavenar_wasm_packed_float, . - clavenar_wasm_packed_float
    .popsection
"#
);

// Vector FP uses frm dynamically. Standard V produces the canonical NaN for these operations.
#[cfg(all(target_arch = "riscv64", target_os = "none"))]
core::arch::global_asm!(
    r#"
    .pushsection .text.clavenar_wasm_packed_float, "ax", @progbits
    .option push
    .option arch, +v
    .global clavenar_wasm_packed_float
    .hidden clavenar_wasm_packed_float
    .type clavenar_wasm_packed_float, @function
clavenar_wasm_packed_float:
    frcsr t0
    csrwi frm, 0
    andi t1, a0, 4
    bnez t1, 2f
    vsetivli zero, 4, e32, m1, ta, ma
    vle32.v v0, (a1)
    vle32.v v1, (a2)
    j 3f
2:
    vsetivli zero, 2, e64, m1, ta, ma
    vle64.v v0, (a1)
    vle64.v v1, (a2)
3:
    andi a0, a0, 3
    beqz a0, 4f
    li t2, 1
    beq a0, t2, 5f
    li t2, 2
    beq a0, t2, 6f
    vfdiv.vv v0, v0, v1
    j 7f
4:
    vfadd.vv v0, v0, v1
    j 7f
5:
    vfsub.vv v0, v0, v1
    j 7f
6:
    vfmul.vv v0, v0, v1
7:
    bnez t1, 8f
    vse32.v v0, (a3)
    j 9f
8:
    vse64.v v0, (a3)
9:
    fscsr t0
    ret
    .size clavenar_wasm_packed_float, . - clavenar_wasm_packed_float
    .option pop
    .popsection
"#
);

impl Operation {
    fn binary(self) -> bool {
        matches!(
            self,
            Self::Compare(_) | Self::Binary(_) | Self::PseudoExtremum { .. }
        )
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Conversion {
    Demote,
    Promote,
    ToInteger { signed: bool, double: bool },
    FromInteger { signed: bool, double: bool },
}

impl Conversion {
    pub(super) fn decode(opcode: u32) -> Option<Self> {
        let signed = opcode & 1 == 0;
        Some(match opcode {
            0x5e => Self::Demote,
            0x5f => Self::Promote,
            0xf8 | 0xf9 => Self::ToInteger {
                signed,
                double: false,
            },
            0xfa | 0xfb => Self::FromInteger {
                signed,
                double: false,
            },
            0xfc | 0xfd => Self::ToInteger {
                signed,
                double: true,
            },
            0xfe | 0xff => Self::FromInteger {
                signed,
                double: true,
            },
            _ => return None,
        })
    }

    pub(super) fn execute(
        self,
        operands: &mut [i128],
        depth: usize,
        execution: &mut Execution<'_>,
    ) -> Result<(), Error> {
        let (input_width, output_width) = match self {
            Self::Demote | Self::ToInteger { double: true, .. } => (8, 4),
            Self::Promote | Self::FromInteger { double: true, .. } => (4, 8),
            _ => (4, 4),
        };
        let lanes = VECTOR_BYTES as u8 / input_width.max(output_width);
        execution.fuel.charge(usize::from(lanes))?;
        let top = &mut operands[depth - 1];
        let bits = u32::from(output_width) * 8;
        let mask = (1_i128 << bits) - 1;
        let input_signed = !matches!(self, Self::FromInteger { signed: false, .. });
        let mut result = 0;
        for lane in 0..lanes {
            let input = lane_value(*top, input_width, lane, input_signed) as i64;
            let value = match self {
                Self::Demote => float::demote(input),
                Self::Promote => float::promote(input),
                Self::ToInteger { signed, double } => {
                    float::to_integer(input, 32, signed, true, double)?
                }
                Self::FromInteger { signed, double } => float::from_integer(input, signed, double),
            };
            result |= (i128::from(value) & mask) << (u32::from(lane) * bits);
        }
        *top = result;
        Ok(())
    }
}

#[cfg(all(test, target_arch = "x86_64", target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn packed_arithmetic_matches_scalar_with_a_nondefault_control_word() {
        let cases = [
            (
                4,
                0x92,
                0x7f80_0001_0000_0001_8000_0000_3fc0_0000u128,
                0x3f80_0000_3f00_0000_0000_0000_3fa0_0000u128,
            ),
            (
                8,
                0xa0,
                0xfff0_0000_0000_0001_0000_0000_0000_0001,
                0x3ff0_0000_0000_0000_3ff8_0000_0000_0000,
            ),
        ];
        let mut original = 0u32;
        let mut after = 0u32;
        let caller_mode = 0x0000_ffa0u32;
        // SAFETY: Each memory operand is a u32. All set bits in caller_mode
        // are defined MXCSR flags, masks, rounding or flush control bits.
        unsafe {
            core::arch::asm!("stmxcsr [{address}]", address = in(reg) &mut original, options(nostack));
            core::arch::asm!("ldmxcsr [{address}]", address = in(reg) &caller_mode, options(nostack));
        }
        let mut matches = true;
        for (width, first, left, right) in cases {
            for opcode in first..first + 4 {
                // SAFETY: The x86-64 Linux test runner has SSE2.
                let packed = unsafe { packed_arithmetic(opcode, left as i128, right as i128) };
                for lane in 0..VECTOR_BYTES as u8 / width {
                    let a = lane_value(left as i128, width, lane, true) as i64;
                    let b = lane_value(right as i128, width, lane, true) as i64;
                    matches &=
                        lane_value(packed, width, lane, true) as i64 == float::binary(opcode, a, b);
                }
            }
        }
        // SAFETY: Read the retained caller mode and restore the original state
        // before any assertion can unwind.
        unsafe {
            core::arch::asm!("stmxcsr [{address}]", address = in(reg) &mut after, options(nostack));
            core::arch::asm!("ldmxcsr [{address}]", address = in(reg) &original, options(nostack));
        }
        assert!(matches);
        assert_eq!(after, caller_mode);
    }
}
