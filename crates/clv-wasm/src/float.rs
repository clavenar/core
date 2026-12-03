use crate::Error;
use core::cmp::Ordering::{self, Equal, Greater, Less};

const SIGN: u32 = 1 << 31;
const INFINITY: u32 = 0x7f80_0000;
const CANONICAL_NAN: u32 = 0x7fc0_0000;
const FRACTION_BITS: u32 = 23;
const IMPLICIT_BIT: u32 = 1 << FRACTION_BITS;
const EXPONENT_BIAS: u32 = 127;

fn is_nan(bits: u32) -> bool {
    bits & !SIGN > INFINITY
}

fn ordered_bits(bits: u32) -> u32 {
    if bits & SIGN == 0 { bits | SIGN } else { !bits }
}

fn compare(left: u32, right: u32) -> Option<Ordering> {
    if is_nan(left) || is_nan(right) {
        None
    } else if (left | right) & !SIGN == 0 {
        Some(Equal)
    } else {
        Some(ordered_bits(left).cmp(&ordered_bits(right)))
    }
}

pub(super) fn unary(opcode: u8, bits: u32) -> i32 {
    let result = if opcode == 0x91 {
        square_root(bits)
    } else {
        round_to_integer(opcode, bits)
    };
    result as i32
}

fn round_to_integer(opcode: u8, bits: u32) -> u32 {
    let sign = bits & SIGN;
    let magnitude = bits & !SIGN;
    let exponent = magnitude >> FRACTION_BITS;
    if is_nan(bits) {
        return CANONICAL_NAN;
    }
    if exponent >= EXPONENT_BIAS + FRACTION_BITS || magnitude == 0 {
        return bits;
    }
    if exponent < EXPONENT_BIAS {
        let next = match opcode {
            0x8d => sign == 0,
            0x8e => sign != 0,
            0x8f => false,
            0x90 => magnitude > 0x3f00_0000, // A tie at one half rounds to zero.
            _ => unreachable!("decoded f32 rounding instruction"),
        };
        return sign | (u32::from(next) * 0x3f80_0000);
    }

    let unit = 1 << (EXPONENT_BIAS + FRACTION_BITS - exponent);
    let fraction = magnitude & (unit - 1);
    if fraction == 0 {
        return bits;
    }
    let retained = magnitude - fraction;
    let next = match opcode {
        0x8d => sign == 0,
        0x8e => sign != 0,
        0x8f => false,
        0x90 => fraction > unit / 2 || fraction == unit / 2 && retained & unit != 0,
        _ => unreachable!("decoded f32 rounding instruction"),
    };
    sign | (retained + u32::from(next) * unit)
}

fn square_root(bits: u32) -> u32 {
    let magnitude = bits & !SIGN;
    if magnitude == 0 {
        return bits;
    }
    if bits & SIGN != 0 || is_nan(bits) {
        return CANONICAL_NAN;
    }
    if bits == INFINITY {
        return bits;
    }

    let fraction = bits & (IMPLICIT_BIT - 1);
    let exponent_field = bits >> FRACTION_BITS;
    let (mut significand, mut exponent) = if exponent_field == 0 {
        let shift = FRACTION_BITS - fraction.ilog2();
        (fraction << shift, 1 - EXPONENT_BIAS as i32 - shift as i32)
    } else {
        (
            IMPLICIT_BIT | fraction,
            exponent_field as i32 - EXPONENT_BIAS as i32,
        )
    };
    if exponent & 1 != 0 {
        significand <<= 1;
        exponent -= 1;
    }

    let scaled = u64::from(significand) << FRACTION_BITS;
    let root = scaled.isqrt();
    // At the midpoint the square is root² + root + 1/4, so the integer
    // radicand rounds up exactly when its remainder exceeds root.
    let rounded = root + u64::from(scaled - root * root > root);
    (((exponent / 2 + EXPONENT_BIAS as i32 - 1) as u32) << FRACTION_BITS) + rounded as u32
}

pub(super) fn binary(opcode: u8, left: u32, right: u32) -> i32 {
    let bits = match opcode {
        0x5b => u32::from(compare(left, right) == Some(Equal)),
        0x5c => u32::from(compare(left, right) != Some(Equal)),
        0x5d => u32::from(compare(left, right) == Some(Less)),
        0x5e => u32::from(compare(left, right) == Some(Greater)),
        0x5f => u32::from(matches!(compare(left, right), Some(Less | Equal))),
        0x60 => u32::from(matches!(compare(left, right), Some(Greater | Equal))),
        0x92..=0x95 => {
            let result = arithmetic(u32::from(opcode - 0x92), left, right);
            if is_nan(result) {
                CANONICAL_NAN
            } else {
                result
            }
        }
        0x96 | 0x97 if is_nan(left) || is_nan(right) => CANONICAL_NAN,
        0x96 if ordered_bits(left) > ordered_bits(right) => right,
        0x97 if ordered_bits(left) < ordered_bits(right) => right,
        0x96 | 0x97 => left,
        0x98 => (left & !SIGN) | (right & SIGN),
        _ => unreachable!("decoded f32 binary instruction"),
    };
    bits as i32
}

pub(super) fn from_integer(value: i64, signed: bool) -> i64 {
    let negative = signed && value < 0;
    let magnitude = if negative {
        value.unsigned_abs()
    } else {
        value as u64
    };
    if magnitude == 0 {
        return 0;
    }
    let exponent = magnitude.ilog2();
    let significand = if exponent > FRACTION_BITS {
        let shift = exponent - FRACTION_BITS;
        let kept = magnitude >> shift;
        let discarded = magnitude & ((1 << shift) - 1);
        let halfway = 1 << (shift - 1);
        let round_up = discarded > halfway || discarded == halfway && kept & 1 != 0;
        (kept + u64::from(round_up)) as u32
    } else {
        (magnitude as u32) << (FRACTION_BITS - exponent)
    };
    // Include the leading bit in the addition so rounding can carry into the exponent.
    let bits = (((EXPONENT_BIAS - 1 + exponent) << FRACTION_BITS) + significand)
        | if negative { SIGN } else { 0 };
    i64::from(bits as i32)
}

fn truncated_magnitude(bits: u32) -> Option<u64> {
    let exponent = (bits & !SIGN) >> FRACTION_BITS;
    if exponent < EXPONENT_BIAS {
        return Some(0);
    }
    let exponent = exponent - EXPONENT_BIAS;
    if exponent >= 64 {
        return None;
    }
    let significand = u64::from(IMPLICIT_BIT | (bits & (IMPLICIT_BIT - 1)));
    Some(if exponent >= FRACTION_BITS {
        significand << (exponent - FRACTION_BITS)
    } else {
        significand >> (FRACTION_BITS - exponent)
    })
}

pub(super) fn to_integer(
    bits: u32,
    width: u32,
    signed: bool,
    saturating: bool,
) -> Result<i64, Error> {
    if is_nan(bits) {
        return if saturating { Ok(0) } else { Err(Error::Trap) };
    }
    let negative = bits & SIGN != 0;
    let maximum = if signed {
        (1_u64 << (width - 1)) - u64::from(!negative)
    } else if negative {
        0
    } else {
        u64::MAX >> (64 - width)
    };
    let magnitude = match truncated_magnitude(bits) {
        Some(magnitude) if magnitude <= maximum => magnitude,
        _ if saturating => maximum,
        _ => return Err(Error::Trap),
    };
    let value = if negative {
        magnitude.wrapping_neg()
    } else {
        magnitude
    };
    Ok(if width == 32 {
        i64::from(value as i32)
    } else {
        value as i64
    })
}

#[cfg(all(target_arch = "x86_64", any(target_os = "linux", target_os = "none")))]
unsafe extern "sysv64" {
    fn clavenar_wasm_f32_arithmetic(operation: u32, left: u32, right: u32) -> u32;
}

#[cfg(target_arch = "riscv64")]
unsafe extern "C" {
    fn clavenar_wasm_f32_arithmetic(operation: u32, left: u32, right: u32) -> u32;
}

#[cfg(any(
    target_arch = "riscv64",
    all(target_arch = "x86_64", any(target_os = "linux", target_os = "none"))
))]
fn arithmetic(operation: u32, left: u32, right: u32) -> u32 {
    // SAFETY: The dispatcher supplies one of the four operations. Native
    // SDK workers confirm that the caller has the required registers.
    unsafe { clavenar_wasm_f32_arithmetic(operation, left, right) }
}

#[cfg(not(any(
    target_arch = "riscv64",
    all(target_arch = "x86_64", any(target_os = "linux", target_os = "none"))
)))]
fn arithmetic(operation: u32, left: u32, right: u32) -> u32 {
    let left = f32::from_bits(left);
    let right = f32::from_bits(right);
    let result = match operation {
        0 => left + right,
        1 => left - right,
        2 => left * right,
        3 => left / right,
        _ => unreachable!("decoded f32 arithmetic operation"),
    };
    result.to_bits()
}

// Set round-to-nearest and enable subnormals for the instruction, then
// restore the caller's control word and accrued exception flags.
#[cfg(all(target_arch = "x86_64", any(target_os = "linux", target_os = "none")))]
core::arch::global_asm!(
    r#"
    .pushsection .text.clavenar_wasm_f32_arithmetic, "ax", @progbits
    .global clavenar_wasm_f32_arithmetic
    .hidden clavenar_wasm_f32_arithmetic
    .type clavenar_wasm_f32_arithmetic, @function
clavenar_wasm_f32_arithmetic:
    sub rsp, 16
    stmxcsr [rsp]
    mov dword ptr [rsp + 4], 0x1f80
    ldmxcsr [rsp + 4]
    movd xmm0, esi
    movd xmm1, edx
    test edi, edi
    jz 2f
    cmp edi, 1
    je 3f
    cmp edi, 2
    je 4f
    divss xmm0, xmm1
    jmp 5f
2:
    addss xmm0, xmm1
    jmp 5f
3:
    subss xmm0, xmm1
    jmp 5f
4:
    mulss xmm0, xmm1
5:
    movd eax, xmm0
    ldmxcsr [rsp]
    add rsp, 16
    ret
    .size clavenar_wasm_f32_arithmetic, . - clavenar_wasm_f32_arithmetic
    .popsection
"#
);

// The static rounding operand gives the same IEEE rounding mode even when
// the caller changed frm. Restore the caller's flags at the end.
#[cfg(target_arch = "riscv64")]
core::arch::global_asm!(
    r#"
    .pushsection .text.clavenar_wasm_f32_arithmetic, "ax", @progbits
    .global clavenar_wasm_f32_arithmetic
    .hidden clavenar_wasm_f32_arithmetic
    .type clavenar_wasm_f32_arithmetic, @function
clavenar_wasm_f32_arithmetic:
    frcsr t0
    fmv.w.x ft0, a1
    fmv.w.x ft1, a2
    beqz a0, 2f
    li t1, 1
    beq a0, t1, 3f
    li t1, 2
    beq a0, t1, 4f
    fdiv.s ft0, ft0, ft1, rne
    j 5f
2:
    fadd.s ft0, ft0, ft1, rne
    j 5f
3:
    fsub.s ft0, ft0, ft1, rne
    j 5f
4:
    fmul.s ft0, ft0, ft1, rne
5:
    fmv.x.w a0, ft0
    fscsr t0
    ret
    .size clavenar_wasm_f32_arithmetic, . - clavenar_wasm_f32_arithmetic
    .popsection
"#
);
