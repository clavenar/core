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
