use crate::Error;
use core::cmp::Ordering::{self, Equal, Greater, Less};

const SIGN: u32 = 1 << 31;
const INFINITY: u32 = 0x7f80_0000;
const CANONICAL_NAN: u32 = 0x7fc0_0000;
const FRACTION_BITS: u32 = 23;
const EXPONENT_BIAS: u32 = 127;

#[derive(Clone, Copy)]
struct Format {
    sign: u64,
    infinity: u64,
    canonical_nan: u64,
    fraction_bits: u32,
    exponent_bias: u32,
    first_arithmetic: u8,
    arithmetic_offset: u32,
}

impl Format {
    const SINGLE: Self = Self {
        sign: SIGN as u64,
        infinity: INFINITY as u64,
        canonical_nan: CANONICAL_NAN as u64,
        fraction_bits: FRACTION_BITS,
        exponent_bias: EXPONENT_BIAS,
        first_arithmetic: 0x92,
        arithmetic_offset: 0,
    };

    const DOUBLE: Self = Self {
        sign: 1 << 63,
        infinity: 0x7ff0_0000_0000_0000,
        canonical_nan: 0x7ff8_0000_0000_0000,
        fraction_bits: 52,
        exponent_bias: 1023,
        first_arithmetic: 0xa0,
        arithmetic_offset: 4,
    };

    fn for_width(double: bool) -> Self {
        if double { Self::DOUBLE } else { Self::SINGLE }
    }

    fn mask(self) -> u64 {
        self.sign | (self.sign - 1)
    }

    fn is_nan(self, bits: u64) -> bool {
        bits & !self.sign > self.infinity
    }

    fn canonicalize(self, bits: u64) -> u64 {
        if self.is_nan(bits) {
            self.canonical_nan
        } else {
            bits
        }
    }

    fn ordered_bits(self, bits: u64) -> u64 {
        if bits & self.sign == 0 {
            bits | self.sign
        } else {
            bits ^ self.mask()
        }
    }

    fn compare(self, left: u64, right: u64) -> Option<Ordering> {
        if self.is_nan(left) || self.is_nan(right) {
            None
        } else if (left | right) & !self.sign == 0 {
            Some(Equal)
        } else {
            Some(self.ordered_bits(left).cmp(&self.ordered_bits(right)))
        }
    }

    fn operand(self, bits: u64) -> i64 {
        if self.sign == u64::from(SIGN) {
            i64::from(bits as i32)
        } else {
            bits as i64
        }
    }

    fn normalized_parts(self, magnitude: u64) -> (u64, i32) {
        let implicit_bit = 1 << self.fraction_bits;
        let fraction = magnitude & (implicit_bit - 1);
        let exponent_field = magnitude >> self.fraction_bits;
        let bias = self.exponent_bias as i32;
        if exponent_field == 0 {
            let shift = self.fraction_bits - fraction.ilog2();
            (fraction << shift, 1 - bias - shift as i32)
        } else {
            (implicit_bit | fraction, exponent_field as i32 - bias)
        }
    }
}

pub(super) fn f32_result(bits: u32) -> i32 {
    Format::SINGLE.canonicalize(u64::from(bits)) as i32
}

pub(super) fn unary(opcode: u8, operand: i64) -> i64 {
    let double = opcode >= 0x9b;
    let format = Format::for_width(double);
    let operation = opcode - if double { 0x9b } else { 0x8d };
    let bits = operand as u64 & format.mask();
    let result = if operation == 4 {
        square_root(format, bits)
    } else {
        round_to_integer(format, operation, bits)
    };
    format.operand(result)
}

fn round_to_integer(format: Format, operation: u8, bits: u64) -> u64 {
    let sign = bits & format.sign;
    let magnitude = bits & !format.sign;
    let exponent = (magnitude >> format.fraction_bits) as u32;
    if format.is_nan(bits) {
        return format.canonical_nan;
    }
    if exponent >= format.exponent_bias + format.fraction_bits || magnitude == 0 {
        return bits;
    }
    if exponent < format.exponent_bias {
        let one = u64::from(format.exponent_bias) << format.fraction_bits;
        let halfway = one - (1 << format.fraction_bits);
        let next = match operation {
            0 => sign == 0,
            1 => sign != 0,
            2 => false,
            3 => magnitude > halfway, // A tie at one half rounds to zero.
            _ => unreachable!("decoded floating-point rounding instruction"),
        };
        return sign | (u64::from(next) * one);
    }

    let unit = 1 << (format.exponent_bias + format.fraction_bits - exponent);
    let fraction = magnitude & (unit - 1);
    if fraction == 0 {
        return bits;
    }
    let retained = magnitude - fraction;
    let next = match operation {
        0 => sign == 0,
        1 => sign != 0,
        2 => false,
        3 => fraction > unit / 2 || fraction == unit / 2 && retained & unit != 0,
        _ => unreachable!("decoded floating-point rounding instruction"),
    };
    sign | (retained + u64::from(next) * unit)
}

fn square_root(format: Format, bits: u64) -> u64 {
    let magnitude = bits & !format.sign;
    if magnitude == 0 {
        return bits;
    }
    if bits & format.sign != 0 || format.is_nan(bits) {
        return format.canonical_nan;
    }
    if bits == format.infinity {
        return bits;
    }

    let bias = format.exponent_bias as i32;
    let (mut significand, mut exponent) = format.normalized_parts(magnitude);
    if exponent & 1 != 0 {
        significand <<= 1;
        exponent -= 1;
    }

    let scaled = u128::from(significand) << format.fraction_bits;
    let root = scaled.isqrt();
    // At the midpoint the square is root² + root + 1/4, so the integer
    // radicand rounds up exactly when its remainder exceeds root.
    let rounded = root + u128::from(scaled - root * root > root);
    (((exponent / 2 + bias - 1) as u64) << format.fraction_bits) + rounded as u64
}

pub(super) fn promote(operand: i64) -> i64 {
    let single = Format::SINGLE;
    let double = Format::DOUBLE;
    let bits = operand as u32 as u64;
    let sign = (bits & single.sign) << 32;
    let magnitude = bits & !single.sign;
    let value = match magnitude {
        0 => sign,
        n if n == single.infinity => sign | double.infinity,
        n if n > single.infinity => double.canonical_nan,
        _ => {
            let (significand, exponent) = single.normalized_parts(magnitude);
            let bias = (exponent + double.exponent_bias as i32 - 1) as u64;
            let significand = significand << (double.fraction_bits - single.fraction_bits);
            sign | ((bias << double.fraction_bits) + significand)
        }
    };
    double.operand(value)
}

pub(super) fn demote(operand: i64) -> i64 {
    let single = Format::SINGLE;
    let double = Format::DOUBLE;
    let bits = operand as u64;
    let sign = (bits & double.sign) >> 32;
    let magnitude = bits & !double.sign;
    let value = match magnitude {
        0 => sign,
        n if n == double.infinity => sign | single.infinity,
        n if n > double.infinity => single.canonical_nan,
        _ => {
            let (significand, exponent) = double.normalized_parts(magnitude);
            let minimum_exponent = 1 - single.exponent_bias as i32;
            let subnormal_shift = (minimum_exponent - exponent).max(0) as u32;
            let shift = double.fraction_bits - single.fraction_bits + subnormal_shift;
            if exponent > single.exponent_bias as i32 {
                sign | single.infinity
            } else if shift >= u64::BITS {
                sign
            } else {
                let bias = (exponent - minimum_exponent).max(0) as u64;
                let significand = round_shifted(significand, shift);
                sign | ((bias << single.fraction_bits) + significand)
            }
        }
    };
    single.operand(value)
}

fn round_shifted(value: u64, shift: u32) -> u64 {
    let kept = value >> shift;
    let discarded = value & ((1 << shift) - 1);
    let halfway = 1 << (shift - 1);
    let round_up = discarded > halfway || discarded == halfway && kept & 1 != 0;
    kept + u64::from(round_up)
}

pub(super) fn binary(opcode: u8, left: i64, right: i64) -> i64 {
    let format = Format::for_width(matches!(opcode, 0x61..=0x66 | 0xa0..=0xa6));
    let left = left as u64 & format.mask();
    let right = right as u64 & format.mask();
    let bits = match opcode {
        0x5b | 0x61 => u64::from(format.compare(left, right) == Some(Equal)),
        0x5c | 0x62 => u64::from(format.compare(left, right) != Some(Equal)),
        0x5d | 0x63 => u64::from(format.compare(left, right) == Some(Less)),
        0x5e | 0x64 => u64::from(format.compare(left, right) == Some(Greater)),
        0x5f | 0x65 => u64::from(matches!(format.compare(left, right), Some(Less | Equal))),
        0x60 | 0x66 => u64::from(matches!(format.compare(left, right), Some(Greater | Equal))),
        0x92..=0x95 | 0xa0..=0xa3 => {
            let operation = u32::from(opcode - format.first_arithmetic) + format.arithmetic_offset;
            let result = arithmetic(operation, left, right) & format.mask();
            format.canonicalize(result)
        }
        0x96 | 0x97 | 0xa4 | 0xa5 if format.is_nan(left) || format.is_nan(right) => {
            format.canonical_nan
        }
        0x96 | 0xa4 if format.ordered_bits(left) > format.ordered_bits(right) => right,
        0x97 | 0xa5 if format.ordered_bits(left) < format.ordered_bits(right) => right,
        0x96 | 0x97 | 0xa4 | 0xa5 => left,
        0x98 | 0xa6 => (left & !format.sign) | (right & format.sign),
        _ => unreachable!("decoded floating-point binary instruction"),
    };
    format.operand(bits)
}

pub(super) fn from_integer(value: i64, signed: bool, double: bool) -> i64 {
    let format = Format::for_width(double);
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
    let significand = if exponent > format.fraction_bits {
        round_shifted(magnitude, exponent - format.fraction_bits)
    } else {
        magnitude << (format.fraction_bits - exponent)
    };
    // Include the leading bit in the addition so rounding can carry into the exponent.
    let bias = u64::from(format.exponent_bias - 1 + exponent);
    let bits =
        ((bias << format.fraction_bits) + significand) | if negative { format.sign } else { 0 };
    format.operand(bits)
}

fn truncated_magnitude(format: Format, bits: u64) -> Option<u64> {
    let exponent = ((bits & !format.sign) >> format.fraction_bits) as u32;
    if exponent < format.exponent_bias {
        return Some(0);
    }
    let exponent = exponent - format.exponent_bias;
    if exponent >= 64 {
        return None;
    }
    let implicit_bit = 1 << format.fraction_bits;
    let significand = implicit_bit | (bits & (implicit_bit - 1));
    Some(if exponent >= format.fraction_bits {
        significand << (exponent - format.fraction_bits)
    } else {
        significand >> (format.fraction_bits - exponent)
    })
}

pub(super) fn to_integer(
    operand: i64,
    width: u32,
    signed: bool,
    saturating: bool,
    double: bool,
) -> Result<i64, Error> {
    let format = Format::for_width(double);
    let bits = operand as u64 & format.mask();
    if format.is_nan(bits) {
        return if saturating { Ok(0) } else { Err(Error::Trap) };
    }
    let negative = bits & format.sign != 0;
    let maximum = if signed {
        (1_u64 << (width - 1)) - u64::from(!negative)
    } else if negative {
        0
    } else {
        u64::MAX >> (64 - width)
    };
    let magnitude = match truncated_magnitude(format, bits) {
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
    fn clavenar_wasm_float_arithmetic(operation: u32, left: u64, right: u64) -> u64;
}

#[cfg(target_arch = "riscv64")]
unsafe extern "C" {
    fn clavenar_wasm_float_arithmetic(operation: u32, left: u64, right: u64) -> u64;
}

#[cfg(any(
    target_arch = "riscv64",
    all(target_arch = "x86_64", any(target_os = "linux", target_os = "none"))
))]
fn arithmetic(operation: u32, left: u64, right: u64) -> u64 {
    // SAFETY: The dispatcher supplies an operation in 0..=7. Native workers
    // confirm that the caller has the required registers.
    unsafe { clavenar_wasm_float_arithmetic(operation, left, right) }
}

#[cfg(not(any(
    target_arch = "riscv64",
    all(target_arch = "x86_64", any(target_os = "linux", target_os = "none"))
)))]
fn arithmetic(operation: u32, left: u64, right: u64) -> u64 {
    if operation < 4 {
        let left = f32::from_bits(left as u32);
        let right = f32::from_bits(right as u32);
        let result = match operation {
            0 => left + right,
            1 => left - right,
            2 => left * right,
            3 => left / right,
            _ => unreachable!(),
        };
        u64::from(result.to_bits())
    } else {
        let left = f64::from_bits(left);
        let right = f64::from_bits(right);
        let result = match operation {
            4 => left + right,
            5 => left - right,
            6 => left * right,
            7 => left / right,
            _ => unreachable!(),
        };
        result.to_bits()
    }
}

// Set round-to-nearest and enable subnormals for the instruction, then
// restore the caller's control word and accrued exception flags.
#[cfg(all(target_arch = "x86_64", any(target_os = "linux", target_os = "none")))]
core::arch::global_asm!(
    r#"
    .pushsection .text.clavenar_wasm_float_arithmetic, "ax", @progbits
    .global clavenar_wasm_float_arithmetic
    .hidden clavenar_wasm_float_arithmetic
    .type clavenar_wasm_float_arithmetic, @function
clavenar_wasm_float_arithmetic:
    sub rsp, 16
    stmxcsr [rsp]
    mov dword ptr [rsp + 4], 0x1f80
    ldmxcsr [rsp + 4]
    movq xmm0, rsi
    movq xmm1, rdx
    cmp edi, 4
    jae 6f
    test edi, edi
    jz 2f
    cmp edi, 1
    je 3f
    cmp edi, 2
    je 4f
    divss xmm0, xmm1
    jmp 9f
2:
    addss xmm0, xmm1
    jmp 9f
3:
    subss xmm0, xmm1
    jmp 9f
4:
    mulss xmm0, xmm1
    jmp 9f
6:
    je 7f
    cmp edi, 5
    je 8f
    cmp edi, 6
    je 5f
    divsd xmm0, xmm1
    jmp 9f
5:
    mulsd xmm0, xmm1
    jmp 9f
7:
    addsd xmm0, xmm1
    jmp 9f
8:
    subsd xmm0, xmm1
9:
    movq rax, xmm0
    ldmxcsr [rsp]
    add rsp, 16
    ret
    .size clavenar_wasm_float_arithmetic, . - clavenar_wasm_float_arithmetic
    .popsection
"#
);

// The static rounding operand gives the same IEEE rounding mode even when
// the caller changed frm. Restore the caller's flags at the end.
#[cfg(target_arch = "riscv64")]
core::arch::global_asm!(
    r#"
    .pushsection .text.clavenar_wasm_float_arithmetic, "ax", @progbits
    .global clavenar_wasm_float_arithmetic
    .hidden clavenar_wasm_float_arithmetic
    .type clavenar_wasm_float_arithmetic, @function
clavenar_wasm_float_arithmetic:
    frcsr t0
    andi t1, a0, 4
    bnez t1, 6f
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
    j 9f
6:
    fmv.d.x ft0, a1
    fmv.d.x ft1, a2
    li t1, 4
    beq a0, t1, 7f
    li t1, 5
    beq a0, t1, 8f
    li t1, 6
    beq a0, t1, 1f
    fdiv.d ft0, ft0, ft1, rne
    j 2f
1:
    fmul.d ft0, ft0, ft1, rne
    j 2f
7:
    fadd.d ft0, ft0, ft1, rne
    j 2f
8:
    fsub.d ft0, ft0, ft1, rne
2:
    fmv.x.d a0, ft0
9:
    fscsr t0
    ret
    .size clavenar_wasm_float_arithmetic, . - clavenar_wasm_float_arithmetic
    .popsection
"#
);
