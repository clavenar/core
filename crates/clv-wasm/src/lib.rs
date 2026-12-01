//! A bounded interpreter for import-free WebAssembly integer functions.
//!
//! The profile accepts a single exported `run` function of type
//! `() -> i32` with constants and basic integer arithmetic. Binary encodings follow the
//! [WebAssembly specification](https://webassembly.github.io/spec/core/binary/modules.html).

#![no_std]

pub const MAX_MODULE_BYTES: usize = 256;
const MAX_INSTRUCTIONS: usize = 64;
const MAX_OPERANDS: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    ModuleTooLarge,
    InvalidModule,
    UnsupportedModule,
    LimitExceeded,
}

/// Evaluates the validated module's `run` export.
pub fn eval_i32(bytes: &[u8]) -> Result<i32, Error> {
    if bytes.len() > MAX_MODULE_BYTES {
        return Err(Error::ModuleTooLarge);
    }
    let mut module = Reader(
        bytes
            .strip_prefix(b"\0asm\x01\0\0\0")
            .ok_or(Error::InvalidModule)?,
    );

    let mut types = module.section(1)?;
    if types.leb32(false)? != 1
        || types.byte()? != 0x60
        || types.leb32(false)? != 0
        || types.leb32(false)? != 1
        || types.byte()? != 0x7f
    {
        return Err(Error::UnsupportedModule);
    }
    types.finish()?;

    let mut functions = module.section(3)?;
    if functions.leb32(false)? != 1 || functions.leb32(false)? != 0 {
        return Err(Error::UnsupportedModule);
    }
    functions.finish()?;

    let mut exports = module.section(7)?;
    if exports.leb32(false)? != 1
        || exports.vector()? != b"run"
        || exports.byte()? != 0
        || exports.leb32(false)? != 0
    {
        return Err(Error::UnsupportedModule);
    }
    exports.finish()?;

    let mut code = module.section(10)?;
    if code.leb32(false)? != 1 || module.next_section()?.is_some() {
        return Err(Error::UnsupportedModule);
    }
    let mut body = Reader(code.vector()?);
    code.finish()?;
    if body.leb32(false)? != 0 {
        return Err(Error::UnsupportedModule);
    }
    eval_body(body)
}

fn eval_body(mut body: Reader<'_>) -> Result<i32, Error> {
    let mut operands = [0i32; MAX_OPERANDS];
    let mut depth = 0usize;
    for executed in 0..=MAX_INSTRUCTIONS {
        let opcode = body.byte()?;
        if opcode == 0x0b {
            body.finish()?;
            return (depth == 1)
                .then_some(operands[0])
                .ok_or(Error::InvalidModule);
        }
        if executed == MAX_INSTRUCTIONS {
            return Err(Error::LimitExceeded);
        }
        match opcode {
            0x01 => {} // nop
            0x1a => {
                depth = depth.checked_sub(1).ok_or(Error::InvalidModule)?;
            }
            0x1b | 0x1c => {
                if opcode == 0x1c && (body.leb32(false)? != 1 || body.byte()? != 0x7f) {
                    return Err(Error::UnsupportedModule);
                }
                let first = depth.checked_sub(3).ok_or(Error::InvalidModule)?;
                if operands[first + 2] == 0 {
                    operands[first] = operands[first + 1];
                }
                depth -= 2;
            }
            0x41 => {
                let next = operands.get_mut(depth).ok_or(Error::LimitExceeded)?;
                *next = body.leb32(true)? as i32;
                depth += 1;
            }
            0x45 | 0x67..=0x69 => {
                let top = depth.checked_sub(1).ok_or(Error::InvalidModule)?;
                let value = operands[top];
                operands[top] = match opcode {
                    0x45 => i32::from(value == 0),
                    0x67 => value.leading_zeros() as i32,
                    0x68 => value.trailing_zeros() as i32,
                    0x69 => value.count_ones() as i32,
                    _ => unreachable!("matched above"),
                };
            }
            0x46..=0x4f | 0x6a..=0x6c | 0x71..=0x78 => {
                let left = depth.checked_sub(2).ok_or(Error::InvalidModule)?;
                let (lhs, rhs) = (operands[left], operands[left + 1]);
                operands[left] = match opcode {
                    0x46 => i32::from(lhs == rhs),
                    0x47 => i32::from(lhs != rhs),
                    0x48 => i32::from(lhs < rhs),
                    0x49 => i32::from((lhs as u32) < (rhs as u32)),
                    0x4a => i32::from(lhs > rhs),
                    0x4b => i32::from((lhs as u32) > (rhs as u32)),
                    0x4c => i32::from(lhs <= rhs),
                    0x4d => i32::from((lhs as u32) <= (rhs as u32)),
                    0x4e => i32::from(lhs >= rhs),
                    0x4f => i32::from((lhs as u32) >= (rhs as u32)),
                    0x6a => lhs.wrapping_add(rhs),
                    0x6b => lhs.wrapping_sub(rhs),
                    0x6c => lhs.wrapping_mul(rhs),
                    0x71 => lhs & rhs,
                    0x72 => lhs | rhs,
                    0x73 => lhs ^ rhs,
                    0x74 => lhs.wrapping_shl(rhs as u32),
                    0x75 => lhs.wrapping_shr(rhs as u32),
                    0x76 => (lhs as u32).wrapping_shr(rhs as u32) as i32,
                    0x77 => lhs.rotate_left(rhs as u32),
                    0x78 => lhs.rotate_right(rhs as u32),
                    _ => unreachable!("matched above"),
                };
                depth -= 1;
            }
            _ => return Err(Error::UnsupportedModule),
        }
    }
    Err(Error::LimitExceeded)
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], Error> {
        let (bytes, remaining) = self
            .0
            .split_at_checked(length)
            .ok_or(Error::InvalidModule)?;
        self.0 = remaining;
        Ok(bytes)
    }

    fn byte(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }

    fn leb32(&mut self, signed: bool) -> Result<u32, Error> {
        let mut value = 0;
        for shift in [0, 7, 14, 21, 28] {
            let byte = self.byte()?;
            let bits = byte & 0x7f;
            let done = byte & 0x80 == 0;
            if shift == 28 {
                let fits = if signed {
                    bits <= 7 || bits >= 0x78
                } else {
                    bits <= 15
                };
                if !done || !fits {
                    return Err(Error::InvalidModule);
                }
            }
            value |= u32::from(bits) << shift;
            if done {
                if signed && bits & 0x40 != 0 && shift < 28 {
                    value |= u32::MAX << (shift + 7);
                }
                return Ok(value);
            }
        }
        Err(Error::InvalidModule)
    }

    fn vector(&mut self) -> Result<&'a [u8], Error> {
        let length = self.leb32(false)? as usize;
        self.take(length)
    }

    fn finish(&self) -> Result<(), Error> {
        self.0.is_empty().then_some(()).ok_or(Error::InvalidModule)
    }

    fn next_section(&mut self) -> Result<Option<(u8, Self)>, Error> {
        while !self.0.is_empty() {
            let id = self.byte()?;
            let mut section = Self(self.vector()?);
            if id != 0 {
                return Ok(Some((id, section)));
            }
            core::str::from_utf8(section.vector()?).map_err(|_| Error::InvalidModule)?;
        }
        Ok(None)
    }

    fn section(&mut self, expected: u8) -> Result<Self, Error> {
        let (id, section) = self.next_section()?.ok_or(Error::InvalidModule)?;
        if id != expected {
            return Err(Error::UnsupportedModule);
        }
        Ok(section)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::vec::Vec;

    const MODULE_HEADER: &[u8] =
        b"\0asm\x01\0\0\0\x01\x05\x01\x60\0\x01\x7f\x03\x02\x01\0\x07\x07\x01\x03run\0\0";

    fn module(instructions: &[u8]) -> Vec<u8> {
        let mut bytes = MODULE_HEADER.to_vec();
        let body = 1 + instructions.len();
        bytes.extend([10, (body + 2) as u8, 1, body as u8, 0]);
        bytes.extend(instructions);
        bytes
    }

    #[test]
    fn evaluates_signed_constants() {
        assert_eq!(eval_i32(&module(&[0x41, 42, 0x0b])), Ok(42));
        assert_eq!(eval_i32(&module(&[0x41, 0xff, 0x7f, 0x0b])), Ok(-1));
        assert_eq!(
            eval_i32(&module(&[0x41, 0xff, 0xff, 0xff, 0xff, 7, 0x0b])),
            Ok(i32::MAX)
        );
        assert_eq!(
            eval_i32(&module(&[0x41, 0x80, 0x80, 0x80, 0x80, 0x78, 0x0b])),
            Ok(i32::MIN)
        );
    }

    #[test]
    fn validates_lengths_and_integer_encodings() {
        let complete = module(&[0x41, 42, 0x0b]);
        for end in 0..complete.len() {
            assert!(eval_i32(&complete[..end]).is_err());
        }
        for invalid in [0x08, 0x77, 0x80] {
            let bytes = module(&[0x41, 0xff, 0xff, 0xff, 0xff, invalid, 0x0b]);
            assert_eq!(eval_i32(&bytes), Err(Error::InvalidModule));
        }
        assert_eq!(
            eval_i32(&[0; MAX_MODULE_BYTES + 1]),
            Err(Error::ModuleTooLarge)
        );
    }

    #[test]
    fn rejects_imports_and_unsupported_instructions() {
        let mut imports = module(&[0x41, 42, 0x0b]);
        imports.splice(15..15, [2, 7, 1, 1, b'm', 1, b'f', 0, 0]);
        assert_eq!(eval_i32(&imports), Err(Error::UnsupportedModule));
        assert_eq!(
            eval_i32(&module(&[0x10, 0, 0x0b])),
            Err(Error::UnsupportedModule)
        );
    }

    #[test]
    fn accepts_custom_sections_and_checks_their_framing() {
        let mut bytes = module(&[0x41, 42, 0x0b]);
        bytes.splice(8..8, [0, 3, 1, b'n', 0x80]);
        assert_eq!(eval_i32(&bytes), Ok(42));
        bytes.extend([0, 1, 0x80]);
        assert_eq!(eval_i32(&bytes), Err(Error::InvalidModule));
    }

    #[test]
    fn evaluates_wrapping_integer_arithmetic() {
        let bytes = module(&[0x41, 40, 0x41, 2, 0x6a, 0x41, 3, 0x6b, 0x41, 2, 0x6c, 0x0b]);
        assert_eq!(eval_i32(&bytes), Ok(78));
        let bytes = module(&[0x41, 0xff, 0xff, 0xff, 0xff, 7, 0x41, 1, 0x6a, 0x0b]);
        assert_eq!(eval_i32(&bytes), Ok(i32::MIN));
    }

    #[test]
    fn distinguishes_signed_and_unsigned_comparisons() {
        for (opcode, expected) in (0x46..=0x4f).zip([0, 1, 1, 0, 0, 1, 1, 0, 0, 1]) {
            let bytes = module(&[0x41, 0x7f, 0x41, 0, opcode, 0x0b]);
            assert_eq!(eval_i32(&bytes), Ok(expected), "opcode {opcode:#x}");
        }
        assert_eq!(eval_i32(&module(&[0x41, 0, 0x45, 0x0b])), Ok(1));
        assert_eq!(eval_i32(&module(&[0x41, 0x7f, 0x45, 0x0b])), Ok(0));
        assert_eq!(eval_i32(&module(&[0x45, 0x0b])), Err(Error::InvalidModule));
    }

    #[test]
    fn evaluates_bitwise_operations_with_masked_shift_counts() {
        for (opcode, lhs, rhs, expected) in [
            (0x71, 10, 12, 8),
            (0x72, 10, 12, 14),
            (0x73, 10, 12, 6),
            (0x74, 1, 33, 2),
            (0x75, 0x7f, 33, -1),
            (0x76, 0x7f, 33, i32::MAX),
            (0x77, 1, 33, 2),
            (0x78, 1, 33, i32::MIN),
        ] {
            let bytes = module(&[0x41, lhs, 0x41, rhs, opcode, 0x0b]);
            assert_eq!(eval_i32(&bytes), Ok(expected), "opcode {opcode:#x}");
        }
        assert_eq!(eval_i32(&module(&[0x41, 0, 0x67, 0x0b])), Ok(32));
        assert_eq!(eval_i32(&module(&[0x41, 8, 0x68, 0x0b])), Ok(3));
        assert_eq!(eval_i32(&module(&[0x41, 0x7f, 0x69, 0x0b])), Ok(32));
    }

    #[test]
    fn selects_and_drops_integer_operands() {
        let instructions = [0x41, 28, 0x41, 10, 0x41, 0, 0x1b, 0x0b];
        assert_eq!(eval_i32(&module(&instructions)), Ok(10));
        let typed = [0x41, 28, 0x41, 10, 0x41, 0x7f, 0x1c, 1, 0x7f, 0x0b];
        assert_eq!(eval_i32(&module(&typed)), Ok(28));
        let dropped = [0x41, 28, 0x41, 10, 0x1a, 0x0b];
        assert_eq!(eval_i32(&module(&dropped)), Ok(28));
        assert_eq!(eval_i32(&module(&[0x1a, 0x0b])), Err(Error::InvalidModule));
        assert_eq!(eval_i32(&module(&[0x1b, 0x0b])), Err(Error::InvalidModule));
        assert_eq!(
            eval_i32(&module(&[0x1c, 1, 0x7e, 0x0b])),
            Err(Error::UnsupportedModule)
        );
    }

    #[test]
    fn bounds_stack_and_instruction_count() {
        for invalid in [&[0x6a, 0x0b][..], &[0x41, 1, 0x41, 2, 0x0b]] {
            assert_eq!(eval_i32(&module(invalid)), Err(Error::InvalidModule));
        }
        let mut overflow = [0x41, 0].repeat(MAX_OPERANDS + 1);
        overflow.push(0x0b);
        assert_eq!(eval_i32(&module(&overflow)), Err(Error::LimitExceeded));

        let mut instructions = std::vec![0x01; MAX_INSTRUCTIONS - 1];
        instructions.extend([0x41, 42, 0x0b]);
        assert_eq!(eval_i32(&module(&instructions)), Ok(42));
        instructions.insert(0, 0x01);
        assert_eq!(eval_i32(&module(&instructions)), Err(Error::LimitExceeded));
    }
}
