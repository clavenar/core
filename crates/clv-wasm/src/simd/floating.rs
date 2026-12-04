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
        let bits = u32::from(self.width) * 8;
        let mask = (1_i128 << bits) - 1;
        let sign = (1_u64 << (bits - 1)) as i64;
        let binary = self.operation.binary();
        *depth -= usize::from(binary);
        let left = *depth - 1;
        let first = operands[left];
        let second = if binary { operands[*depth] } else { 0 };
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
