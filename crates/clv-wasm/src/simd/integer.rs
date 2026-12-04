use crate::{Error, Execution, I32, OperandType, V128};

use super::{VECTOR_BYTES, lane_value};

#[derive(Clone, Copy)]
enum Operation {
    Absolute,
    Negate,
    PopulationCount,
    Add,
    Subtract,
    Multiply,
    ShiftLeft,
    ShiftRight { signed: bool },
    Saturating { subtract: bool, signed: bool },
    Minimum { signed: bool },
    Maximum { signed: bool },
    RoundedAverage,
    RoundedQ15Product,
}

impl Operation {
    fn inputs(self) -> &'static [OperandType] {
        match self {
            Self::Absolute | Self::Negate | Self::PopulationCount => &[V128],
            Self::ShiftLeft | Self::ShiftRight { .. } => &[V128, I32],
            _ => &[V128, V128],
        }
    }

    fn signed(self) -> bool {
        match self {
            Self::Absolute | Self::RoundedQ15Product => true,
            Self::ShiftRight { signed }
            | Self::Saturating { signed, .. }
            | Self::Minimum { signed }
            | Self::Maximum { signed } => signed,
            _ => false,
        }
    }

    fn apply(self, left: i128, right: i128, bits: u32) -> i128 {
        match self {
            Self::Absolute => left.abs(),
            Self::Negate => -left,
            Self::PopulationCount => i128::from(left.count_ones()),
            Self::Add => left + right,
            Self::Subtract => left - right,
            Self::Multiply => left.wrapping_mul(right),
            Self::ShiftLeft => left << right,
            Self::ShiftRight { .. } => left >> right,
            Self::Saturating { subtract, signed } => {
                let result = if subtract { left - right } else { left + right };
                saturate(result, bits, signed)
            }
            Self::Minimum { .. } => left.min(right),
            Self::Maximum { .. } => left.max(right),
            Self::RoundedAverage => (left + right + 1) >> 1,
            Self::RoundedQ15Product => ((left * right + 0x4000) >> 15).min(0x7fff),
        }
    }
}

fn saturate(value: i128, bits: u32, signed: bool) -> i128 {
    let signed_limit = 1_i128 << (bits - 1);
    if signed {
        value.clamp(-signed_limit, signed_limit - 1)
    } else {
        value.clamp(0, signed_limit * 2 - 1)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Arithmetic {
    width: u8,
    operation: Operation,
}

impl Arithmetic {
    pub(super) fn decode(opcode: u32) -> Option<(Self, &'static [OperandType])> {
        if !(0x60..=0xdf).contains(&opcode) {
            return None;
        }
        let width = 1 << ((opcode - 0x60) / 0x20);
        let offset = opcode % 0x20;
        let operation = match offset {
            0x00 => Operation::Absolute,
            0x01 => Operation::Negate,
            0x02 if width == 1 => Operation::PopulationCount,
            0x02 if width == 2 => Operation::RoundedQ15Product,
            0x0b => Operation::ShiftLeft,
            0x0c | 0x0d => Operation::ShiftRight {
                signed: offset == 0x0c,
            },
            0x0e => Operation::Add,
            0x0f | 0x10 | 0x12 | 0x13 if width <= 2 => Operation::Saturating {
                subtract: offset >= 0x12,
                signed: matches!(offset, 0x0f | 0x12),
            },
            0x11 => Operation::Subtract,
            0x15 if width >= 2 => Operation::Multiply,
            0x16 | 0x17 if width <= 4 => Operation::Minimum {
                signed: offset == 0x16,
            },
            0x18 | 0x19 if width <= 4 => Operation::Maximum {
                signed: offset == 0x18,
            },
            0x1b if width <= 2 => Operation::RoundedAverage,
            _ => return None,
        };
        Some((Self { width, operation }, operation.inputs()))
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
        let inputs = self.operation.inputs();
        *depth -= inputs.len() - 1;
        let left = *depth - 1;
        let signed = self.operation.signed();
        let mut result = 0;
        for lane in 0..lanes {
            let first = lane_value(operands[left], self.width, lane, signed);
            let second = match inputs {
                [_, I32] => i128::from(operands[*depth] as u32 & (bits - 1)),
                [_, V128] => lane_value(operands[*depth], self.width, lane, signed),
                _ => 0,
            };
            let value = self.operation.apply(first, second, bits);
            result |= (value & mask) << (u32::from(lane) * bits);
        }
        operands[left] = result;
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum ConversionKind {
    Narrow,
    Widen { high: bool },
    WideningProduct { high: bool },
    WideningPairSum,
}

impl ConversionKind {
    fn inputs(self) -> &'static [OperandType] {
        match self {
            Self::Narrow | Self::WideningProduct { .. } => &[V128, V128],
            Self::Widen { .. } | Self::WideningPairSum => &[V128],
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Conversion {
    width: u8,
    signed: bool,
    kind: ConversionKind,
}

impl Conversion {
    pub(super) fn decode(opcode: u32) -> Option<(Self, &'static [OperandType])> {
        let (width, signed, kind) = match opcode {
            0x65 | 0x66 => (2, opcode == 0x65, ConversionKind::Narrow),
            0x85 | 0x86 => (4, opcode == 0x85, ConversionKind::Narrow),
            0x7c..=0x7f => (
                1 << ((opcode - 0x7c) / 2),
                opcode & 1 == 0,
                ConversionKind::WideningPairSum,
            ),
            0x87..=0x8a | 0xa7..=0xaa | 0xc7..=0xca => {
                let offset = opcode - 0x87;
                let width = 1 << (offset / 0x20);
                let high = offset & 1 != 0;
                (width, offset & 2 == 0, ConversionKind::Widen { high })
            }
            0x9c..=0x9f | 0xbc..=0xbf | 0xdc..=0xdf => {
                let offset = opcode - 0x9c;
                let width = 1 << (offset / 0x20);
                let high = offset & 1 != 0;
                (
                    width,
                    offset & 2 == 0,
                    ConversionKind::WideningProduct { high },
                )
            }
            _ => return None,
        };
        Some((
            Self {
                width,
                signed,
                kind,
            },
            kind.inputs(),
        ))
    }

    pub(super) fn execute(
        self,
        operands: &mut [i128],
        depth: &mut usize,
        execution: &mut Execution<'_>,
    ) -> Result<(), Error> {
        let input_lanes = VECTOR_BYTES as u8 / self.width;
        let output_width = if matches!(self.kind, ConversionKind::Narrow) {
            self.width / 2
        } else {
            self.width * 2
        };
        let lanes = VECTOR_BYTES as u8 / output_width;
        execution.fuel.charge(usize::from(lanes))?;
        let bits = u32::from(output_width) * 8;
        let mask = (1_i128 << bits) - 1;
        let binary = self.kind.inputs().len() == 2;
        *depth -= usize::from(binary);
        let left = *depth - 1;
        let first = operands[left];
        let second = if binary { operands[*depth] } else { 0 };
        let read = |vector, lane| lane_value(vector, self.width, lane, self.signed);
        let mut result = 0;
        for lane in 0..lanes {
            let value = match self.kind {
                ConversionKind::Narrow => {
                    let inputs = [first, second];
                    let input = inputs[usize::from(lane / input_lanes)];
                    // Both narrowing forms read signed input. The output range depends on the opcode.
                    let value = lane_value(input, self.width, lane % input_lanes, true);
                    saturate(value, bits, self.signed)
                }
                ConversionKind::Widen { high } => read(first, lane + u8::from(high) * lanes),
                ConversionKind::WideningProduct { high } => {
                    let input = lane + u8::from(high) * lanes;
                    read(first, input) * read(second, input)
                }
                ConversionKind::WideningPairSum => {
                    read(first, lane * 2) + read(first, lane * 2 + 1)
                }
            };
            result |= (value & mask) << (u32::from(lane) * bits);
        }
        operands[left] = result;
        Ok(())
    }
}
