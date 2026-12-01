use crate::MESSAGE_MAX_BYTES;
use crate::agent::SHA256_BYTES;

pub const MAX_ARGUMENTS: usize = 4;
pub const MIN_REQUEST_BYTES: usize = 2 + size_of::<i32>();
pub const MAX_REQUEST_BYTES: usize = 1 + MAX_ARGUMENTS * size_of::<i32>() + MESSAGE_MAX_BYTES;
pub const MAX_FUEL: u16 = 1_024;
pub const MIN_METERED_BYTES: usize = 2 + 1 + 1;
pub const MAX_METERED_BYTES: usize = 2 + SHA256_BYTES + MAX_REQUEST_BYTES;
pub const RESULT_BYTES: usize = size_of::<i32>();
pub const MAX_STDOUT_BYTES: usize = MESSAGE_MAX_BYTES - RESULT_BYTES;
const CAPTURE_STDOUT: u16 = 1 << 15;
const PIN_MODULE: u16 = 1 << 14;

#[derive(Clone, Copy)]
pub struct Arguments {
    values: [i32; MAX_ARGUMENTS],
    length: usize,
}

impl Arguments {
    pub fn new(values: &[i32]) -> Option<Self> {
        let mut arguments = Self {
            values: [0; MAX_ARGUMENTS],
            length: values.len(),
        };
        arguments
            .values
            .get_mut(..values.len())?
            .copy_from_slice(values);
        Some(arguments)
    }

    pub fn values(&self) -> &[i32] {
        &self.values[..self.length]
    }

    /// Encodes the argument count, little-endian i32 values, and module or path bytes.
    pub fn encode<'a>(&self, input: &[u8], output: &'a mut [u8]) -> Option<&'a [u8]> {
        if self.length == 0 {
            return None;
        }
        self.encode_body(input, output)
    }

    fn encode_body<'a>(&self, input: &[u8], output: &'a mut [u8]) -> Option<&'a [u8]> {
        if !(1..=MESSAGE_MAX_BYTES).contains(&input.len()) {
            return None;
        }
        let offset = 1 + self.length * size_of::<i32>();
        let output = output.get_mut(..offset + input.len())?;
        output[0] = self.length as u8;
        for (&value, word) in self
            .values()
            .iter()
            .zip(output[1..offset].chunks_exact_mut(4))
        {
            word.copy_from_slice(&value.to_le_bytes());
        }
        output[offset..].copy_from_slice(input);
        Some(output)
    }

    pub fn decode(bytes: &[u8]) -> Option<(Self, &[u8])> {
        Self::decode_body(bytes).filter(|(arguments, _)| arguments.length != 0)
    }

    fn decode_body(bytes: &[u8]) -> Option<(Self, &[u8])> {
        let (&length, body) = bytes.split_first()?;
        let length = usize::from(length);
        if length > MAX_ARGUMENTS {
            return None;
        }
        let (encoded, input) = body.split_at_checked(length * size_of::<i32>())?;
        if !(1..=MESSAGE_MAX_BYTES).contains(&input.len()) {
            return None;
        }
        let mut values = [0; MAX_ARGUMENTS];
        for (value, word) in values.iter_mut().zip(encoded.as_chunks::<4>().0) {
            *value = i32::from_le_bytes(*word);
        }
        Some((Self { values, length }, input))
    }
}

#[derive(Clone, Copy)]
pub struct Metered {
    pub fuel: u16,
    pub arguments: Arguments,
    pub capture_stdout: bool,
    pub expected_sha256: Option<[u8; SHA256_BYTES]>,
}

impl Metered {
    pub fn encode<'a>(&self, input: &[u8], output: &'a mut [u8]) -> Option<&'a [u8]> {
        if self.fuel > MAX_FUEL {
            return None;
        }
        let (prefix, body) = output.split_at_mut_checked(2)?;
        let (body, extra, pin) = if let Some(expected) = &self.expected_sha256 {
            let (digest, rest) = body.split_at_mut_checked(SHA256_BYTES)?;
            digest.copy_from_slice(expected);
            (rest, SHA256_BYTES, PIN_MODULE)
        } else {
            (body, 0, 0)
        };
        let length = self.arguments.encode_body(input, body)?.len();
        let flags = if self.capture_stdout {
            CAPTURE_STDOUT
        } else {
            0
        };
        prefix.copy_from_slice(&(self.fuel | flags | pin).to_le_bytes());
        Some(&output[..2 + extra + length])
    }

    pub fn decode(bytes: &[u8]) -> Option<(Self, &[u8])> {
        let (prefix, body) = bytes.split_first_chunk::<2>()?;
        let options = u16::from_le_bytes(*prefix);
        let fuel = options & !(CAPTURE_STDOUT | PIN_MODULE);
        if fuel > MAX_FUEL {
            return None;
        }
        let (digest, body) = if options & PIN_MODULE != 0 {
            let (digest, rest) = body.split_first_chunk::<SHA256_BYTES>()?;
            (Some(*digest), rest)
        } else {
            (None, body)
        };
        let (arguments, input) = Arguments::decode_body(body)?;
        let capture_stdout = options & CAPTURE_STDOUT != 0;
        Some((
            Self {
                fuel,
                arguments,
                capture_stdout,
                expected_sha256: digest,
            },
            input,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_and_validates_the_bounded_request() {
        let values = [i32::MIN, -1, 0, i32::MAX];
        let arguments = Arguments::new(&values).unwrap();
        let module = [b'm'; MESSAGE_MAX_BYTES];
        let mut buffer = [0; MAX_REQUEST_BYTES];
        let bytes = arguments.encode(&module, &mut buffer).unwrap();
        assert_eq!(bytes.len(), MAX_REQUEST_BYTES);
        let (decoded, input) = Arguments::decode(bytes).unwrap();
        assert_eq!(decoded.values(), &values);
        assert_eq!(input, module);
        assert!(Arguments::new(&[0; MAX_ARGUMENTS + 1]).is_none());
        assert!(Arguments::decode(&[0, b'x']).is_none());
        assert!(Arguments::decode(&[1, 0, 0, 0, 0]).is_none());
    }

    #[test]
    fn encodes_metered_requests_with_and_without_arguments() {
        let mut buffer = [0; MAX_METERED_BYTES];
        for values in [&[][..], &[1, -2, 3, 4]] {
            let request = Metered {
                fuel: 42,
                arguments: Arguments::new(values).unwrap(),
                capture_stdout: !values.is_empty(),
                expected_sha256: (!values.is_empty()).then_some([7; SHA256_BYTES]),
            };
            let bytes = request.encode(b"module", &mut buffer).unwrap();
            let (decoded, input) = Metered::decode(bytes).unwrap();
            assert_eq!(decoded.fuel, 42);
            assert_eq!(decoded.capture_stdout, request.capture_stdout);
            assert_eq!(decoded.expected_sha256, request.expected_sha256);
            assert_eq!(decoded.arguments.values(), values);
            assert_eq!(input, b"module");
        }
        let above_limit = (MAX_FUEL + 1).to_le_bytes();
        assert!(Metered::decode(&[above_limit[0], above_limit[1], 0, b'x']).is_none());
        assert!(Metered::decode(&[0, 0, 0]).is_none());
    }
}
