use crate::MESSAGE_MAX_BYTES;

pub const MAX_ARGUMENTS: usize = 4;
pub const MIN_REQUEST_BYTES: usize = 2 + size_of::<i32>();
pub const MAX_REQUEST_BYTES: usize = 1 + MAX_ARGUMENTS * size_of::<i32>() + MESSAGE_MAX_BYTES;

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
        if self.length == 0 || !(1..=MESSAGE_MAX_BYTES).contains(&input.len()) {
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
        let (&length, body) = bytes.split_first()?;
        let length = usize::from(length);
        if !(1..=MAX_ARGUMENTS).contains(&length) {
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
}
