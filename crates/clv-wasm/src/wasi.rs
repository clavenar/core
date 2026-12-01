use crate::memory::Memory;
use crate::{Error, Fuel};

pub const MAX_STDOUT_BYTES: usize = 60;
const MAX_IOVECS: usize = 4;
const IOVEC_BYTES: usize = 8;

const SUCCESS: i32 = 0;
const BADF: i32 = 8;
const FAULT: i32 = 21;
const INVAL: i32 = 28;
const NOSPC: i32 = 51;

pub(crate) struct Stdout {
    bytes: [u8; MAX_STDOUT_BYTES],
    length: usize,
    capacity: usize,
}

impl Stdout {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            bytes: [0; MAX_STDOUT_BYTES],
            length: 0,
            capacity: capacity.min(MAX_STDOUT_BYTES),
        }
    }

    pub(crate) fn captured(&self) -> &[u8] {
        &self.bytes[..self.length]
    }

    pub(crate) fn write(
        &mut self,
        memory: &mut Memory,
        fuel: &mut Fuel,
        [fd, iovecs, count, written]: [i32; 4],
    ) -> Result<i32, Error> {
        if fd != 1 {
            return Ok(BADF);
        }
        let count = count as u32 as usize;
        if count > MAX_IOVECS {
            return Ok(INVAL);
        }
        let mut iovec_bytes = [0; MAX_IOVECS * IOVEC_BYTES];
        let descriptors = &mut iovec_bytes[..count * IOVEC_BYTES];
        if memory.read(iovecs as u32, 0, descriptors).is_err()
            || memory.read(written as u32, 0, &mut [0; 4]).is_err()
        {
            return Ok(FAULT);
        }

        let mut pending = [0; MAX_STDOUT_BYTES];
        let mut length: usize = 0;
        for descriptor in descriptors.as_chunks::<IOVEC_BYTES>().0 {
            let (pointer, size) = descriptor.split_at(4);
            let address = u32::from_le_bytes(pointer.try_into().expect("ciovec address"));
            let size = u32::from_le_bytes(size.try_into().expect("ciovec length")) as usize;
            let Some(end) = length
                .checked_add(size)
                .filter(|&end| end <= self.capacity - self.length)
            else {
                return Ok(NOSPC);
            };
            if memory.read(address, 0, &mut pending[length..end]).is_err() {
                return Ok(FAULT);
            }
            length = end;
        }

        fuel.charge(length)?;
        memory.write(written as u32, 0, &(length as u32).to_le_bytes())?;
        self.bytes[self.length..self.length + length].copy_from_slice(&pending[..length]);
        self.length += length;
        Ok(SUCCESS)
    }
}
