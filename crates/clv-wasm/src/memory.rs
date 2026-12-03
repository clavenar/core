use crate::{Error, MAX_LIVE_MEMORY_BYTES, MAX_MEMORY_PAGES, MemoryLimits};

const PAGE_BYTES: u32 = 65_536;
const CHUNK_BYTES: usize = 32;
const MAX_CHUNKS: usize = MAX_LIVE_MEMORY_BYTES / CHUNK_BYTES;
const _: () = assert!(MAX_LIVE_MEMORY_BYTES.is_multiple_of(CHUNK_BYTES));
const UNUSED: u32 = u32::MAX;
// The logical memory can include chunk 65535.
const _: () =
    assert!(MAX_MEMORY_PAGES as usize * PAGE_BYTES as usize / CHUNK_BYTES <= UNUSED as usize);

#[derive(Clone, Copy)]
struct Chunk {
    index: u32,
    bytes: [u8; CHUNK_BYTES],
}

impl Chunk {
    const EMPTY: Self = Self {
        index: UNUSED,
        bytes: [0; CHUNK_BYTES],
    };
}

/// Untouched chunks read as zero across the full logical memory.
#[derive(Clone)]
pub(crate) struct Memory {
    pages: u32,
    maximum: u32,
    chunks: [Chunk; MAX_CHUNKS],
}

impl Memory {
    pub(crate) fn new(limits: Option<MemoryLimits>) -> Self {
        let limits = limits.unwrap_or(MemoryLimits {
            initial: 0,
            maximum: 0,
        });
        Self {
            pages: limits.initial,
            maximum: limits.maximum,
            chunks: [Chunk::EMPTY; MAX_CHUNKS],
        }
    }

    pub(crate) fn pages(&self) -> u32 {
        self.pages
    }

    pub(crate) fn grow(&mut self, delta: u32) -> i32 {
        let old = self.pages;
        match old.checked_add(delta) {
            Some(pages) if pages <= self.maximum => {
                self.pages = pages;
                old as i32
            }
            _ => -1,
        }
    }

    fn address(&self, base: u32, offset: u32, length: usize) -> Result<usize, Error> {
        let start = base.checked_add(offset).ok_or(Error::Trap)?;
        let end = u64::from(start) + length as u64;
        if end > u64::from(self.pages) * u64::from(PAGE_BYTES) {
            return Err(Error::Trap);
        }
        Ok(start as usize)
    }

    pub(crate) fn read(&self, base: u32, offset: u32, bytes: &mut [u8]) -> Result<(), Error> {
        let mut address = self.address(base, offset, bytes.len())?;
        let mut remaining = bytes;
        while !remaining.is_empty() {
            let offset = address % CHUNK_BYTES;
            let count = (CHUNK_BYTES - offset).min(remaining.len());
            let (span, rest) = remaining.split_at_mut(count);
            if let Some(chunk) = self.chunk_at(address) {
                span.copy_from_slice(&chunk.bytes[offset..offset + count]);
            } else {
                span.fill(0);
            }
            address += count;
            remaining = rest;
        }
        Ok(())
    }

    pub(crate) fn check_range(&self, base: u32, length: usize) -> Result<(), Error> {
        self.address(base, 0, length).map(|_| ())
    }

    pub(crate) fn write(&mut self, base: u32, offset: u32, bytes: &[u8]) -> Result<(), Error> {
        let mut address = self.address(base, offset, bytes.len())?;
        let mut remaining = bytes;
        while !remaining.is_empty() {
            let count = (CHUNK_BYTES - address % CHUNK_BYTES).min(remaining.len());
            let (span, rest) = remaining.split_at(count);
            self.write_chunk(address, span)?;
            address += count;
            remaining = rest;
        }
        Ok(())
    }

    pub(crate) fn fill(&mut self, destination: u32, value: u8, count: usize) -> Result<(), Error> {
        let mut address = self.address(destination, 0, count)?;
        let mut remaining = count;
        let filled = [value; CHUNK_BYTES];
        while remaining != 0 {
            let span = (CHUNK_BYTES - address % CHUNK_BYTES).min(remaining);
            self.write_chunk(address, &filled[..span])?;
            address += span;
            remaining -= span;
        }
        Ok(())
    }

    pub(crate) fn copy(
        &mut self,
        destination: u32,
        source: u32,
        count: usize,
    ) -> Result<(), Error> {
        let destination = self.address(destination, 0, count)?;
        let source = self.address(source, 0, count)?;
        let backwards = (source..source + count).contains(&destination);
        for index in 0..count {
            let index = if backwards { count - 1 - index } else { index };
            self.write_byte(destination + index, self.byte(source + index))?;
        }
        Ok(())
    }

    fn byte(&self, address: usize) -> u8 {
        self.chunk_at(address)
            .map_or(0, |chunk| chunk.bytes[address % CHUNK_BYTES])
    }

    fn chunk_at(&self, address: usize) -> Option<&Chunk> {
        let index = (address / CHUNK_BYTES) as u32;
        self.chunks.iter().find(|chunk| chunk.index == index)
    }

    fn write_byte(&mut self, address: usize, byte: u8) -> Result<(), Error> {
        self.write_chunk(address, core::slice::from_ref(&byte))
    }

    fn write_chunk(&mut self, address: usize, bytes: &[u8]) -> Result<(), Error> {
        let index = (address / CHUNK_BYTES) as u32;
        let offset = address % CHUNK_BYTES;
        let all_zero = bytes.iter().all(|&byte| byte == 0);
        let slot = if let Some(slot) = self.chunks.iter().position(|chunk| chunk.index == index) {
            slot
        } else {
            if all_zero {
                return Ok(());
            }
            let slot = self
                .chunks
                .iter()
                .position(|chunk| chunk.index == UNUSED)
                .ok_or(Error::Trap)?;
            self.chunks[slot].index = index;
            slot
        };
        let chunk = &mut self.chunks[slot];
        chunk.bytes[offset..offset + bytes.len()].copy_from_slice(bytes);
        if all_zero && chunk.bytes == [0; CHUNK_BYTES] {
            chunk.index = UNUSED;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reading_across_a_sparse_gap_preserves_byte_order_and_zeros() {
        let mut memory = Memory::new(Some(MemoryLimits {
            initial: 1,
            maximum: 1,
        }));
        memory.write(29, 0, &[1, 2, 3]).unwrap();
        memory.write(64, 0, &[4, 5, 6]).unwrap();
        let mut output = [0xff; 38];
        memory.read(28, 1, &mut output).unwrap();
        assert_eq!(&output[..3], &[1, 2, 3]);
        assert_eq!(&output[3..35], &[0; 32]);
        assert_eq!(&output[35..], &[4, 5, 6]);
    }

    #[test]
    fn the_last_logical_chunk_is_available() {
        let mut memory = Memory::new(Some(MemoryLimits {
            initial: MAX_MEMORY_PAGES,
            maximum: MAX_MEMORY_PAGES,
        }));
        let last = MAX_MEMORY_PAGES * PAGE_BYTES - 4;
        memory.write(last, 0, &[1, 2, 3, 4]).unwrap();
        let mut output = [0; 4];
        memory.read(last, 0, &mut output).unwrap();
        assert_eq!(output, [1, 2, 3, 4]);
        assert_eq!(memory.write(last + 1, 0, &output), Err(Error::Trap));
    }

    #[test]
    fn a_full_working_set_reuses_chunks_cleared_to_zero() {
        let mut memory = Memory::new(Some(MemoryLimits {
            initial: 1,
            maximum: 1,
        }));
        memory.fill(0, 0x37, CHUNK_BYTES * MAX_CHUNKS).unwrap();
        assert_eq!(memory.byte(CHUNK_BYTES * MAX_CHUNKS - 1), 0x37);
        assert_eq!(memory.byte(4096), 0);
        memory.write(4096, 0, &[0]).unwrap();
        assert_eq!(memory.write(4096, 0, &[1]), Err(Error::Trap));

        memory.fill(0, 0, CHUNK_BYTES).unwrap();
        memory.write(4096, 0, &[42]).unwrap();
        assert_eq!(memory.byte(0), 0);
        assert_eq!(memory.byte(4096), 42);
    }
}
