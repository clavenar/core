use crate::{Error, MemoryLimits};

const PAGE_BYTES: u32 = 65_536;
const CHUNK_BYTES: usize = 32;
const MAX_CHUNKS: usize = 8;
const UNUSED: u16 = u16::MAX;

#[derive(Clone, Copy)]
struct Chunk {
    index: u16,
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
        if end > u64::from(self.pages * PAGE_BYTES) {
            return Err(Error::Trap);
        }
        Ok(start as usize)
    }

    pub(crate) fn read(&self, base: u32, offset: u32, bytes: &mut [u8]) -> Result<(), Error> {
        let start = self.address(base, offset, bytes.len())?;
        for (address, byte) in (start..).zip(bytes) {
            *byte = self.byte(address);
        }
        Ok(())
    }

    pub(crate) fn check_range(&self, base: u32, length: usize) -> Result<(), Error> {
        self.address(base, 0, length).map(|_| ())
    }

    pub(crate) fn write(&mut self, base: u32, offset: u32, bytes: &[u8]) -> Result<(), Error> {
        let start = self.address(base, offset, bytes.len())?;
        for (address, &byte) in (start..).zip(bytes) {
            self.write_byte(address, byte)?;
        }
        Ok(())
    }

    pub(crate) fn fill(&mut self, destination: u32, value: u8, count: usize) -> Result<(), Error> {
        let destination = self.address(destination, 0, count)?;
        for address in destination..destination + count {
            self.write_byte(address, value)?;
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
        let index = (address / CHUNK_BYTES) as u16;
        self.chunks
            .iter()
            .find(|chunk| chunk.index == index)
            .map_or(0, |chunk| chunk.bytes[address % CHUNK_BYTES])
    }

    fn write_byte(&mut self, address: usize, byte: u8) -> Result<(), Error> {
        let index = (address / CHUNK_BYTES) as u16;
        let slot = if let Some(slot) = self.chunks.iter().position(|chunk| chunk.index == index) {
            slot
        } else {
            if byte == 0 {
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
        chunk.bytes[address % CHUNK_BYTES] = byte;
        if byte == 0 && chunk.bytes == [0; CHUNK_BYTES] {
            chunk.index = UNUSED;
        }
        Ok(())
    }
}
