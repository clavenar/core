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
            let index = (address / CHUNK_BYTES) as u16;
            *byte = self
                .chunks
                .iter()
                .find(|chunk| chunk.index == index)
                .map_or(0, |chunk| chunk.bytes[address % CHUNK_BYTES]);
        }
        Ok(())
    }

    pub(crate) fn write(&mut self, base: u32, offset: u32, bytes: &[u8]) -> Result<(), Error> {
        let start = self.address(base, offset, bytes.len())?;
        for (address, &byte) in (start..).zip(bytes) {
            let index = (address / CHUNK_BYTES) as u16;
            let slot = if let Some(slot) = self.chunks.iter().position(|chunk| chunk.index == index)
            {
                slot
            } else {
                if byte == 0 {
                    continue;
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
        }
        Ok(())
    }
}
