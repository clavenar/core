//! Multiboot2 information tags supplied after firmware boot services exit.

use crate::memory_map::MemoryMap;

pub const MAX_INFORMATION_BYTES: usize = 64 * 1024;
const ALIGNMENT: usize = 8;
const TAG_END: u32 = 0;
const TAG_MODULE: u32 = 3;
const TAG_MEMORY_MAP: u32 = 6;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Module {
    Absent,
    Ready { address: u32, length: u32 },
    Rejected,
}

pub struct Information<'a> {
    pub memory: MemoryMap<'a>,
    pub module: Module,
}

fn word(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes[..4].try_into().unwrap())
}

pub fn parse(bytes: &[u8]) -> Option<Information<'_>> {
    if bytes.len() < 16
        || bytes.len() > MAX_INFORMATION_BYTES
        || !bytes.len().is_multiple_of(ALIGNMENT)
        || word(bytes) as usize != bytes.len()
    {
        return None;
    }
    let (mut memory, mut module) = (None, Module::Absent);
    let mut remaining = &bytes[ALIGNMENT..];
    while let Some(header) = remaining.get(..8) {
        let kind = word(header);
        let size = word(&header[4..]) as usize;
        let payload = remaining.get(8..size)?;
        remaining = remaining.get(size.checked_next_multiple_of(ALIGNMENT)?..)?;
        match kind {
            TAG_END if payload.is_empty() && remaining.is_empty() => {
                return Some(Information {
                    memory: memory?,
                    module,
                });
            }
            TAG_END => return None,
            TAG_MEMORY_MAP
                if memory.is_none() && payload.len() >= 8 && word(&payload[4..]) == 0 =>
            {
                memory = Some(MemoryMap::new(&payload[8..], word(payload) as usize)?);
            }
            TAG_MEMORY_MAP => return None,
            TAG_MODULE => module = parse_module(payload, module),
            _ => {}
        }
    }
    None
}

fn parse_module(bytes: &[u8], previous: Module) -> Module {
    if previous != Module::Absent || bytes.len() < 9 || bytes.last() != Some(&0) {
        return Module::Rejected;
    }
    let address = word(bytes);
    let Some(length) = word(&bytes[4..])
        .checked_sub(address)
        .filter(|length| *length != 0)
    else {
        return Module::Rejected;
    };
    Module::Ready { address, length }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set_word(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn information(with_module: bool) -> ([u8; 80], usize) {
        let mut bytes = [0; 80];
        let length = if with_module { 80 } else { 56 };
        for (offset, number) in [
            (0, length as u32),
            (8, TAG_MEMORY_MAP),
            (12, 40),
            (16, 24),
            (24, 0x100000),
            (32, 0x800000),
            (40, 1),
            (length - 4, 8),
        ] {
            set_word(&mut bytes, offset, number);
        }
        if with_module {
            for (offset, number) in [(48, TAG_MODULE), (52, 18), (56, 0x200000), (60, 0x201000)] {
                set_word(&mut bytes, offset, number);
            }
            bytes[64] = b'i';
        }
        (bytes, length)
    }

    #[test]
    fn reads_memory_and_optional_module() {
        let (bytes, length) = information(false);
        let info = parse(&bytes[..length]).unwrap();
        assert_eq!(info.module, Module::Absent);
        assert!(info.memory.contains_ram(0x100000, 0x900000));
        let (bytes, _) = information(true);
        assert_eq!(
            parse(&bytes).unwrap().module,
            Module::Ready {
                address: 0x200000,
                length: 0x1000
            }
        );
    }

    #[test]
    fn rejects_invalid_lengths_maps_and_terminators() {
        let (bytes, length) = information(false);
        for (position, invalid) in [(0, 64), (12, 7), (16, 16), (20, 1), (48, 9), (52, 16)] {
            let mut field = bytes;
            set_word(&mut field, position, invalid);
            assert!(parse(&field[..length]).is_none(), "{position}");
        }
        for truncated in 0..length {
            assert!(parse(&bytes[..truncated]).is_none());
        }
    }

    #[test]
    fn rejects_bad_module_ranges_without_losing_the_boot_map() {
        let (mut bytes, _) = information(true);
        set_word(&mut bytes, 60, 0x100000);
        let info = parse(&bytes).unwrap();
        assert!(info.memory.contains_ram(0x100000, 0x900000));
        assert_eq!(info.module, Module::Rejected);
    }
}
