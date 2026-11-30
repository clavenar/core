use core::num::NonZeroU32;
use core::slice;

const HEADER_BYTES: usize = 40;
const MAGIC: u32 = 0xd00d_feed;
const BEGIN_NODE: u32 = 1;
const END_NODE: u32 = 2;
const PROPERTY: u32 = 3;
const NOP: u32 = 4;
const END: u32 = 9;

/// # Safety
/// The pointer must be null or refer to the firmware's readable DTB in physical
/// memory. The firmware supplies the backing bytes named by the header.
pub(super) unsafe fn timebase_hz(blob: *const u8) -> Option<NonZeroU32> {
    if blob.is_null() || !blob.addr().is_multiple_of(8) {
        return None;
    }
    // SAFETY: The firmware supplies a readable DTB before paging is enabled.
    let header = unsafe { slice::from_raw_parts(blob, HEADER_BYTES) };
    if word_at(header, 0)? != MAGIC || word_at(header, 20)? < 17 || word_at(header, 24)? > 17 {
        return None;
    }
    let total = word_at(header, 4)? as usize;
    if total < HEADER_BYTES || blob.addr().checked_add(total).is_none() {
        return None;
    }
    // SAFETY: The caller guarantees the firmware DTB covers its declared extent.
    let bytes = unsafe { slice::from_raw_parts(blob, total) };
    let structure_start = word_at(header, 8)? as usize;
    let strings_start = word_at(header, 12)? as usize;
    if structure_start < HEADER_BYTES || !structure_start.is_multiple_of(4) {
        return None;
    }
    let structure_end = structure_start.checked_add(word_at(header, 36)? as usize)?;
    let strings_end = strings_start.checked_add(word_at(header, 32)? as usize)?;
    let structure = bytes
        .get(..strings_start)?
        .get(structure_start..structure_end)?;
    cpus_timebase(structure, bytes.get(strings_start..strings_end)?)
}

fn cpus_timebase(mut structure: &[u8], strings: &[u8]) -> Option<NonZeroU32> {
    let mut depth = 0_usize;
    let mut saw_root = false;
    let mut saw_cpus = false;
    let mut in_cpus = false;
    let mut timebase = None;
    loop {
        match take_word(&mut structure)? {
            BEGIN_NODE => {
                let name = string_at(structure, 0)?;
                structure = structure.get((name.len() + 1).checked_next_multiple_of(4)?..)?;
                if depth == 0 {
                    if saw_root || !name.is_empty() {
                        return None;
                    }
                    saw_root = true;
                }
                depth += 1;
                if depth == 2 {
                    in_cpus = name == b"cpus";
                    if in_cpus {
                        if saw_cpus {
                            return None;
                        }
                        saw_cpus = true;
                    }
                }
            }
            END_NODE => depth = depth.checked_sub(1)?,
            PROPERTY if depth != 0 => {
                let length = take_word(&mut structure)? as usize;
                let name = take_word(&mut structure)? as usize;
                let value = structure.get(..length)?;
                structure = structure.get(length.checked_next_multiple_of(4)?..)?;
                let name = string_at(strings, name)?;
                if depth == 2 && in_cpus && name == b"timebase-frequency" {
                    if timebase.is_some() {
                        return None;
                    }
                    timebase = Some(NonZeroU32::new(u32::from_be_bytes(value.try_into().ok()?))?);
                }
            }
            NOP => {}
            END if saw_root && depth == 0 && structure.is_empty() => return timebase,
            _ => return None,
        }
    }
}

fn string_at(bytes: &[u8], offset: usize) -> Option<&[u8]> {
    let string = bytes.get(offset..)?;
    string.get(..string.iter().position(|&byte| byte == 0)?)
}

fn word_at(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_be_bytes(*bytes.get(offset..)?.first_chunk()?))
}

fn take_word(bytes: &mut &[u8]) -> Option<u32> {
    let (word, rest) = bytes.split_first_chunk()?;
    *bytes = rest;
    Some(u32::from_be_bytes(*word))
}
