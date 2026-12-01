use core::num::NonZeroU32;
use core::ptr;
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
    // SAFETY: The caller supplies the complete firmware DTB.
    let (structure, strings) = unsafe { sections(blob) }?;
    let value = property(structure, strings, b"cpus", b"timebase-frequency")?;
    NonZeroU32::new(u32::from_be_bytes(value.try_into().ok()?))
}

/// # Safety
/// Called before paging on QEMU virt with its firmware-owned DTB. The kernel
/// and DTB must occupy the same contiguous RAM bank.
pub(crate) unsafe fn boot_payload<'a>(blob: *const u8, capacity: usize) -> Option<&'a [u8]> {
    // SAFETY: The caller supplies the complete firmware DTB.
    let (structure, strings) = unsafe { sections(blob) }?;
    let address = |name| -> Option<usize> {
        let value = property(structure, strings, b"chosen", name)?;
        usize::try_from(u64::from_be_bytes(value.try_into().ok()?)).ok()
    };
    let start = address(b"linux,initrd-start")?;
    let end = address(b"linux,initrd-end")?;
    let length = end.checked_sub(start)?;
    unsafe extern "C" {
        static __kernel_end: u8;
    }
    if start < (&raw const __kernel_end).addr()
        || end > blob.addr()
        || !(1..=capacity).contains(&length)
    {
        return None;
    }
    // SAFETY: The checked interval lies in QEMU RAM outside the kernel and
    // DTB. The boot hart reads these bytes before installing page tables.
    Some(unsafe { slice::from_raw_parts(ptr::with_exposed_provenance(start), length) })
}

/// The firmware owns a readable DTB covering its declared extent.
unsafe fn sections<'a>(blob: *const u8) -> Option<(&'a [u8], &'a [u8])> {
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
    Some((structure, bytes.get(strings_start..strings_end)?))
}

fn property<'a>(
    mut structure: &'a [u8],
    strings: &[u8],
    node: &[u8],
    key: &[u8],
) -> Option<&'a [u8]> {
    let mut depth = 0_usize;
    let mut saw_root = false;
    let mut saw_node = false;
    let mut in_node = false;
    let mut found = None;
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
                    in_node = name == node;
                    if in_node {
                        if saw_node {
                            return None;
                        }
                        saw_node = true;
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
                if depth == 2 && in_node && name == key && found.replace(value).is_some() {
                    return None;
                }
            }
            NOP => {}
            END if saw_root && depth == 0 && structure.is_empty() => return found,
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
