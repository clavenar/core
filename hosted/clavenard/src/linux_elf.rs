//! Identify the native static ELF format accepted by the minimal Linux root.

const ELF_HEADER_BYTES: usize = 64;
const PROGRAM_HEADER_BYTES: usize = 56;
const PT_LOAD: u32 = 1;
const PT_INTERP: u32 = 3;

pub fn is_static_executable(image: &[u8]) -> bool {
    let machine = if cfg!(target_arch = "x86_64") {
        62
    } else if cfg!(target_arch = "riscv64") {
        243
    } else {
        return false;
    };
    let Some(header) = image.first_chunk::<ELF_HEADER_BYTES>() else {
        return false;
    };
    if !header.starts_with(b"\x7fELF\x02\x01\x01")
        || !matches!(half(header, 16), 2 | 3)
        || half(header, 18) != machine
        || usize::from(half(header, 52)) != ELF_HEADER_BYTES
        || usize::from(half(header, 54)) != PROGRAM_HEADER_BYTES
    {
        return false;
    }

    let offset = u64::from_le_bytes(header[32..40].try_into().unwrap());
    let Ok(start) = usize::try_from(offset) else {
        return false;
    };
    let bytes = usize::from(half(header, 56)) * PROGRAM_HEADER_BYTES;
    let Some(end) = start.checked_add(bytes) else {
        return false;
    };
    let Some(table) = image.get(start..end).filter(|_| start >= ELF_HEADER_BYTES) else {
        return false;
    };
    let (entries, _) = table.as_chunks::<PROGRAM_HEADER_BYTES>();
    let mut types = entries
        .iter()
        .map(|entry| u32::from_le_bytes(entry[..4].try_into().unwrap()));
    types.clone().any(|kind| kind == PT_LOAD) && types.all(|kind| kind != PT_INTERP)
}

fn half(header: &[u8; ELF_HEADER_BYTES], offset: usize) -> u16 {
    u16::from_le_bytes(header[offset..offset + 2].try_into().unwrap())
}
