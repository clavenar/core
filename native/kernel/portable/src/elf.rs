use super::frame::FRAME_SIZE;

pub const USER_TEXT_BASE: usize = 0x0040_0000;

const ELF_HEADER_SIZE: usize = 64;
const PROGRAM_HEADER_SIZE: usize = 56;
const ET_EXEC: u16 = 2;
const EM_RISCV: u16 = 243;
const PT_NULL: u32 = 0;
const PT_LOAD: u32 = 1;
const PT_RISCV_ATTRIBUTES: u32 = 0x7000_0003;
const PF_READ_EXECUTE: u32 = 5;

pub struct Image<'a> {
    pub entry: usize,
    pub bytes: &'a [u8],
    pub memory_size: usize,
}

/// Validates the static RV64 image before the loader reserves any frames.
pub fn parse(image: &[u8], max_bytes: usize) -> Option<Image<'_>> {
    let header = image.get(..ELF_HEADER_SIZE)?;
    // Magic, ELF64 class, little-endian data, and the identification version.
    if !header.starts_with(b"\x7fELF\x02\x01\x01")
        || u16_at(header, 16) != ET_EXEC
        || u16_at(header, 18) != EM_RISCV
        || u32_at(header, 20) != 1
        || usize::from(u16_at(header, 52)) != ELF_HEADER_SIZE
        || usize::from(u16_at(header, 54)) != PROGRAM_HEADER_SIZE
    {
        return None;
    }

    let entry = usize_at(header, 24)?;
    let table_start = usize_at(header, 32)?;
    let count = usize::from(u16_at(header, 56));
    if table_start < ELF_HEADER_SIZE {
        return None;
    }
    let table_end = table_start.checked_add(count * PROGRAM_HEADER_SIZE)?;
    let (headers, _) = image
        .get(table_start..table_end)?
        .as_chunks::<PROGRAM_HEADER_SIZE>();
    let mut segment = None;
    for header in headers {
        match u32_at(header, 0) {
            PT_NULL | PT_RISCV_ATTRIBUTES => {}
            PT_LOAD if segment.is_none() => {
                segment = Some(parse_segment(image, header, max_bytes)?)
            }
            _ => return None,
        }
    }

    let (bytes, memory_size) = segment?;
    let entry_bytes = bytes.get(entry.checked_sub(USER_TEXT_BASE)?..)?;
    // RV64GC supports 16-bit compressed and 32-bit instruction encodings.
    let width = match *entry_bytes.first()? {
        bits if bits & 0b11 != 0b11 => 2,
        bits if bits & 0b1_1111 != 0b1_1111 => 4,
        _ => return None,
    };
    if !entry.is_multiple_of(2) || entry_bytes.len() < width {
        return None;
    }
    Some(Image {
        entry,
        bytes,
        memory_size,
    })
}

fn parse_segment<'a>(
    image: &'a [u8],
    header: &[u8; PROGRAM_HEADER_SIZE],
    max_bytes: usize,
) -> Option<(&'a [u8], usize)> {
    let offset = usize_at(header, 8)?;
    let file_size = usize_at(header, 32)?;
    let memory_size = usize_at(header, 40)?;
    if u32_at(header, 4) != PF_READ_EXECUTE
        || usize_at(header, 16)? != USER_TEXT_BASE
        || usize_at(header, 48)? != FRAME_SIZE
        || !offset.is_multiple_of(FRAME_SIZE)
        || file_size == 0
        || file_size > memory_size
        || memory_size > max_bytes
    {
        return None;
    }
    let bytes = image.get(offset..offset.checked_add(file_size)?)?;
    Some((bytes, memory_size))
}

// These helpers only read fixed offsets in a size-checked ELF or program header.
fn u16_at(header: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(header[offset..offset + 2].try_into().unwrap())
}

fn u32_at(header: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(header[offset..offset + 4].try_into().unwrap())
}

fn usize_at(header: &[u8], offset: usize) -> Option<usize> {
    usize::try_from(u64::from_le_bytes(
        header[offset..offset + 8].try_into().unwrap(),
    ))
    .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn executable() -> [u8; FRAME_SIZE + 4] {
        let mut bytes = [0; FRAME_SIZE + 4];
        bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        bytes[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        bytes[18..20].copy_from_slice(&EM_RISCV.to_le_bytes());
        bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
        bytes[24..32].copy_from_slice(&(USER_TEXT_BASE as u64).to_le_bytes());
        bytes[32..40].copy_from_slice(&(ELF_HEADER_SIZE as u64).to_le_bytes());
        bytes[52..54].copy_from_slice(&(ELF_HEADER_SIZE as u16).to_le_bytes());
        bytes[54..56].copy_from_slice(&(PROGRAM_HEADER_SIZE as u16).to_le_bytes());
        bytes[56..58].copy_from_slice(&1u16.to_le_bytes());

        let header = &mut bytes[ELF_HEADER_SIZE..ELF_HEADER_SIZE + PROGRAM_HEADER_SIZE];
        header[0..4].copy_from_slice(&PT_LOAD.to_le_bytes());
        header[4..8].copy_from_slice(&PF_READ_EXECUTE.to_le_bytes());
        header[8..16].copy_from_slice(&(FRAME_SIZE as u64).to_le_bytes());
        header[16..24].copy_from_slice(&(USER_TEXT_BASE as u64).to_le_bytes());
        header[32..40].copy_from_slice(&4u64.to_le_bytes());
        header[40..48].copy_from_slice(&16u64.to_le_bytes());
        header[48..56].copy_from_slice(&(FRAME_SIZE as u64).to_le_bytes());
        bytes[FRAME_SIZE..].copy_from_slice(&[0x13, 0, 0, 0]); // RV64 nop
        bytes
    }

    #[test]
    fn validates_the_entry_and_segment() {
        let mut bytes = executable();
        let image = parse(&bytes, 16).unwrap();
        assert_eq!(image.entry, USER_TEXT_BASE);
        assert_eq!(image.bytes, &[0x13, 0, 0, 0]);
        assert_eq!(image.memory_size, 16);

        bytes[24..32].copy_from_slice(&((USER_TEXT_BASE + 2) as u64).to_le_bytes());
        bytes[FRAME_SIZE + 2..].copy_from_slice(&[1, 0]); // compressed nop
        assert_eq!(parse(&bytes, 16).unwrap().entry, USER_TEXT_BASE + 2);
    }

    #[test]
    fn rejects_bad_entry_points() {
        for offset in [1, 4, 17] {
            let mut bytes = executable();
            bytes[24..32].copy_from_slice(&((USER_TEXT_BASE + offset) as u64).to_le_bytes());
            assert!(parse(&bytes, 16).is_none());
        }
        let mut bytes = executable();
        bytes[24..32].copy_from_slice(&((USER_TEXT_BASE + 2) as u64).to_le_bytes());
        bytes[FRAME_SIZE + 2] = 0x13; // Truncated 32-bit instruction.
        assert!(parse(&bytes, 16).is_none());
    }

    #[test]
    fn rejects_malformed_tables_and_unmappable_segments() {
        let mut bytes = executable();
        assert!(parse(&bytes[..ELF_HEADER_SIZE], 16).is_none());
        assert!(parse(&bytes[..bytes.len() - 1], 16).is_none());
        assert!(parse(&bytes, 15).is_none());
        bytes[ELF_HEADER_SIZE + 4] |= 2; // The executable segment cannot also be writable.
        assert!(parse(&bytes, 16).is_none());
        let mut bytes = executable();
        bytes[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(parse(&bytes, 16).is_none());
    }
}
