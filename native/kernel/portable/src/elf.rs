use super::frame::FRAME_SIZE;

pub const USER_TEXT_BASE: usize = 0x0040_0000;

const ELF_HEADER_SIZE: usize = 64;
const PROGRAM_HEADER_SIZE: usize = 56;
const ET_EXEC: u16 = 2;
#[derive(Clone, Copy, Eq, PartialEq)]
#[repr(u16)]
pub enum Machine {
    Amd64 = 62,
    Rv64 = 243,
}
const PT_NULL: u32 = 0;
const PT_LOAD: u32 = 1;
const PT_RISCV_ATTRIBUTES: u32 = 0x7000_0003;
const PF_READ_EXECUTE: u32 = 5;
const PF_READ_WRITE: u32 = 6;

pub struct Image<'a> {
    pub entry: usize,
    pub text: Segment<'a>,
    pub data: Option<Segment<'a>>,
}

pub struct Segment<'a> {
    pub base: usize,
    pub bytes: &'a [u8],
    pub memory_size: usize,
}

/// Validates a static RV64 image before the loader reserves any frames.
pub fn parse(image: &[u8], max_bytes: usize, allow_data: bool) -> Option<Image<'_>> {
    parse_for(Machine::Rv64, image, max_bytes, allow_data)
}

/// Both native targets enforce the same segment bounds and W^X policy.
pub fn parse_for(
    machine: Machine,
    image: &[u8],
    max_bytes: usize,
    allow_data: bool,
) -> Option<Image<'_>> {
    let header = image.get(..ELF_HEADER_SIZE)?;
    // Magic, ELF64 class, little-endian data, and the identification version.
    if !header.starts_with(b"\x7fELF\x02\x01\x01")
        || u16_at(header, 16) != ET_EXEC
        || u16_at(header, 18) != machine as u16
        || (machine == Machine::Amd64 && u32_at(header, 48) != 0)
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
    let mut text = None;
    let mut data = None;
    let image_end = USER_TEXT_BASE.checked_add(max_bytes)?;
    for header in headers {
        match u32_at(header, 0) {
            PT_NULL => {}
            PT_RISCV_ATTRIBUTES if machine == Machine::Rv64 => {}
            PT_LOAD => {
                let segment = parse_segment(image, header, image_end)?;
                match u32_at(header, 4) {
                    PF_READ_EXECUTE
                        if text.is_none()
                            && segment.base == USER_TEXT_BASE
                            && !segment.bytes.is_empty() =>
                    {
                        text = Some(segment);
                    }
                    PF_READ_WRITE if allow_data && data.is_none() => data = Some(segment),
                    _ => return None,
                }
            }
            _ => return None,
        }
    }

    let text = text?;
    let text_end =
        USER_TEXT_BASE.checked_add(text.memory_size.checked_next_multiple_of(FRAME_SIZE)?)?;
    if data.as_ref().is_some_and(|segment| segment.base < text_end) {
        return None;
    }
    let entry_bytes = text.bytes.get(entry.checked_sub(USER_TEXT_BASE)?..)?;
    let first = *entry_bytes.first()?;
    if machine == Machine::Rv64 {
        // RV64GC supports aligned 16-bit compressed and 32-bit instructions.
        let width = match first {
            bits if bits & 0b11 != 0b11 => 2,
            bits if bits & 0b1_1111 != 0b1_1111 => 4,
            _ => return None,
        };
        if !entry.is_multiple_of(2) || entry_bytes.len() < width {
            return None;
        }
    }
    Some(Image { entry, text, data })
}

fn parse_segment<'a>(
    image: &'a [u8],
    header: &[u8; PROGRAM_HEADER_SIZE],
    image_end: usize,
) -> Option<Segment<'a>> {
    let offset = usize_at(header, 8)?;
    let base = usize_at(header, 16)?;
    let file_size = usize_at(header, 32)?;
    let memory_size = usize_at(header, 40)?;
    if base < USER_TEXT_BASE
        || !base.is_multiple_of(FRAME_SIZE)
        || usize_at(header, 48)? != FRAME_SIZE
        || !offset.is_multiple_of(FRAME_SIZE)
        || memory_size == 0
        || file_size > memory_size
        || base.checked_add(memory_size)? > image_end
    {
        return None;
    }
    let bytes = image.get(offset..offset.checked_add(file_size)?)?;
    Some(Segment {
        base,
        bytes,
        memory_size,
    })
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
        bytes[18..20].copy_from_slice(&(Machine::Rv64 as u16).to_le_bytes());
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
        let image = parse(&bytes, 16, false).unwrap();
        assert_eq!(image.entry, USER_TEXT_BASE);
        assert_eq!(image.text.bytes, &[0x13, 0, 0, 0]);
        assert_eq!(image.text.memory_size, 16);

        bytes[24..32].copy_from_slice(&((USER_TEXT_BASE + 2) as u64).to_le_bytes());
        bytes[FRAME_SIZE + 2..].copy_from_slice(&[1, 0]); // compressed nop
        assert_eq!(parse(&bytes, 16, false).unwrap().entry, USER_TEXT_BASE + 2);
    }

    #[test]
    fn amd64_accepts_byte_entries_only_in_its_own_executable_segment() {
        let mut bytes = executable();
        assert!(parse_for(Machine::Amd64, &bytes, 16, false).is_none());
        bytes[18..20].copy_from_slice(&(Machine::Amd64 as u16).to_le_bytes());
        bytes[24..32].copy_from_slice(&((USER_TEXT_BASE + 3) as u64).to_le_bytes());
        bytes[FRAME_SIZE + 3] = 0xc3;
        assert!(parse_for(Machine::Amd64, &bytes, 16, false).is_some());
        assert!(parse(&bytes, 16, false).is_none());
        bytes[48] = 1;
        assert!(parse_for(Machine::Amd64, &bytes, 16, false).is_none());
        bytes[48] = 0;
        bytes[24..32].copy_from_slice(&((USER_TEXT_BASE + 4) as u64).to_le_bytes());
        assert!(parse_for(Machine::Amd64, &bytes, 16, false).is_none());
    }

    #[test]
    fn rejects_bad_entry_points() {
        for offset in [1, 4, 17] {
            let mut bytes = executable();
            bytes[24..32].copy_from_slice(&((USER_TEXT_BASE + offset) as u64).to_le_bytes());
            assert!(parse(&bytes, 16, false).is_none());
        }
        let mut bytes = executable();
        bytes[24..32].copy_from_slice(&((USER_TEXT_BASE + 2) as u64).to_le_bytes());
        bytes[FRAME_SIZE + 2] = 0x13; // Truncated 32-bit instruction.
        assert!(parse(&bytes, 16, false).is_none());
    }

    #[test]
    fn rejects_malformed_tables_and_unmappable_segments() {
        let mut bytes = executable();
        assert!(parse(&bytes[..ELF_HEADER_SIZE], 16, false).is_none());
        assert!(parse(&bytes[..bytes.len() - 1], 16, false).is_none());
        assert!(parse(&bytes, 15, false).is_none());
        bytes[ELF_HEADER_SIZE + 4] |= 2; // The executable segment cannot also be writable.
        assert!(parse(&bytes, 16, false).is_none());
        let mut bytes = executable();
        bytes[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(parse(&bytes, 16, false).is_none());
    }

    #[test]
    fn allows_private_data_only_after_the_text_pages() {
        let text = executable();
        let mut bytes = [0; 2 * FRAME_SIZE + 4];
        bytes[..text.len()].copy_from_slice(&text);
        bytes[56..58].copy_from_slice(&2u16.to_le_bytes());
        let start = ELF_HEADER_SIZE + PROGRAM_HEADER_SIZE;
        bytes.copy_within(ELF_HEADER_SIZE..start, start);
        let header = &mut bytes[start..start + PROGRAM_HEADER_SIZE];
        header[4..8].copy_from_slice(&PF_READ_WRITE.to_le_bytes());
        header[8..16].copy_from_slice(&(2 * FRAME_SIZE as u64).to_le_bytes());
        header[16..24].copy_from_slice(&((USER_TEXT_BASE + FRAME_SIZE) as u64).to_le_bytes());
        let loaded = parse(&bytes, 2 * FRAME_SIZE, true).unwrap();
        assert_eq!(loaded.data.unwrap().base, USER_TEXT_BASE + FRAME_SIZE);
        assert!(parse(&bytes, 2 * FRAME_SIZE, false).is_none());

        bytes[start + 16..start + 24].copy_from_slice(&(USER_TEXT_BASE as u64).to_le_bytes());
        assert!(parse(&bytes, 2 * FRAME_SIZE, true).is_none());
    }
}
