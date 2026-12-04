//! Identify the native ELF and interpreter accepted by the minimal Linux root.

const ELF_HEADER_BYTES: usize = 64;
const PROGRAM_HEADER_BYTES: usize = 56;
const PT_LOAD: u32 = 1;
const PT_INTERP: u32 = 3;
pub const GLIBC_LOADER: &str = "/lib64/ld-linux-x86-64.so.2";

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Runtime {
    Static,
    Glibc,
}

pub fn runtime(image: &[u8]) -> Option<Runtime> {
    let machine = if cfg!(target_arch = "x86_64") {
        62
    } else if cfg!(target_arch = "riscv64") {
        243
    } else {
        return None;
    };
    let header = image.first_chunk::<ELF_HEADER_BYTES>()?;
    if !header.starts_with(b"\x7fELF\x02\x01\x01")
        || !matches!(half(header, 16), 2 | 3)
        || half(header, 18) != machine
        || usize::from(half(header, 52)) != ELF_HEADER_BYTES
        || usize::from(half(header, 54)) != PROGRAM_HEADER_BYTES
    {
        return None;
    }

    let start = file_offset(&header[32..40])?;
    let bytes = usize::from(half(header, 56)) * PROGRAM_HEADER_BYTES;
    let end = start.checked_add(bytes)?;
    let table = image
        .get(start..end)
        .filter(|_| start >= ELF_HEADER_BYTES)?;
    let (entries, _) = table.as_chunks::<PROGRAM_HEADER_BYTES>();
    let mut has_load = false;
    let mut runtime = Runtime::Static;
    for entry in entries {
        match u32::from_le_bytes(entry[..4].try_into().unwrap()) {
            PT_LOAD => has_load = true,
            PT_INTERP if machine == 62 && runtime == Runtime::Static => {
                let offset = file_offset(&entry[8..16])?;
                let length = file_offset(&entry[32..40])?;
                let path = image
                    .get(offset..offset.checked_add(length)?)?
                    .strip_suffix(b"\0")?;
                if path != GLIBC_LOADER.as_bytes() {
                    return None;
                }
                runtime = Runtime::Glibc;
            }
            PT_INTERP => return None,
            _ => {}
        }
    }
    has_load.then_some(runtime)
}

pub fn shared_runtime(image: &[u8]) -> Option<Runtime> {
    if image.get(16..18)? != 3u16.to_le_bytes() {
        return None;
    }
    runtime(image)
}

fn file_offset(bytes: &[u8]) -> Option<usize> {
    usize::try_from(u64::from_le_bytes(bytes.try_into().unwrap())).ok()
}

fn half(header: &[u8; ELF_HEADER_BYTES], offset: usize) -> u16 {
    u16::from_le_bytes(header[offset..offset + 2].try_into().unwrap())
}
