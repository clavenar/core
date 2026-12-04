const MAGIC: &[u8] = b"070701";
const HEADER_BYTES: usize = 6 + 13 * 8;
const FILE_TYPE: usize = 0o170000;
const REGULAR_FILE: usize = 0o100000;
const DIRECTORY: usize = 0o040000;

pub fn is_newc(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC)
}

/// Finds unique regular files in one uncompressed newc archive.
///
/// The parser walks the complete archive before returning any payload.
/// Unknown names are skipped and paths are never used for filesystem lookup.
pub fn regular_files<'a, const N: usize>(
    archive: &'a [u8],
    names: [&[u8]; N],
) -> Option<[Option<&'a [u8]>; N]> {
    let mut files = [None; N];
    scan(archive, |entry| {
        if let Some(slot) = names.iter().position(|&wanted| entry.name == wanted) {
            if !entry.is_regular() || files[slot].is_some() {
                return None;
            }
            files[slot] = Some(entry.contents);
        }
        Some(())
    })?;
    Some(files)
}

pub struct Entry<'a> {
    pub name: &'a [u8],
    pub contents: &'a [u8],
    pub links: usize,
    mode: usize,
}

impl Entry<'_> {
    pub fn is_regular(&self) -> bool {
        self.mode & FILE_TYPE == REGULAR_FILE
    }

    pub fn is_directory(&self) -> bool {
        self.mode & FILE_TYPE == DIRECTORY
    }
}

/// Visits normalized entries in one uncompressed archive.
/// A failed scan invalidates any results collected by the caller.
pub fn scan<'a>(archive: &'a [u8], visit: impl FnMut(Entry<'a>) -> Option<()>) -> Option<()> {
    scan_entries(archive, visit, false)
}

/// Visits a complete archive with an explicit TRAILER!!! entry.
pub fn scan_complete<'a>(
    archive: &'a [u8],
    visit: impl FnMut(Entry<'a>) -> Option<()>,
) -> Option<()> {
    scan_entries(archive, visit, true)
}

/// Collects a bounded list of single-link regular members from a complete archive.
pub fn regular_members<const N: usize>(archive: &[u8]) -> Option<[Option<Entry<'_>>; N]> {
    let mut files = [const { None }; N];
    let mut slots = files.iter_mut();
    scan_complete(archive, |entry| {
        if !entry.is_regular() || entry.links != 1 {
            return None;
        }
        *slots.next()? = Some(entry);
        Some(())
    })?;
    Some(files)
}

fn scan_entries<'a>(
    mut archive: &'a [u8],
    mut visit: impl FnMut(Entry<'a>) -> Option<()>,
    require_trailer: bool,
) -> Option<()> {
    loop {
        if archive.is_empty() || (archive[0] == 0 && archive.iter().all(|&byte| byte == 0)) {
            return (!require_trailer).then_some(());
        }
        let (_, words) = archive.get(..HEADER_BYTES)?.split_at(MAGIC.len());
        if !is_newc(archive) {
            return None;
        }
        let mut fields = [0; 13];
        for (field, digits) in fields.iter_mut().zip(words.as_chunks::<8>().0) {
            *field = hex_word(digits)?;
        }
        let [_, mode, _, _, links, _, size, _, _, _, _, name_size, check] = fields;
        if check != 0 {
            return None;
        }
        let name_end = HEADER_BYTES.checked_add(name_size)?;
        let name = archive.get(HEADER_BYTES..name_end)?;
        let (name, padding) = name.split_at(name.iter().position(|&byte| byte == 0)?);
        if name.is_empty() || padding.iter().any(|&byte| byte != 0) {
            return None;
        }
        let data = aligned_tail(archive, name_end)?;
        let body = data.get(..size)?;
        archive = aligned_tail(data, size)?;
        if name == b"TRAILER!!!" {
            return (body.is_empty() && archive.iter().all(|&byte| byte == 0)).then_some(());
        }
        let name = name.strip_prefix(b"./").unwrap_or(name);
        visit(Entry {
            name,
            contents: body,
            mode,
            links,
        })?;
    }
}

fn aligned_tail(bytes: &[u8], offset: usize) -> Option<&[u8]> {
    let end = offset.checked_next_multiple_of(4)?.min(bytes.len());
    bytes
        .get(offset..end)?
        .iter()
        .all(|&byte| byte == 0)
        .then(|| &bytes[end..])
}

fn hex_word(bytes: &[u8; 8]) -> Option<usize> {
    bytes.iter().try_fold(0, |value, &byte| {
        Some(value * 16 + char::from(byte).to_digit(16)? as usize)
    })
}
