use clv_abi::goal::MAX_GOAL_RENAMES;

use super::{
    BOOT_FILES, DirectoryId, GUEST_ONLY_FILE_NAME, NAME_LIMIT, Name, Node, RamFs,
    WRITABLE_FILE_CAPACITY, WRITABLE_FILE_COUNT, WritableFile,
};

const LENGTH_BYTES: usize = size_of::<u16>();
const ENTRY_HEADER_BYTES: usize = 2 * LENGTH_BYTES;
const PAYLOAD_CAPACITY: usize =
    LENGTH_BYTES + WRITABLE_FILE_COUNT * (ENTRY_HEADER_BYTES + NAME_LIMIT + WRITABLE_FILE_CAPACITY);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum RenameJournalFormat {
    Single,
    Pair,
    Snapshot,
}

impl RenameJournalFormat {
    pub(crate) fn accepts_batch(self, count: usize) -> bool {
        match self {
            Self::Single => count == 1,
            Self::Pair => count == 2,
            Self::Snapshot => (1..=MAX_GOAL_RENAMES).contains(&count),
        }
    }
}

pub(super) struct SavedFile {
    name: Name,
    contents: [u8; WRITABLE_FILE_CAPACITY],
    length: usize,
}

impl SavedFile {
    pub(super) fn entry(&self) -> (&[u8], &[u8]) {
        (self.name.as_bytes(), &self.contents[..self.length])
    }

    fn decode(name: &[u8], contents: &[u8], format: RenameJournalFormat) -> Option<Self> {
        // Earlier journal formats could own the name of the guest-only boot fixture.
        let legacy_fixture =
            format != RenameJournalFormat::Snapshot && name == GUEST_ONLY_FILE_NAME;
        if contents.len() > WRITABLE_FILE_CAPACITY
            || (!legacy_fixture && BOOT_FILES.iter().any(|file| file.name == name))
        {
            return None;
        }
        let mut file = Self {
            name: Name::new(name)?,
            contents: [0; WRITABLE_FILE_CAPACITY],
            length: contents.len(),
        };
        file.contents[..file.length].copy_from_slice(contents);
        Some(file)
    }

    fn restore(&self) -> WritableFile {
        WritableFile {
            parent: DirectoryId::Root,
            name: self.name.clone(),
            contents: self.contents,
            length: self.length,
            linked: true,
            requires_guest_only: false,
            references: 0,
        }
    }
}

pub(crate) struct SavedFiles {
    files: [Option<SavedFile>; WRITABLE_FILE_COUNT],
}

impl SavedFiles {
    pub(crate) fn decode(payload: &[u8], format: RenameJournalFormat) -> Option<Self> {
        let mut files = [const { None }; WRITABLE_FILE_COUNT];
        let (count, mut rest) = match format {
            RenameJournalFormat::Single => {
                let (name_len, body) = decode_length(payload)?;
                let (name, contents) = body.split_at_checked(name_len)?;
                files[0] = Some(SavedFile::decode(name, contents, format)?);
                return Some(Self { files });
            }
            RenameJournalFormat::Pair => (2, payload),
            RenameJournalFormat::Snapshot => decode_length(payload)?,
        };
        if !(1..=files.len()).contains(&count) {
            return None;
        }
        for index in 0..count {
            let (name_len, body) = decode_length(rest)?;
            let (content_len, body) = decode_length(body)?;
            let (name, body) = body.split_at_checked(name_len)?;
            let (contents, remaining) = body.split_at_checked(content_len)?;
            if files[..index]
                .iter()
                .flatten()
                .any(|file| file.name.as_bytes() == name)
            {
                return None;
            }
            files[index] = Some(SavedFile::decode(name, contents, format)?);
            rest = remaining;
        }
        rest.is_empty().then_some(Self { files })
    }
}

fn decode_length(bytes: &[u8]) -> Option<(usize, &[u8])> {
    let (length, rest) = bytes.split_first_chunk::<LENGTH_BYTES>()?;
    Some((usize::from(u16::from_le_bytes(*length)), rest))
}

pub(crate) struct EncodedFiles {
    bytes: [u8; PAYLOAD_CAPACITY],
    length: usize,
}

impl EncodedFiles {
    pub(super) fn new<'a>(
        files: impl Iterator<Item = (&'a [u8], &'a [u8])>,
        format: RenameJournalFormat,
    ) -> Self {
        let header_bytes = if format == RenameJournalFormat::Single {
            LENGTH_BYTES
        } else {
            ENTRY_HEADER_BYTES
        };
        let mut bytes = [0; PAYLOAD_CAPACITY];
        let mut length = if format == RenameJournalFormat::Snapshot {
            LENGTH_BYTES
        } else {
            0
        };
        let mut count = 0u16;
        for (name, contents) in files {
            let entry_len = header_bytes + name.len() + contents.len();
            let (header, data) = bytes[length..length + entry_len].split_at_mut(header_bytes);
            header[..LENGTH_BYTES].copy_from_slice(&(name.len() as u16).to_le_bytes());
            if format != RenameJournalFormat::Single {
                header[LENGTH_BYTES..].copy_from_slice(&(contents.len() as u16).to_le_bytes());
            }
            let (basename, stored) = data.split_at_mut(name.len());
            basename.copy_from_slice(name);
            stored.copy_from_slice(contents);
            length += entry_len;
            count += 1;
        }
        if format == RenameJournalFormat::Snapshot {
            bytes[..LENGTH_BYTES].copy_from_slice(&count.to_le_bytes());
        }
        Self { bytes, length }
    }

    pub(crate) fn payload(&self) -> &[u8] {
        &self.bytes[..self.length]
    }
}

impl RamFs {
    /// Called on the fresh filesystem before the first user task runs.
    pub(crate) fn restore_durable_files(&mut self, saved: SavedFiles) {
        for (index, file) in saved.files.into_iter().flatten().enumerate() {
            self.writable[index] = Some(file.restore());
            self.set_durable_file(index, file);
        }
    }

    pub(super) fn can_save_file(
        &self,
        index: usize,
        parent: DirectoryId,
        format: RenameJournalFormat,
    ) -> bool {
        parent == DirectoryId::Root
            && (format == RenameJournalFormat::Snapshot
                || self.durable_files.iter().all(Option::is_none)
                || self.durable_files[index].is_some())
    }

    pub(super) fn conflicts_with_saved_names(
        &self,
        changes: &[Option<(usize, Name)>; MAX_GOAL_RENAMES],
    ) -> bool {
        self.durable_files.iter().enumerate().any(|(index, file)| {
            file.as_ref().is_some_and(|file| {
                !changes
                    .iter()
                    .flatten()
                    .any(|(changed, _)| *changed == index)
                    && changes
                        .iter()
                        .flatten()
                        .any(|(_, name)| name.as_bytes() == file.name.as_bytes())
            })
        })
    }

    pub(super) fn capture_durable_file(&mut self, index: usize) {
        let file = self.writable[index]
            .as_ref()
            .expect("validated rename source");
        let saved = SavedFile {
            name: file.name.clone(),
            contents: file.contents,
            length: file.length,
        };
        self.set_durable_file(index, saved);
    }

    fn set_durable_file(&mut self, index: usize, file: SavedFile) {
        if self.durable_files[index].replace(file).is_none() {
            // Keep the index reserved if an ordinary unlink removes the saved file.
            self.retain(Node::WritableFile(index));
        }
    }
}
