use clv_abi::agent::SHA256_BYTES;
pub(crate) use clv_abi::goal::RenameJournalFormat;
use core::num::NonZeroU64;

use super::{
    BOOT_FILES, DIRECTORY_COUNT, Directory, DirectoryId, GUEST_ONLY_FILE_NAME, LEGACY_FILE_COUNT,
    NAME_LIMIT, Name, Node, RamFs, Revision, WRITABLE_FILE_CAPACITY, WRITABLE_FILE_COUNT,
    WritableFile,
};

const LENGTH_BYTES: usize = size_of::<u16>();
const ENTRY_HEADER_BYTES: usize = 2 * LENGTH_BYTES;
const DIRECTORY_HEADER_BYTES: usize = 2;
const PAYLOAD_CAPACITY: usize = SHA256_BYTES
    + size_of::<u64>()
    + LENGTH_BYTES
    + 1
    + DIRECTORY_COUNT * (DIRECTORY_HEADER_BYTES + NAME_LIMIT)
    + WRITABLE_FILE_COUNT * (1 + ENTRY_HEADER_BYTES + NAME_LIMIT + WRITABLE_FILE_CAPACITY);
const _: () = assert!(DIRECTORY_COUNT <= u8::MAX as usize && NAME_LIMIT <= u8::MAX as usize);

const fn file_limit(format: RenameJournalFormat) -> usize {
    match format {
        RenameJournalFormat::ExtendedTree => WRITABLE_FILE_COUNT,
        _ => LEGACY_FILE_COUNT,
    }
}

pub(super) struct SavedFile {
    parent: DirectoryId,
    name: Name,
    contents: [u8; WRITABLE_FILE_CAPACITY],
    length: usize,
}

pub(super) struct FileEntry<'a> {
    pub(super) parent: DirectoryId,
    pub(super) name: &'a [u8],
    pub(super) contents: &'a [u8],
}

impl SavedFile {
    pub(super) fn entry(&self) -> FileEntry<'_> {
        FileEntry {
            parent: self.parent,
            name: self.name.as_bytes(),
            contents: &self.contents[..self.length],
        }
    }

    fn decode(
        parent: DirectoryId,
        name: &[u8],
        contents: &[u8],
        format: RenameJournalFormat,
    ) -> Option<Self> {
        // Earlier journal formats could own the name of the guest-only boot fixture.
        let legacy_fixture = !format.retains_saved_files() && name == GUEST_ONLY_FILE_NAME;
        if contents.len() > WRITABLE_FILE_CAPACITY
            || (!legacy_fixture && reserved_root_name(parent, name))
        {
            return None;
        }
        let mut file = Self {
            parent,
            name: Name::new(name)?,
            contents: [0; WRITABLE_FILE_CAPACITY],
            length: contents.len(),
        };
        file.contents[..file.length].copy_from_slice(contents);
        Some(file)
    }

    fn restore(&self, revision: Revision) -> WritableFile {
        WritableFile {
            parent: self.parent,
            name: self.name.clone(),
            contents: self.contents,
            length: self.length,
            linked: true,
            protection: super::FileProtection::Ordinary,
            last_modified: revision,
            references: 0,
        }
    }
}

pub(crate) struct SavedFiles {
    directories: [Option<Directory>; DIRECTORY_COUNT],
    files: [Option<SavedFile>; WRITABLE_FILE_COUNT],
    publication: Option<DurablePublication>,
}

pub(super) struct DurablePublication {
    pub(super) batch_digest: [u8; SHA256_BYTES],
    pub(super) revision: Option<NonZeroU64>,
}

impl SavedFiles {
    pub(crate) fn revision(&self) -> Option<NonZeroU64> {
        self.publication.as_ref().and_then(|saved| saved.revision)
    }

    pub(crate) fn decode(payload: &[u8], format: RenameJournalFormat) -> Option<Self> {
        let (publication, payload) = if format.records_batch_digest() {
            let (digest, files) = payload.split_first_chunk::<SHA256_BYTES>()?;
            let (revision, files) = if format.records_revision() {
                let (word, files) = files.split_first_chunk::<{ size_of::<u64>() }>()?;
                (Some(NonZeroU64::new(u64::from_le_bytes(*word))?), files)
            } else {
                (None, files)
            };
            (
                Some(DurablePublication {
                    batch_digest: *digest,
                    revision,
                }),
                files,
            )
        } else {
            (None, payload)
        };
        let mut files = [const { None }; WRITABLE_FILE_COUNT];
        let mut directories = [const { None }; DIRECTORY_COUNT];
        let (count, mut rest) = match format {
            RenameJournalFormat::Single => {
                let (name_len, body) = decode_length(payload)?;
                let (name, contents) = body.split_at_checked(name_len)?;
                files[0] = Some(SavedFile::decode(
                    DirectoryId::Root,
                    name,
                    contents,
                    format,
                )?);
                return Some(Self {
                    directories,
                    files,
                    publication,
                });
            }
            RenameJournalFormat::Pair => (2, payload),
            RenameJournalFormat::Snapshot
            | RenameJournalFormat::Tree
            | RenameJournalFormat::TreeWithDigest
            | RenameJournalFormat::TreeWithRevision
            | RenameJournalFormat::FullTree
            | RenameJournalFormat::ExtendedTree => decode_length(payload)?,
        };
        if count > file_limit(format) || (count == 0 && !format.records_batch_digest()) {
            return None;
        }
        if format.supports_directories() {
            (directories, rest) = decode_directories(rest)?;
        }
        for index in 0..count {
            let parent = if format.supports_directories() {
                let (&tag, remaining) = rest.split_first()?;
                rest = remaining;
                decode_parent(tag)
            } else {
                DirectoryId::Root
            };
            let (name_len, body) = decode_length(rest)?;
            let (content_len, body) = decode_length(body)?;
            let (name, body) = body.split_at_checked(name_len)?;
            let (contents, remaining) = body.split_at_checked(content_len)?;
            if files[..index]
                .iter()
                .flatten()
                .any(|file| file.parent == parent && file.name.as_bytes() == name)
                || directories
                    .iter()
                    .flatten()
                    .any(|dir| dir.parent == parent && dir.name.as_bytes() == name)
            {
                return None;
            }
            files[index] = Some(SavedFile::decode(parent, name, contents, format)?);
            rest = remaining;
        }
        if !rest.is_empty() {
            return None;
        }
        if format.supports_directories() {
            let parents = files.iter().flatten().map(|file| file.parent);
            let used = referenced_directories(&directories, parents)?;
            if !format.saves_empty_directories()
                && directories
                    .iter()
                    .zip(used)
                    .any(|(slot, used)| slot.is_some() != used)
            {
                return None;
            }
        }
        Some(Self {
            directories,
            files,
            publication,
        })
    }
}

fn reserved_root_name(parent: DirectoryId, name: &[u8]) -> bool {
    parent == DirectoryId::Root && BOOT_FILES.iter().any(|file| file.name == name)
}

fn decode_parent(tag: u8) -> DirectoryId {
    usize::from(tag)
        .checked_sub(1)
        .map_or(DirectoryId::Root, DirectoryId::Child)
}

fn encode_parent(parent: DirectoryId) -> u8 {
    match parent {
        DirectoryId::Root => 0,
        DirectoryId::Initrd => unreachable!("initrd is read-only"),
        DirectoryId::Child(index) => (index + 1) as u8,
    }
}

fn decode_directories(mut payload: &[u8]) -> Option<([Option<Directory>; DIRECTORY_COUNT], &[u8])> {
    let (&count, rest) = payload.split_first()?;
    payload = rest;
    let mut directories = [const { None }; DIRECTORY_COUNT];
    for slot in directories.get_mut(..usize::from(count))? {
        let (&[tag, length], rest) = payload.split_first_chunk::<DIRECTORY_HEADER_BYTES>()?;
        let (name, rest) = rest.split_at_checked(usize::from(length))?;
        payload = rest;
        if name.is_empty() {
            if tag != 0 {
                return None;
            }
            continue;
        }
        let parent = decode_parent(tag);
        if reserved_root_name(parent, name) {
            return None;
        }
        *slot = Some(Directory {
            parent,
            name: Name::new(name)?,
        });
    }
    for (index, directory) in directories.iter().enumerate() {
        let Some(directory) = directory else { continue };
        if directories[..index].iter().flatten().any(|other| {
            directory.parent == other.parent && directory.name.as_bytes() == other.name.as_bytes()
        }) {
            return None;
        }
    }
    // Full-tree journals can retain empty directories. Validate their ancestry
    // even when no saved file refers to them.
    referenced_directories(
        &directories,
        directories.iter().flatten().map(|dir| dir.parent),
    )?;
    Some((directories, payload))
}

fn referenced_directories(
    directories: &[Option<Directory>; DIRECTORY_COUNT],
    parents: impl Iterator<Item = DirectoryId>,
) -> Option<[bool; DIRECTORY_COUNT]> {
    let mut used = [false; DIRECTORY_COUNT];
    for mut parent in parents {
        // A chain that needs more steps has a cycle.
        for _ in 0..directories.len() {
            let DirectoryId::Child(index) = parent else {
                break;
            };
            parent = directories.get(index)?.as_ref()?.parent;
            used[index] = true;
        }
        if parent != DirectoryId::Root {
            return None;
        }
    }
    Some(used)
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
        fs: &RamFs,
        files: impl Iterator<Item = FileEntry<'a>> + Clone,
        format: RenameJournalFormat,
        publication: Option<&DurablePublication>,
    ) -> Self {
        debug_assert_eq!(format.records_batch_digest(), publication.is_some());
        debug_assert_eq!(
            format.records_revision(),
            publication.is_some_and(|saved| saved.revision.is_some())
        );
        let header_bytes = if format == RenameJournalFormat::Single {
            LENGTH_BYTES
        } else {
            ENTRY_HEADER_BYTES
        };
        let mut bytes = [0; PAYLOAD_CAPACITY];
        let mut count_offset = 0;
        if let Some(saved) = publication {
            bytes[..SHA256_BYTES].copy_from_slice(&saved.batch_digest);
            count_offset = SHA256_BYTES;
            if let Some(revision) = saved.revision {
                count_offset += size_of::<u64>();
                bytes[SHA256_BYTES..count_offset].copy_from_slice(&revision.get().to_le_bytes());
            }
        }
        let mut length = count_offset + usize::from(format.retains_saved_files()) * LENGTH_BYTES;
        if format.supports_directories() {
            length += encode_directories(fs, files.clone(), format, &mut bytes[length..]);
        }
        let mut count = 0u16;
        for FileEntry {
            parent,
            name,
            contents,
        } in files
        {
            if format.supports_directories() {
                bytes[length] = encode_parent(parent);
                length += 1;
            } else {
                debug_assert!(parent == DirectoryId::Root);
            }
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
        if format.retains_saved_files() {
            bytes[count_offset..count_offset + LENGTH_BYTES].copy_from_slice(&count.to_le_bytes());
        }
        Self { bytes, length }
    }

    pub(crate) fn payload(&self) -> &[u8] {
        &self.bytes[..self.length]
    }
}

fn encode_directories<'a>(
    fs: &RamFs,
    files: impl Iterator<Item = FileEntry<'a>>,
    format: RenameJournalFormat,
    bytes: &mut [u8],
) -> usize {
    let parents = files.map(|file| file.parent);
    let mut used = referenced_directories(&fs.directories, parents)
        .expect("live and pinned directory chains reach root");
    if format.saves_empty_directories() {
        for (used, saved) in used.iter_mut().zip(fs.durable_directories) {
            *used |= saved;
        }
    }
    let count = used
        .iter()
        .rposition(|&used| used)
        .map_or(0, |last| last + 1);
    bytes[0] = count as u8;
    let mut length = 1;
    for (index, used) in used.into_iter().take(count).enumerate() {
        let (parent, name) = if used {
            let directory = fs.directories[index]
                .as_ref()
                .expect("saved directory is pinned");
            (encode_parent(directory.parent), directory.name.as_bytes())
        } else {
            (0, &[][..])
        };
        bytes[length..length + DIRECTORY_HEADER_BYTES].copy_from_slice(&[parent, name.len() as u8]);
        length += DIRECTORY_HEADER_BYTES;
        bytes[length..length + name.len()].copy_from_slice(name);
        length += name.len();
    }
    length
}

impl RamFs {
    pub(crate) fn set_durable_format(&mut self, format: RenameJournalFormat) {
        self.writable_file_limit = file_limit(format);
    }

    /// Called on the fresh filesystem before the first user task runs.
    pub(crate) fn restore_durable_files(&mut self, saved: SavedFiles, format: RenameJournalFormat) {
        if let Some(revision) = saved.publication.as_ref().and_then(|saved| saved.revision) {
            self.revision = Revision(revision.get());
        }
        self.durable_publication = saved.publication;
        self.directories = saved.directories;
        if format.saves_empty_directories() {
            self.durable_directories = self.directories.each_ref().map(Option::is_some);
        }
        for (index, file) in saved.files.into_iter().flatten().enumerate() {
            self.writable[index] = Some(file.restore(self.revision));
            self.set_durable_file(index, file);
        }
    }

    pub(crate) fn durable_batch(&self) -> Option<(&[u8; SHA256_BYTES], Option<NonZeroU64>)> {
        self.durable_publication
            .as_ref()
            .map(|saved| (&saved.batch_digest, saved.revision))
    }

    pub(super) fn can_save_file(
        &self,
        index: usize,
        parent: DirectoryId,
        format: RenameJournalFormat,
    ) -> bool {
        (parent == DirectoryId::Root
            || (format.supports_directories() && self.can_save_tree_directory(parent)))
            && (format.retains_saved_files()
                || self.durable_files.iter().all(Option::is_none)
                || self.durable_files[index].is_some())
    }

    fn can_save_tree_directory(&self, mut directory: DirectoryId) -> bool {
        while let DirectoryId::Child(index) = directory {
            let Some(entry) = self.directories[index].as_ref() else {
                return false;
            };
            if self
                .saved_name_owner(entry.parent, entry.name.as_bytes())
                .is_some()
            {
                return false;
            }
            directory = entry.parent;
        }
        true
    }

    pub(super) fn conflicts_with_saved_names<'a>(
        &self,
        changes: impl Iterator<Item = (usize, &'a Name)> + Clone,
    ) -> bool {
        changes.clone().any(|(index, name)| {
            let parent = self.writable[index]
                .as_ref()
                .expect("validated file source")
                .parent;
            self.saved_name_owner(parent, name.as_bytes())
                .is_some_and(|owner| !changes.clone().any(|(index, _)| index == owner))
        })
    }

    pub(super) fn saved_name_owner(&self, parent: DirectoryId, name: &[u8]) -> Option<usize> {
        self.durable_files.iter().position(|file| {
            file.as_ref()
                .is_some_and(|file| file.parent == parent && file.name.as_bytes() == name)
        })
    }

    pub(super) fn durable_directory_in_use(&self, directory: DirectoryId) -> bool {
        matches!(directory, DirectoryId::Child(index) if self.durable_directories[index])
            || self
                .durable_files
                .iter()
                .flatten()
                .any(|file| file.parent == directory)
    }

    pub(super) fn retain_durable_directories(&mut self) {
        let parents = self.durable_files.iter().flatten().map(|file| file.parent);
        let referenced = referenced_directories(&self.directories, parents)
            .expect("saved directory chains reach root");
        for (saved, referenced) in self.durable_directories.iter_mut().zip(referenced) {
            *saved |= referenced;
        }
    }

    pub(super) fn capture_durable_file(&mut self, index: usize) {
        let file = self.writable[index]
            .as_ref()
            .expect("validated file source");
        let saved = SavedFile {
            parent: file.parent,
            name: file.name.clone(),
            contents: file.contents,
            length: file.length,
        };
        self.set_durable_file(index, saved);
    }

    pub(super) fn remove_durable_file(&mut self, index: usize) {
        if self.durable_files[index].take().is_some() {
            self.release(Node::WritableFile(index));
        }
    }

    fn set_durable_file(&mut self, index: usize, file: SavedFile) {
        if self.durable_files[index].replace(file).is_none() {
            // Keep the index reserved if an ordinary unlink removes the saved file.
            self.retain(Node::WritableFile(index));
        }
    }
}
