use clv_abi::LaunchParent;
use clv_abi::audit::{
    EncodedPublicationRecord, PublicationOutcome, PublicationRecord, PublishedFileChange,
    RenameDenial,
};
use clv_abi::goal::{
    FILE_CHANGE_DIFF_MAX_BYTES, FILE_REPLACEMENT_MAX_BYTES, FileChange, FileChangeDiff,
    MAX_GOAL_RENAMES, PublicationError, RENAME_DIFF_MAX_BYTES, RenameOptions, RenameText,
};

use super::durable::{EncodedFiles, FileEntry, RenameJournalFormat};
use super::{
    CWD_PATH_CAPACITY, DirectoryId, NAME_LIMIT, Name, Node, RamFs, Revision, TaskFs,
    WRITABLE_FILE_CAPACITY, WritableFile,
};

const SOURCE_CAPACITY: usize = CWD_PATH_CAPACITY + 1 + NAME_LIMIT;
const DIFF_CAPACITY: usize = SOURCE_CAPACITY + FILE_REPLACEMENT_MAX_BYTES;
const _: () = assert!(SOURCE_CAPACITY + NAME_LIMIT <= RENAME_DIFF_MAX_BYTES);
const _: () = assert!(DIFF_CAPACITY <= FILE_CHANGE_DIFF_MAX_BYTES);
const _: () = assert!(FILE_REPLACEMENT_MAX_BYTES == WRITABLE_FILE_CAPACITY);

#[derive(Clone, Copy)]
pub(crate) struct DurableRename {
    pub(crate) format: RenameJournalFormat,
    pub(crate) count: usize,
}

pub(crate) struct RenamePolicy {
    // RamFS refuses rmdir on this directory for the lifetime of the owning goal.
    pub(crate) directory: DirectoryId,
    preserved_files: [Option<PreservedFile>; MAX_GOAL_RENAMES],
    required_text: Option<RenameText>,
    durable: Option<DurableRename>,
}

impl RenamePolicy {
    pub(crate) fn capture(
        caller: &TaskFs,
        fs: &mut RamFs,
        options: RenameOptions,
        durable: Option<DurableRename>,
    ) -> Option<Self> {
        let directory = match options.directory {
            None => DirectoryId::Root,
            Some(fd) => caller.directory_for_handle(fd)?,
        };
        if durable.is_some_and(|durable| durable.format != RenameJournalFormat::Tree)
            && directory != DirectoryId::Root
        {
            return None;
        }
        let mut preserved_files = [const { None }; MAX_GOAL_RENAMES];
        for (input, fd) in preserved_files.iter_mut().zip(options.preserve_files) {
            if let Some(fd) = fd {
                *input = Some(PreservedFile::capture(fs, caller.node_for_handle(fd)?)?);
            }
        }
        if let [Some(first), Some(second)] = &preserved_files
            && first.file_index == second.file_index
        {
            return None;
        }
        // Retain the files only after every descriptor and identity has been checked.
        for input in preserved_files.iter().flatten() {
            fs.retain(Node::WritableFile(input.file_index));
        }
        Some(Self {
            directory,
            preserved_files,
            required_text: options.required_text,
            durable,
        })
    }

    fn allows(&self, fs: &RamFs, index: usize, parent: DirectoryId) -> bool {
        self.directory.contains(fs, parent)
            && self
                .durable
                .is_none_or(|durable| fs.can_save_file(index, parent, durable.format))
    }

    pub(crate) fn release_inputs(&mut self, fs: &mut RamFs) {
        for input in self.preserved_files.iter_mut().filter_map(Option::take) {
            fs.release(Node::WritableFile(input.file_index));
        }
    }
}

/// The input object and its exact contents at goal creation.
struct PreservedFile {
    file_index: usize,
    contents: [u8; WRITABLE_FILE_CAPACITY],
    length: usize,
}

impl PreservedFile {
    fn capture(fs: &RamFs, node: Node) -> Option<Self> {
        let (file_index, file) = fs.rename_source(node)?;
        Some(Self {
            file_index,
            contents: file.contents,
            length: file.length,
        })
    }

    fn matches(&self, file: &WritableFile) -> bool {
        self.contents[..self.length] == file.contents[..file.length]
    }
}

/// A retained file and the names captured when this rename was staged.
pub(crate) struct StagedFileChange {
    file_index: usize,
    caller: LaunchParent,
    parent: DirectoryId,
    base: Revision,
    bytes: [u8; DIFF_CAPACITY],
    source_len: usize,
    payload_len: usize,
    replacement: bool,
}

impl StagedFileChange {
    pub(crate) fn from_file_grant(&self) -> bool {
        matches!(self.caller, LaunchParent::Agent(_))
    }

    pub(super) fn staged_by(&self, source: Node, child: usize) -> bool {
        self.caller == LaunchParent::Agent(child) && source == Node::WritableFile(self.file_index)
    }

    pub(crate) fn base_revision(&self) -> u64 {
        self.base.0
    }

    pub(crate) fn is_replacement(&self) -> bool {
        self.replacement
    }

    pub(crate) fn diff(&self) -> FileChangeDiff<'_> {
        let length = self.source_len + self.payload_len;
        let (source, payload) = self.bytes[self.bytes.len() - length..].split_at(self.source_len);
        let change = if self.replacement {
            FileChange::Replace(payload)
        } else {
            FileChange::Rename(payload)
        };
        FileChangeDiff { source, change }
    }

    pub(crate) fn publication_record(
        &self,
        fs: &RamFs,
        outcome: PublicationOutcome,
    ) -> EncodedPublicationRecord {
        let diff = self.diff();
        PublicationRecord {
            outcome,
            base_revision: self.base_revision(),
            revision: fs.revision.0,
            source: diff.source,
            change: match diff.change {
                FileChange::Rename(name) => PublishedFileChange::Rename(name),
                FileChange::Replace(bytes) => PublishedFileChange::Replace {
                    length: bytes.len(),
                },
            },
        }
        .encode()
        .expect("a staged file change and its decision fit the audit record")
    }

    pub(crate) fn discard(self, fs: &mut RamFs) {
        fs.release(Node::WritableFile(self.file_index));
    }

    fn checked_contents<'a>(&self, fs: &'a RamFs) -> Result<&'a [u8], PublicationError> {
        let old_name = self
            .diff()
            .source
            .rsplit(|&byte| byte == b'/')
            .next()
            .ok_or(PublicationError::Unavailable)?;
        let source = Node::WritableFile(self.file_index);
        if fs.revision != self.base || fs.lookup(self.parent, old_name) != Some(source) {
            return Err(PublicationError::Conflict);
        }
        let (_, file) = fs
            .rename_source(source)
            .ok_or(PublicationError::PostconditionFailed)?;
        Ok(&file.contents[..file.length])
    }

    fn checked_target(
        &self,
        fs: &RamFs,
        required_text: Option<&RenameText>,
    ) -> Result<Name, PublicationError> {
        let FileChange::Rename(new_name) = self.diff().change else {
            return Err(PublicationError::Unavailable);
        };
        let contents = self.checked_contents(fs)?;
        if fs.lookup(self.parent, new_name).is_some() {
            return Err(PublicationError::Conflict);
        }
        check_required_text(contents, required_text)?;
        Name::new(new_name).ok_or(PublicationError::Unavailable)
    }

    pub(crate) fn destination(&self) -> Option<&[u8]> {
        match self.diff().change {
            FileChange::Rename(name) => Some(name),
            FileChange::Replace(_) => None,
        }
    }
}

fn check_required_text(
    contents: &[u8],
    required_text: Option<&RenameText>,
) -> Result<(), PublicationError> {
    if let Some(text) = required_text.map(RenameText::as_bytes)
        && !contents.windows(text.len()).any(|window| window == text)
    {
        return Err(PublicationError::PostconditionFailed);
    }
    Ok(())
}

/// A nonempty set of file changes against one RamFS revision.
pub(crate) struct StagedFileChanges {
    first: StagedFileChange,
    second: Option<StagedFileChange>,
}

pub(crate) enum PreparedFileChanges {
    Renames(PreparedRenames),
    Replacement(PreparedReplacement),
}

impl PreparedFileChanges {
    pub(crate) fn durable_files(&self, fs: &RamFs) -> Option<EncodedFiles> {
        match self {
            Self::Renames(renames) => renames.durable_files(fs),
            Self::Replacement(_) => None,
        }
    }

    pub(crate) fn publish(self, fs: &mut RamFs) {
        match self {
            Self::Renames(renames) => renames.publish(fs),
            Self::Replacement(replacement) => {
                debug_assert!(fs.revision.next() == Some(replacement.revision));
                let file = fs.writable[replacement.file_index]
                    .as_mut()
                    .expect("validated replacement source");
                file.contents = replacement.contents;
                file.length = replacement.length;
                fs.revision = replacement.revision;
            }
        }
    }
}

pub(crate) struct PreparedReplacement {
    file_index: usize,
    revision: Revision,
    contents: [u8; FILE_REPLACEMENT_MAX_BYTES],
    length: usize,
}

pub(crate) struct PreparedRenames {
    names: [Option<(usize, Name)>; MAX_GOAL_RENAMES],
    revision: Revision,
    durable_format: Option<RenameJournalFormat>,
}

impl PreparedRenames {
    pub(crate) fn durable_files(&self, fs: &RamFs) -> Option<EncodedFiles> {
        let format = self.durable_format?;
        if format.retains_saved_files() {
            let files = fs
                .durable_files
                .iter()
                .enumerate()
                .filter_map(|(index, saved)| {
                    let change = self
                        .names
                        .iter()
                        .flatten()
                        .find(|(changed, _)| *changed == index);
                    if let Some((_, name)) = change {
                        Some(renamed_entry(fs, index, name))
                    } else {
                        // Unrelated live writes and unlinks never become part of this commit.
                        saved.as_ref().map(|file| file.entry())
                    }
                });
            return Some(EncodedFiles::new(fs, files, format));
        }
        let files = self
            .names
            .iter()
            .flatten()
            .map(|(index, name)| renamed_entry(fs, *index, name));
        Some(EncodedFiles::new(fs, files, format))
    }

    pub(crate) fn publish(self, fs: &mut RamFs) {
        // The owner holds the RamFS revision stable from preparation through publication.
        debug_assert!(fs.revision.next() == Some(self.revision));
        for (index, name) in self.names.into_iter().flatten() {
            fs.writable[index]
                .as_mut()
                .expect("validated rename source")
                .name = name;
            if self.durable_format.is_some() {
                fs.capture_durable_file(index);
            }
        }
        fs.revision = self.revision;
    }
}

fn renamed_entry<'a>(fs: &'a RamFs, index: usize, name: &'a Name) -> FileEntry<'a> {
    let file = fs.writable[index]
        .as_ref()
        .expect("validated rename source");
    FileEntry {
        parent: file.parent,
        name: name.as_bytes(),
        contents: &file.contents[..file.length],
    }
}

impl StagedFileChanges {
    pub(crate) fn new(first: StagedFileChange) -> Self {
        Self {
            first,
            second: None,
        }
    }

    pub(crate) fn len(&self) -> usize {
        1 + usize::from(self.second.is_some())
    }

    pub(crate) fn change_counts(&self) -> (usize, usize) {
        let replacements = self.iter().filter(|change| change.is_replacement()).count();
        (self.len() - replacements, replacements)
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &StagedFileChange> {
        core::iter::once(&self.first).chain(self.second.as_ref())
    }

    pub(crate) fn base_revision(&self) -> u64 {
        self.first.base_revision()
    }

    pub(crate) fn append(
        &mut self,
        fs: &mut RamFs,
        rename: StagedFileChange,
    ) -> Result<(), RenameDenial> {
        if let Err(reason) = self.check_append(&rename) {
            rename.discard(fs);
            return Err(reason);
        }
        self.second = Some(rename);
        Ok(())
    }

    fn check_append(&self, rename: &StagedFileChange) -> Result<(), RenameDenial> {
        if self.second.is_some() || self.first.is_replacement() || rename.is_replacement() {
            return Err(RenameDenial::AlreadyStaged);
        }
        if self.first.base != rename.base {
            return Err(RenameDenial::BaseChanged);
        }
        if self.first.file_index == rename.file_index {
            return Err(RenameDenial::SourceAlreadyStaged);
        }
        if self.first.parent == rename.parent && self.first.destination() == rename.destination() {
            return Err(RenameDenial::DestinationAlreadyStaged);
        }
        Ok(())
    }

    pub(crate) fn discard(self, fs: &mut RamFs) {
        self.first.discard(fs);
        if let Some(second) = self.second {
            second.discard(fs);
        }
    }

    pub(crate) fn prepare(
        &self,
        fs: &RamFs,
        policy: &RenamePolicy,
    ) -> Result<PreparedFileChanges, PublicationError> {
        if let FileChange::Replace(contents) = self.first.diff().change {
            return self.prepare_replacement(fs, policy, contents);
        }
        let mut names = [const { None }; MAX_GOAL_RENAMES];
        for (slot, rename) in names.iter_mut().zip(self.iter()) {
            *slot = Some((
                rename.file_index,
                rename.checked_target(fs, policy.required_text.as_ref())?,
            ));
        }
        if policy
            .durable
            .is_some_and(|durable| self.len() != durable.count)
            || self
                .iter()
                .any(|rename| !policy.allows(fs, rename.file_index, rename.parent))
        {
            return Err(PublicationError::PostconditionFailed);
        }
        let durable_format = policy.durable.map(|durable| durable.format);
        if durable_format.is_some_and(RenameJournalFormat::retains_saved_files)
            && fs.conflicts_with_saved_names(&names)
        {
            return Err(PublicationError::Conflict);
        }
        for input in policy.preserved_files.iter().flatten() {
            let includes_input = self
                .iter()
                .any(|rename| rename.file_index == input.file_index);
            let file = fs.writable[input.file_index].as_ref();
            if !includes_input || !file.is_some_and(|file| input.matches(file)) {
                return Err(PublicationError::PostconditionFailed);
            }
        }
        let revision = fs.revision.next().ok_or(PublicationError::Unavailable)?;
        Ok(PreparedFileChanges::Renames(PreparedRenames {
            names,
            revision,
            durable_format,
        }))
    }

    fn prepare_replacement(
        &self,
        fs: &RamFs,
        policy: &RenamePolicy,
        contents: &[u8],
    ) -> Result<PreparedFileChanges, PublicationError> {
        let original = self.first.checked_contents(fs)?;
        let file_index = self.first.file_index;
        if policy.durable.is_some() || !policy.allows(fs, file_index, self.first.parent) {
            return Err(PublicationError::PostconditionFailed);
        }
        check_required_text(contents, policy.required_text.as_ref())?;
        for input in policy.preserved_files.iter().flatten() {
            if input.file_index != file_index
                || input.contents[..input.length] != *original
                || original != contents
            {
                return Err(PublicationError::PostconditionFailed);
            }
        }
        let revision = fs.revision.next().ok_or(PublicationError::Unavailable)?;
        let mut bytes = [0; FILE_REPLACEMENT_MAX_BYTES];
        bytes[..contents.len()].copy_from_slice(contents);
        Ok(PreparedFileChanges::Replacement(PreparedReplacement {
            file_index,
            revision,
            contents: bytes,
            length: contents.len(),
        }))
    }

    pub(crate) fn check(&self, fs: &RamFs, policy: &RenamePolicy) -> Result<(), PublicationError> {
        self.prepare(fs, policy).map(|_| ())
    }
}

impl RamFs {
    pub(super) fn stage_file_change(
        &mut self,
        source: Node,
        change: FileChange<'_>,
        policy: &RenamePolicy,
        caller: LaunchParent,
    ) -> Result<StagedFileChange, RenameDenial> {
        let (index, file) = self
            .rename_source(source)
            .ok_or(RenameDenial::InvalidSource)?;
        if !policy.allows(self, index, file.parent) {
            return Err(RenameDenial::OutsideRenameScope);
        }
        let (payload, replacement) = match change {
            FileChange::Rename(new_name) => {
                if !Name::valid(new_name) {
                    return Err(RenameDenial::InvalidBasename);
                }
                let saved_conflict = policy.durable.is_some_and(|durable| {
                    durable.format.retains_saved_files()
                        && durable.count == 1
                        && self
                            .saved_name_owner(file.parent, new_name)
                            .is_some_and(|owner| owner != index)
                });
                if saved_conflict || self.lookup(file.parent, new_name).is_some() {
                    return Err(RenameDenial::DestinationExists);
                }
                (new_name, false)
            }
            FileChange::Replace(contents) => {
                if policy.durable.is_some() || contents.len() > FILE_REPLACEMENT_MAX_BYTES {
                    return Err(RenameDenial::InvalidBuffer);
                }
                (contents, true)
            }
        };
        let mut bytes = [0; DIFF_CAPACITY];
        let parent = file.parent;
        let (path, destination) = bytes.split_at_mut(DIFF_CAPACITY - payload.len());
        destination.copy_from_slice(payload);
        // absolute_path writes backwards so the source directly precedes the payload.
        let source_len = self
            .absolute_path(parent, Some(file.name.as_bytes()), path)
            .ok_or(RenameDenial::InvalidSource)?
            .len();
        self.retain(source);
        Ok(StagedFileChange {
            file_index: index,
            caller,
            parent,
            base: self.revision,
            bytes,
            source_len,
            payload_len: payload.len(),
            replacement,
        })
    }
}
