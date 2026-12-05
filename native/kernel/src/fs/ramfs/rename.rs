use clv_abi::LaunchParent;
use clv_abi::agent::SHA256_BYTES;
use clv_abi::audit::{
    EncodedPublicationRecordWithStager, PublicationOutcome, PublicationRecord, PublishedFileChange,
    RenameDenial,
};
use clv_abi::goal::{
    FILE_BATCH_DIGEST_DOMAIN, FILE_CHANGE_DIFF_MAX_BYTES, FILE_REPLACEMENT_MAX_BYTES, FileChange,
    FileChangeCounts, FileChangeDiff, FileChangeKind, MAX_GOAL_RENAMES, PublicationError,
    RENAME_DIFF_MAX_BYTES, RenameOptions, RenameText,
};
use core::num::NonZeroU64;
use sha2::{Digest, Sha256};

use super::durable::{DurablePublication, EncodedFiles, FileEntry, RenameJournalFormat};
use super::{
    CWD_PATH_CAPACITY, DirectoryId, GrantReplacement, NAME_LIMIT, Name, Node, PathBase, RamFs,
    ResolvedPath, Revision, TaskFs, WRITABLE_FILE_CAPACITY, WritableFile,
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
    replacement_limit: Option<usize>,
    durable: Option<DurableRename>,
}

pub(crate) struct FileCreationGrant {
    parent: DirectoryId,
    basename: Name,
    contents: GrantReplacement,
    base: Revision,
}

impl FileCreationGrant {
    pub(crate) fn stage(
        &self,
        fs: &mut RamFs,
        policy: &RenamePolicy,
        caller: LaunchParent,
    ) -> Result<StagedFileChange, RenameDenial> {
        if fs.revision != self.base {
            return Err(RenameDenial::BaseChanged);
        }
        fs.stage_file_creation_at(
            self.parent,
            self.basename.as_bytes(),
            self.contents.as_bytes(),
            policy,
            caller,
        )
    }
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
        if directory == DirectoryId::Initrd {
            return None;
        }
        if durable.is_some_and(|durable| !durable.format.supports_directories())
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
            replacement_limit: options.replacement_limit,
            durable,
        })
    }

    fn allows(&self, fs: &RamFs, index: usize, parent: DirectoryId) -> bool {
        self.directory.contains(fs, parent)
            && self
                .durable
                .is_none_or(|durable| fs.can_save_file(index, parent, durable.format))
    }

    pub(crate) fn replacement_limit(&self) -> Option<usize> {
        self.replacement_limit
    }

    fn check_replacement_bytes(&self, bytes: usize) -> Result<(), RenameDenial> {
        if self.replacement_limit.is_some_and(|limit| bytes > limit) {
            return Err(RenameDenial::ReplacementBudgetExceeded);
        }
        Ok(())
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

    fn matches(&self, contents: &[u8]) -> bool {
        &self.contents[..self.length] == contents
    }
}

/// A retained file and its proposed change at the captured revision.
pub(crate) struct StagedFileChange {
    file_index: usize,
    caller: LaunchParent,
    parent: DirectoryId,
    base: Revision,
    bytes: [u8; DIFF_CAPACITY],
    source_len: usize,
    payload_len: usize,
    kind: FileChangeKind,
}

impl StagedFileChange {
    fn new(
        fs: &RamFs,
        file_index: usize,
        file: &WritableFile,
        change: FileChange<'_>,
        caller: LaunchParent,
    ) -> Option<Self> {
        let payload = change.payload();
        let mut bytes = [0; DIFF_CAPACITY];
        let (path, destination) = bytes.split_at_mut(DIFF_CAPACITY - payload.len());
        destination.copy_from_slice(payload);
        // absolute_path writes backwards so the source directly precedes the payload.
        let source_len = fs
            .absolute_path(file.parent, Some(file.name.as_bytes()), path)?
            .len();
        Some(Self {
            file_index,
            caller,
            parent: file.parent,
            base: fs.revision,
            bytes,
            source_len,
            payload_len: payload.len(),
            kind: change.kind(),
        })
    }

    pub(crate) fn from_file_grant(&self) -> bool {
        matches!(self.caller, LaunchParent::Agent(_))
    }

    pub(super) fn staged_by(&self, source: Node, child: usize) -> bool {
        self.caller == LaunchParent::Agent(child) && source == Node::WritableFile(self.file_index)
    }

    pub(crate) fn base_revision(&self) -> u64 {
        self.base.0
    }

    fn replacement_bytes(&self) -> usize {
        match self.kind {
            FileChangeKind::Replace | FileChangeKind::Create => self.payload_len,
            FileChangeKind::Rename | FileChangeKind::Delete => 0,
        }
    }

    pub(crate) fn diff(&self) -> FileChangeDiff<'_> {
        let length = self.source_len + self.payload_len;
        let (source, payload) = self.bytes[self.bytes.len() - length..].split_at(self.source_len);
        let change = match self.kind {
            FileChangeKind::Rename => FileChange::Rename(payload),
            FileChangeKind::Replace => FileChange::Replace(payload),
            FileChangeKind::Create => FileChange::Create(payload),
            FileChangeKind::Delete => FileChange::Delete,
        };
        FileChangeDiff { source, change }
    }

    pub(crate) fn publication_record(
        &self,
        fs: &RamFs,
        outcome: PublicationOutcome,
    ) -> EncodedPublicationRecordWithStager {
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
                FileChange::Create(bytes) => PublishedFileChange::Create {
                    length: bytes.len(),
                },
                FileChange::Delete => PublishedFileChange::Delete,
            },
        }
        .encode_with_stager(self.caller)
        .expect("a staged file change and its decision fit the audit record")
    }

    pub(crate) fn discard(self, fs: &mut RamFs) {
        fs.release(Node::WritableFile(self.file_index));
    }

    fn basename(&self) -> &[u8] {
        let source = self.diff().source;
        source.rsplit(|&byte| byte == b'/').next().unwrap_or(source)
    }

    fn checked_file<'a>(&self, fs: &'a RamFs) -> Result<&'a WritableFile, PublicationError> {
        if fs.revision != self.base {
            return Err(PublicationError::Conflict);
        }
        let found = fs.lookup(self.parent, self.basename());
        if self.kind == FileChangeKind::Create {
            if found.is_some() {
                return Err(PublicationError::Conflict);
            }
            return fs.writable[self.file_index]
                .as_ref()
                .filter(|file| !file.linked)
                .ok_or(PublicationError::Unavailable);
        }
        let source = Node::WritableFile(self.file_index);
        if found != Some(source) {
            return Err(PublicationError::Conflict);
        }
        fs.rename_source(source)
            .map(|(_, file)| file)
            .ok_or(PublicationError::PostconditionFailed)
    }

    fn destination(&self) -> Option<&[u8]> {
        match self.diff().change {
            FileChange::Rename(name) => Some(name),
            FileChange::Replace(_) | FileChange::Delete => None,
            FileChange::Create(_) => Some(self.basename()),
        }
    }
}

fn check_required_text(
    contents: Option<&[u8]>,
    required_text: Option<&RenameText>,
) -> Result<(), PublicationError> {
    if let Some(text) = required_text.map(RenameText::as_bytes)
        && !contents.is_some_and(|bytes| bytes.windows(text.len()).any(|window| window == text))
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

struct PreparedReplacement {
    contents: [u8; FILE_REPLACEMENT_MAX_BYTES],
    length: usize,
}

impl PreparedReplacement {
    fn as_bytes(&self) -> &[u8] {
        &self.contents[..self.length]
    }
}

struct PreparedFile {
    index: usize,
    name: Option<Name>,
    replacement: Option<PreparedReplacement>,
}

impl PreparedFile {
    fn journal_entry<'a>(&'a self, fs: &'a RamFs) -> Option<FileEntry<'a>> {
        let name = self.name.as_ref()?;
        let file = fs.writable[self.index]
            .as_ref()
            .expect("validated file source");
        Some(FileEntry {
            parent: file.parent,
            name: name.as_bytes(),
            contents: self
                .replacement
                .as_ref()
                .map_or(&file.contents[..file.length], PreparedReplacement::as_bytes),
        })
    }
}

pub(crate) struct PreparedFileChanges {
    files: [Option<PreparedFile>; MAX_GOAL_RENAMES],
    revision: Revision,
    durable_format: Option<RenameJournalFormat>,
    publication: Option<DurablePublication>,
}

impl PreparedFileChanges {
    pub(crate) fn durable_files(&self, fs: &RamFs) -> Option<EncodedFiles> {
        let format = self.durable_format?;
        if format.retains_saved_files() {
            let files = fs
                .durable_files
                .iter()
                .enumerate()
                .filter_map(|(index, saved)| {
                    let change = self.files.iter().flatten().find(|file| file.index == index);
                    if let Some(file) = change {
                        file.journal_entry(fs)
                    } else {
                        // Preserve the saved version of every file outside this batch.
                        saved.as_ref().map(|file| file.entry())
                    }
                });
            return Some(EncodedFiles::new(
                fs,
                files,
                format,
                self.publication.as_ref(),
            ));
        }
        let files = self
            .files
            .iter()
            .flatten()
            .filter_map(|file| file.journal_entry(fs));
        Some(EncodedFiles::new(
            fs,
            files,
            format,
            self.publication.as_ref(),
        ))
    }

    pub(crate) fn publish(self, fs: &mut RamFs) {
        // The owner holds the RamFS revision stable from preparation through publication.
        debug_assert!(fs.revision.next() == Some(self.revision));
        for change in self.files.into_iter().flatten() {
            let Some(name) = change.name else {
                fs.unlink_writable(change.index);
                if self.durable_format.is_some() {
                    fs.remove_durable_file(change.index);
                }
                continue;
            };
            let file = fs.writable[change.index]
                .as_mut()
                .expect("validated file source");
            file.name = name;
            file.last_modified = self.revision;
            if let Some(replacement) = change.replacement {
                file.contents = replacement.contents;
                file.length = replacement.length;
            }
            // A creation's reserved slot joins the visible directory at publication.
            file.linked = true;
            if self.durable_format.is_some() {
                fs.capture_durable_file(change.index);
            }
        }
        fs.revision = self.revision;
        if let Some(format) = self.durable_format {
            if format.saves_empty_directories() {
                fs.retain_durable_directories();
            }
            fs.durable_publication = self.publication;
        }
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

    pub(crate) fn change_counts(&self) -> FileChangeCounts {
        FileChangeCounts::count(self.iter().map(|change| change.kind))
    }

    pub(crate) fn replacement_bytes(&self) -> usize {
        self.iter().map(StagedFileChange::replacement_bytes).sum()
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &StagedFileChange> {
        core::iter::once(&self.first).chain(self.second.as_ref())
    }

    pub(crate) fn base_revision(&self) -> u64 {
        self.first.base_revision()
    }

    pub(crate) fn original_contents<'a>(&self, fs: &'a RamFs, entry: usize) -> Option<&'a [u8]> {
        let staged = self.iter().nth(entry)?;
        if staged.kind == FileChangeKind::Create {
            return None;
        }
        let file = staged.checked_file(fs).ok()?;
        Some(&file.contents[..file.length])
    }

    pub(crate) fn digest(&self) -> [u8; SHA256_BYTES] {
        let mut digest = Sha256::new();
        digest.update(FILE_BATCH_DIGEST_DOMAIN);
        digest.update(self.base_revision().to_le_bytes());
        digest.update((self.len() as u64).to_le_bytes());
        for staged in self.iter() {
            let diff = staged.diff();
            digest.update(diff.header());
            digest.update(diff.source);
            digest.update(diff.payload());
        }
        digest.finalize().into()
    }

    pub(crate) fn append(
        &mut self,
        fs: &mut RamFs,
        change: StagedFileChange,
        policy: &RenamePolicy,
    ) -> Result<(), RenameDenial> {
        if let Err(reason) = self.check_append(&change, policy) {
            change.discard(fs);
            return Err(reason);
        }
        self.second = Some(change);
        Ok(())
    }

    fn check_append(
        &self,
        change: &StagedFileChange,
        policy: &RenamePolicy,
    ) -> Result<(), RenameDenial> {
        if self.second.is_some() {
            return Err(RenameDenial::AlreadyStaged);
        }
        if self.first.base != change.base {
            return Err(RenameDenial::BaseChanged);
        }
        if self.first.file_index == change.file_index {
            return Err(RenameDenial::SourceAlreadyStaged);
        }
        if self.first.parent == change.parent
            && let Some(destination) = self.first.destination()
            && change.destination() == Some(destination)
        {
            return Err(RenameDenial::DestinationAlreadyStaged);
        }
        policy.check_replacement_bytes(self.replacement_bytes() + change.replacement_bytes())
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
        let mut files = [const { None }; MAX_GOAL_RENAMES];
        let mut unmatched_preserved_files = policy.preserved_files.iter().flatten().count();

        for (slot, staged) in files.iter_mut().zip(self.iter()) {
            let file = staged.checked_file(fs)?;
            let original = &file.contents[..file.length];
            let (name, replacement, published) = match staged.diff().change {
                FileChange::Rename(name) => {
                    if fs.lookup(staged.parent, name).is_some() {
                        return Err(PublicationError::Conflict);
                    }
                    let name = Name::new(name).ok_or(PublicationError::Unavailable)?;
                    (Some(name), None, Some(original))
                }
                FileChange::Replace(contents) | FileChange::Create(contents) => {
                    let mut bytes = [0; FILE_REPLACEMENT_MAX_BYTES];
                    bytes[..contents.len()].copy_from_slice(contents);
                    let replacement = PreparedReplacement {
                        contents: bytes,
                        length: contents.len(),
                    };
                    (Some(file.name.clone()), Some(replacement), Some(contents))
                }
                FileChange::Delete => (None, None, None),
            };
            if !policy.allows(fs, staged.file_index, staged.parent) {
                return Err(PublicationError::PostconditionFailed);
            }
            check_required_text(published, policy.required_text.as_ref())?;
            if let Some(input) = policy
                .preserved_files
                .iter()
                .flatten()
                .find(|input| input.file_index == staged.file_index)
            {
                if !input.matches(original) || !published.is_some_and(|bytes| input.matches(bytes))
                {
                    return Err(PublicationError::PostconditionFailed);
                }
                unmatched_preserved_files -= 1;
            }
            *slot = Some(PreparedFile {
                index: staged.file_index,
                name,
                replacement,
            });
        }
        if unmatched_preserved_files != 0
            || policy
                .durable
                .is_some_and(|durable| self.len() != durable.count)
        {
            return Err(PublicationError::PostconditionFailed);
        }
        let durable_format = policy.durable.map(|durable| durable.format);
        if durable_format.is_some_and(RenameJournalFormat::retains_saved_files)
            && fs.conflicts_with_saved_names(
                files
                    .iter()
                    .flatten()
                    .filter_map(|file| file.name.as_ref().map(|name| (file.index, name))),
            )
        {
            return Err(PublicationError::Conflict);
        }
        let revision = fs.revision.next().ok_or(PublicationError::Unavailable)?;
        Ok(PreparedFileChanges {
            files,
            revision,
            durable_format,
            publication: durable_format
                .filter(|format| format.records_batch_digest())
                .map(|format| DurablePublication {
                    batch_digest: self.digest(),
                    revision: format.records_revision().then(|| {
                        NonZeroU64::new(revision.0).expect("a committed revision is positive")
                    }),
                }),
        })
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
        match change {
            FileChange::Rename(new_name) => {
                if !Name::valid(new_name) {
                    return Err(RenameDenial::InvalidBasename);
                }
                if self.destination_taken(file.parent, new_name, index, policy) {
                    return Err(RenameDenial::DestinationExists);
                }
            }
            FileChange::Replace(contents) => {
                if contents.len() > FILE_REPLACEMENT_MAX_BYTES {
                    return Err(RenameDenial::InvalidBuffer);
                }
                policy.check_replacement_bytes(contents.len())?;
            }
            FileChange::Create(_) => return Err(RenameDenial::InvalidSource),
            FileChange::Delete
                if policy
                    .durable
                    .is_some_and(|durable| !durable.format.records_batch_digest()) =>
            {
                return Err(RenameDenial::DeletionJournalUnsupported);
            }
            FileChange::Delete => {}
        }
        let staged = StagedFileChange::new(self, index, file, change, caller)
            .ok_or(RenameDenial::InvalidSource)?;
        self.retain(source);
        Ok(staged)
    }

    pub(crate) fn stage_file_creation(
        &mut self,
        path: &[u8],
        contents: &[u8],
        policy: &RenamePolicy,
        caller: LaunchParent,
    ) -> Result<StagedFileChange, RenameDenial> {
        let (parent, basename) = self.creation_target(path, policy)?;
        self.stage_file_creation_at(parent, basename, contents, policy, caller)
    }

    fn stage_file_creation_at(
        &mut self,
        parent: DirectoryId,
        basename: &[u8],
        contents: &[u8],
        policy: &RenamePolicy,
        caller: LaunchParent,
    ) -> Result<StagedFileChange, RenameDenial> {
        let index = self.creation_slot(parent, basename, contents.len(), policy)?;
        let mut file = WritableFile::new(parent, basename, super::FileProtection::Ordinary)
            .expect("validated creation basename");
        let staged =
            StagedFileChange::new(self, index, &file, FileChange::Create(contents), caller)
                .ok_or(RenameDenial::InvalidBasename)?;
        file.linked = false;
        file.references = 1;
        self.writable[index] = Some(file);
        Ok(staged)
    }

    pub(crate) fn grant_file_creation(
        &self,
        path: &[u8],
        contents: &[u8],
        policy: &RenamePolicy,
    ) -> Result<FileCreationGrant, RenameDenial> {
        let (parent, basename) = self.creation_target(path, policy)?;
        self.creation_slot(parent, basename, contents.len(), policy)?;
        Ok(FileCreationGrant {
            parent,
            basename: Name::new(basename).expect("validated creation basename"),
            contents: GrantReplacement::from_bytes(contents).expect("validated creation length"),
            base: self.revision,
        })
    }

    fn creation_target<'a>(
        &self,
        path: &'a [u8],
        policy: &RenamePolicy,
    ) -> Result<(DirectoryId, &'a [u8]), RenameDenial> {
        if !path.split(|&byte| byte == b'/').all(Name::valid) {
            return Err(RenameDenial::InvalidBasename);
        }
        match self.resolve_path(PathBase::Confined(policy.directory), path) {
            Some(ResolvedPath::Entry(parent, basename)) if parent != DirectoryId::Initrd => {
                Ok((parent, basename))
            }
            _ => Err(RenameDenial::OutsideRenameScope),
        }
    }

    fn creation_slot(
        &self,
        parent: DirectoryId,
        basename: &[u8],
        length: usize,
        policy: &RenamePolicy,
    ) -> Result<usize, RenameDenial> {
        if length > FILE_REPLACEMENT_MAX_BYTES {
            return Err(RenameDenial::InvalidBuffer);
        }
        policy.check_replacement_bytes(length)?;
        let index = self
            .vacant_writable_file()
            .ok_or(RenameDenial::NoFileSlots)?;
        if self.destination_taken(parent, basename, index, policy) {
            return Err(RenameDenial::DestinationExists);
        }
        if !policy.allows(self, index, parent) {
            return Err(RenameDenial::OutsideRenameScope);
        }
        Ok(index)
    }

    fn destination_taken(
        &self,
        parent: DirectoryId,
        basename: &[u8],
        index: usize,
        policy: &RenamePolicy,
    ) -> bool {
        self.lookup(parent, basename).is_some()
            || policy.durable.is_some_and(|durable| {
                durable.format.retains_saved_files()
                    && durable.count == 1
                    && self
                        .saved_name_owner(parent, basename)
                        .is_some_and(|owner| owner != index)
            })
    }
}
