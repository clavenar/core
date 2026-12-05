use clv_abi::agent::GrantedFileChange;
use clv_abi::audit::{DelegationDenial, FileGrantAction, FileGrantDenial, RenameDenial};
use clv_abi::goal::{FILE_REPLACEMENT_MAX_BYTES, FileChange, FileRecipient};
use clv_abi::{FileReadError, GrantKind, LaunchParent, MESSAGE_MAX_BYTES, Program};

use super::{
    CWD_PATH_CAPACITY, DirectoryId, FileProtection, Name, Node, OpenMode, PathBase, RamFs,
    RenamePolicy, StagedFileChange, StagedFileChanges,
};

const HANDLE_COUNT: usize = 4;

impl Node {
    fn grant_kind(self) -> GrantKind {
        match self {
            Self::Directory(_) => GrantKind::Directory,
            Self::BootFile(_) | Self::InitrdFile(_) | Self::WritableFile(_) => GrantKind::File,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum FileGrantMode {
    Read,
    Directory,
    Delegate {
        recipient: FileRecipient,
        argument: Option<GrantArgument>,
    },
    StageRename {
        destination: Option<GrantArgument>,
    },
    StageRenameAndDelegate {
        destination: GrantArgument,
        recipient: Program,
        argument: GrantArgument,
    },
    StageReplacement(GrantReplacement),
    StageReplacementLimit {
        maximum: usize,
        base_revision: u64,
    },
    StageDeletion {
        base_revision: u64,
    },
}

impl FileGrantMode {
    pub(crate) fn audit_action(&self) -> FileGrantAction {
        match self {
            Self::Read => FileGrantAction::Read,
            Self::Directory => FileGrantAction::Directory,
            Self::Delegate { .. } => FileGrantAction::Delegate,
            Self::StageRename { .. } => FileGrantAction::Rename,
            Self::StageRenameAndDelegate { .. } => FileGrantAction::RenameAndDelegate,
            Self::StageReplacement(_) => FileGrantAction::Replace,
            Self::StageReplacementLimit { .. } => FileGrantAction::ProposeReplacement,
            Self::StageDeletion { .. } => FileGrantAction::Delete,
        }
    }

    pub(crate) fn is_for_rename(&self) -> bool {
        self.rename_destination().is_ok()
    }

    pub(crate) fn is_for_replacement(&self) -> bool {
        matches!(
            self,
            Self::StageReplacement(_) | Self::StageReplacementLimit { .. }
        )
    }

    pub(crate) fn is_for_deletion(&self) -> bool {
        matches!(self, Self::StageDeletion { .. })
    }

    pub(crate) fn exact_file_change(&self) -> Option<GrantedFileChange> {
        self.exact_change().and_then(|change| match change {
            FileChange::Rename(_) => Some(GrantedFileChange::Rename),
            FileChange::Replace(_) => Some(GrantedFileChange::Replace),
            FileChange::Delete => Some(GrantedFileChange::Delete),
            FileChange::Create(_) => None,
        })
    }

    fn exact_change(&self) -> Option<FileChange<'_>> {
        match self {
            Self::StageRename {
                destination: Some(destination),
            }
            | Self::StageRenameAndDelegate { destination, .. } => {
                Some(FileChange::Rename(destination.as_bytes()))
            }
            Self::StageReplacement(contents) => Some(FileChange::Replace(contents.as_bytes())),
            Self::StageDeletion { .. } => Some(FileChange::Delete),
            _ => None,
        }
    }

    fn rename_destination(&self) -> Result<Option<&GrantArgument>, RenameDenial> {
        match self {
            Self::StageRename { destination } => Ok(destination.as_ref()),
            Self::StageRenameAndDelegate { destination, .. } => Ok(Some(destination)),
            _ => Err(RenameDenial::NoRenameGrant),
        }
    }

    fn delegation(&self) -> Option<(FileRecipient, Option<&GrantArgument>)> {
        match self {
            Self::Delegate {
                recipient,
                argument,
            } => Some((*recipient, argument.as_ref())),
            Self::StageRenameAndDelegate {
                recipient,
                argument,
                ..
            } => Some((FileRecipient::Program(*recipient), Some(argument))),
            _ => None,
        }
    }
}

pub(crate) struct ExactFileStage<'a> {
    node: Node,
    pub(crate) change: FileChange<'a>,
    base_revision: Option<u64>,
}

impl ExactFileStage<'_> {
    pub(crate) fn stage(
        &self,
        fs: &mut RamFs,
        policy: &RenamePolicy,
        caller: LaunchParent,
    ) -> Result<StagedFileChange, RenameDenial> {
        if self.base_revision.is_some_and(|base| base != fs.revision.0) {
            return Err(RenameDenial::BaseChanged);
        }
        fs.stage_file_change(self.node, self.change, policy, caller)
    }
}

impl RamFs {
    pub(crate) fn limited_replacement_grant(&self, maximum: usize) -> Option<FileGrantMode> {
        (maximum <= FILE_REPLACEMENT_MAX_BYTES).then_some(FileGrantMode::StageReplacementLimit {
            maximum,
            base_revision: self.revision.0,
        })
    }

    pub(crate) fn deletion_grant(&self) -> FileGrantMode {
        FileGrantMode::StageDeletion {
            base_revision: self.revision.0,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Access {
    ReadOnly,
    ReadWrite,
    /// Every derived handle retains its goal ID for revocation.
    GoalFile {
        goal: usize,
        mode: FileGrantMode,
    },
}

struct Handle {
    // Reusing a table slot assigns it a fresh ID, so a closed descriptor stays invalid.
    id: usize,
    node: Node,
    cursor: usize,
    access: Access,
}

impl Handle {
    fn is_goal_file(&self, goal: usize) -> bool {
        matches!(self.access, Access::GoalFile { goal: source, .. } if source == goal)
    }

    fn exact_file_stage(
        &self,
        fd: usize,
        goal: usize,
        expected: GrantedFileChange,
    ) -> Option<ExactFileStage<'_>> {
        let Access::GoalFile { goal: owner, mode } = &self.access else {
            return None;
        };
        if self.id != fd || *owner != goal || mode.exact_file_change() != Some(expected) {
            return None;
        }
        Some(ExactFileStage {
            node: self.node,
            change: mode.exact_change()?,
            base_revision: match mode {
                FileGrantMode::StageDeletion { base_revision } => Some(*base_revision),
                _ => None,
            },
        })
    }

    fn allocate(
        fs: &mut RamFs,
        access: Access,
        open: impl FnOnce(&mut RamFs) -> Option<Node>,
    ) -> Option<Self> {
        // Reserve usize::MAX for syscall errors. Check before opening, since
        // opening a writable file can truncate it.
        let id = fs.next_handle_id;
        let next = id.checked_add(1)?;
        let node = open(fs)?;
        fs.retain(node);
        fs.next_handle_id = next;
        Some(Self {
            id,
            node,
            cursor: 0,
            access,
        })
    }
}

/// An owned byte literal supplied with a file grant.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct GrantBytes<const N: usize> {
    bytes: [u8; N],
    length: usize,
}

pub(crate) type GrantArgument = GrantBytes<MESSAGE_MAX_BYTES>;
pub(crate) type GrantReplacement = GrantBytes<FILE_REPLACEMENT_MAX_BYTES>;

impl<const N: usize> GrantBytes<N> {
    pub(crate) fn copy_from(length: usize, copy: impl FnOnce(&mut [u8]) -> bool) -> Option<Self> {
        let mut bytes = [0; N];
        if !copy(bytes.get_mut(..length)?) {
            return None;
        }
        Some(Self { bytes, length })
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Option<Self> {
        Self::copy_from(bytes.len(), |output| {
            output.copy_from_slice(bytes);
            true
        })
    }

    pub(super) fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.length]
    }
}

fn copy_replacement(
    buffer: &mut [u8; FILE_REPLACEMENT_MAX_BYTES],
    length: usize,
    copy: impl FnOnce(&mut [u8]) -> bool,
) -> Result<&[u8], RenameDenial> {
    let contents = buffer
        .get_mut(..length)
        .ok_or(RenameDenial::ReplacementTooLarge)?;
    if contents.is_empty() || copy(contents) {
        Ok(contents)
    } else {
        Err(RenameDenial::InvalidBuffer)
    }
}

/// Pins the shell-authorized file and its grant rules while the goal can admit a child.
pub(crate) struct FileGrant {
    node: Node,
    goal: usize,
    mode: FileGrantMode,
}

impl FileGrant {
    pub(crate) fn is_directory(&self) -> bool {
        matches!(self.node, Node::Directory(_))
    }

    pub(crate) fn pins_directory(&self, directory: DirectoryId) -> bool {
        self.node == Node::Directory(directory)
    }

    pub(crate) fn rename_source_version(&self, fs: &RamFs) -> Option<super::RenameSourceVersion> {
        fs.rename_source_version(self.node)
    }

    pub(crate) fn is_for_rename(&self) -> bool {
        self.mode.is_for_rename()
    }

    pub(crate) fn is_plain_read(&self) -> bool {
        self.mode == FileGrantMode::Read
    }

    pub(crate) fn exact_file_change(&self) -> Option<GrantedFileChange> {
        self.mode.exact_file_change()
    }

    pub(crate) fn same_file(&self, other: &Self) -> bool {
        self.node == other.node
    }

    pub(crate) fn delegates_boot_file(
        &self,
        name: &[u8],
        helper: Program,
        argument: &[u8],
    ) -> bool {
        let Some((FileRecipient::Program(allowed), Some(pinned))) = self.mode.delegation() else {
            return false;
        };
        allowed == helper
            && pinned.as_bytes() == argument
            && matches!(self.node, Node::BootFile(index) if super::BOOT_FILES[index].name == name)
    }

    pub(crate) fn open_for_child(
        &self,
        fs: &mut RamFs,
        is_agent: bool,
        second: Option<&Self>,
    ) -> Option<TaskFs> {
        if !is_agent && self.mode.is_for_deletion() {
            return Some(TaskFs::empty());
        }
        // Check the entire ID range before installing any handles or taking references.
        fs.next_handle_id
            .checked_add(1 + usize::from(second.is_some()))?;
        let mut child = TaskFs::empty();
        for (slot, grant) in child
            .slots
            .iter_mut()
            .zip(core::iter::once(self).chain(second))
        {
            let access = Access::GoalFile {
                goal: grant.goal,
                mode: if is_agent {
                    grant.mode
                } else {
                    FileGrantMode::Read
                },
            };
            *slot = Some(
                Handle::allocate(fs, access, |_| Some(grant.node))
                    .expect("file grant handle IDs were checked"),
            );
        }
        Some(child)
    }

    pub(crate) fn delegate(
        &self,
        fs: &mut RamFs,
        agent: &TaskFs,
        helper: Program,
        argument: Option<&[u8]>,
    ) -> Result<TaskFs, DelegationDenial> {
        let (recipient, pinned) = self
            .mode
            .delegation()
            .ok_or(DelegationDenial::NoDelegableFile)?;
        let required = Access::GoalFile {
            goal: self.goal,
            mode: self.mode,
        };
        if !agent
            .slots
            .iter()
            .flatten()
            .any(|handle| handle.access == required && handle.node == self.node)
        {
            return Err(DelegationDenial::NoDelegableFile);
        }
        if let FileRecipient::Program(allowed) = recipient
            && allowed != helper
        {
            return Err(DelegationDenial::FileRecipientNotAllowed);
        }
        if let Some(expected) = pinned
            && argument != Some(expected.as_bytes())
        {
            return Err(DelegationDenial::ArgumentNotAllowed);
        }
        self.open_for_child(fs, false, None)
            .ok_or(DelegationDenial::FileHandlesExhausted)
    }

    pub(crate) fn release(self, fs: &mut RamFs) {
        fs.release(self.node);
    }
}

pub(crate) struct TaskFs {
    // Ordinary path lookups require a working directory.
    cwd: Option<DirectoryId>,
    slots: [Option<Handle>; HANDLE_COUNT],
}

impl TaskFs {
    pub(crate) const fn empty() -> Self {
        Self {
            cwd: None,
            slots: [const { None }; HANDLE_COUNT],
        }
    }

    pub(crate) const fn at_root() -> Self {
        Self {
            cwd: Some(DirectoryId::Root),
            ..Self::empty()
        }
    }

    pub(crate) fn grant(&self, fs: &mut RamFs, fd: usize, kind: GrantKind) -> Option<Self> {
        let node = self.grant_node(fd, kind)?;
        if fs.file_protection(node).is_protected() {
            return None;
        }
        Self::from_grant(fs, node, Access::ReadOnly)
    }

    pub(crate) fn grant_read_handles(&self, fs: &mut RamFs, sources: &[usize]) -> Option<Self> {
        if sources.is_empty() {
            return None;
        }
        let mut nodes = [None; HANDLE_COUNT];
        for (node, &id) in nodes.get_mut(..sources.len())?.iter_mut().zip(sources) {
            let handle = self.handle(id)?;
            if !matches!(handle.access, Access::ReadOnly | Access::ReadWrite)
                || fs.file_protection(handle.node).is_protected()
            {
                return None;
            }
            *node = Some(handle.node);
        }
        // Validate every source and reserve consecutive IDs before taking references.
        fs.next_handle_id.checked_add(sources.len())?;
        let mut child = Self::empty();
        for (slot, node) in child.slots.iter_mut().zip(nodes.into_iter().flatten()) {
            *slot = Some(
                Handle::allocate(fs, Access::ReadOnly, |_| Some(node))
                    .expect("read handle IDs were checked"),
            );
        }
        Some(child)
    }

    pub(crate) fn retain_file(
        &self,
        fs: &mut RamFs,
        goal: usize,
        fd: usize,
        mode: FileGrantMode,
        allowed_protection: FileProtection,
    ) -> Result<FileGrant, FileGrantDenial> {
        let kind = if mode == FileGrantMode::Directory {
            GrantKind::Directory
        } else {
            GrantKind::File
        };
        let node = self
            .grant_node(fd, kind)
            .ok_or(FileGrantDenial::InvalidSource)?;
        Self::validate_file_grant(fs, node, mode, allowed_protection)?;
        fs.retain(node);
        Ok(FileGrant { node, goal, mode })
    }

    pub(crate) fn retain_read_pair(
        &self,
        fs: &mut RamFs,
        goal: usize,
        [first, second]: [usize; 2],
        allowed_protection: FileProtection,
        permits_read: impl Fn(&RamFs, Option<DirectoryId>) -> bool,
    ) -> Result<[FileGrant; 2], FileGrantDenial> {
        let mode = FileGrantMode::Read;
        let source = |fd| {
            let node = self
                .node_for_handle(fd)
                .ok_or(FileGrantDenial::InvalidSource)?;
            Self::validate_file_grant(fs, node, mode, allowed_protection)?;
            let directory = match node {
                Node::Directory(directory) => Some(directory),
                _ => {
                    fs.readable_file(node)
                        .ok_or(FileGrantDenial::InvalidSource)?
                        .1
                }
            };
            if !permits_read(fs, directory) {
                return Err(FileGrantDenial::OutsidePolicy);
            }
            Ok(node)
        };
        let nodes = [source(first)?, source(second)?];
        Ok(nodes.map(|node| {
            fs.retain(node);
            FileGrant { node, goal, mode }
        }))
    }

    fn validate_file_grant(
        fs: &RamFs,
        node: Node,
        mode: FileGrantMode,
        allowed_protection: FileProtection,
    ) -> Result<(), FileGrantDenial> {
        if fs.file_protection(node) > allowed_protection {
            return Err(FileGrantDenial::ProtectedSource);
        }
        if let Ok(destination) = mode.rename_destination() {
            if destination.is_some_and(|target| !Name::valid(target.as_bytes())) {
                return Err(FileGrantDenial::InvalidDestination);
            }
        }
        if mode.is_for_rename() || mode.is_for_replacement() || mode.is_for_deletion() {
            fs.rename_source(node)
                .ok_or(FileGrantDenial::InvalidSource)?;
        }
        Ok(())
    }

    fn grant_node(&self, fd: usize, kind: GrantKind) -> Option<Node> {
        let node = self.node_for_handle(fd)?;
        (node.grant_kind() == kind).then_some(node)
    }

    pub(crate) fn stage_rename(
        &self,
        fs: &mut RamFs,
        fd: usize,
        new_name: &[u8],
        goal: usize,
        caller: LaunchParent,
        policy: &RenamePolicy,
    ) -> Result<StagedFileChange, RenameDenial> {
        let handle = if matches!(caller, LaunchParent::Agent(_)) {
            let (handle, destination) = self.rename_grant(fd, goal)?;
            if destination.is_some_and(|target| target.as_bytes() != new_name) {
                return Err(RenameDenial::DestinationNotGranted);
            }
            handle
        } else {
            self.handle(fd).ok_or(RenameDenial::InvalidSource)?
        };
        fs.stage_file_change(handle.node, FileChange::Rename(new_name), policy, caller)
    }

    pub(crate) fn stage_replacement(
        &self,
        fs: &mut RamFs,
        fd: usize,
        length: usize,
        policy: &RenamePolicy,
        copy: impl FnOnce(&mut [u8]) -> bool,
    ) -> Result<StagedFileChange, RenameDenial> {
        let node = self
            .node_for_handle(fd)
            .ok_or(RenameDenial::InvalidSource)?;
        let mut buffer = [0; FILE_REPLACEMENT_MAX_BYTES];
        let contents = copy_replacement(&mut buffer, length, copy)?;
        fs.stage_file_change(
            node,
            FileChange::Replace(contents),
            policy,
            LaunchParent::Shell,
        )
    }

    pub(crate) fn stage_deletion(
        &self,
        fs: &mut RamFs,
        fd: usize,
        policy: &RenamePolicy,
    ) -> Result<StagedFileChange, RenameDenial> {
        let node = self
            .node_for_handle(fd)
            .ok_or(RenameDenial::InvalidSource)?;
        fs.stage_file_change(node, FileChange::Delete, policy, LaunchParent::Shell)
    }

    pub(crate) fn stage_granted_deletion(
        &self,
        fs: &mut RamFs,
        fd: usize,
        goal: usize,
        policy: &RenamePolicy,
        caller: LaunchParent,
    ) -> Result<StagedFileChange, RenameDenial> {
        self.handle(fd)
            .and_then(|handle| handle.exact_file_stage(fd, goal, GrantedFileChange::Delete))
            .ok_or(RenameDenial::NoDeletionGrant)?
            .stage(fs, policy, caller)
    }

    pub(crate) fn stage_granted_replacement(
        &self,
        fs: &mut RamFs,
        fd: usize,
        goal: usize,
        child: usize,
        policy: &RenamePolicy,
        proposal_length: Option<usize>,
        copy: impl FnOnce(&mut [u8]) -> bool,
    ) -> Result<StagedFileChange, RenameDenial> {
        let handle = self.handle(fd).ok_or(RenameDenial::NoReplacementGrant)?;
        let Access::GoalFile { goal: owner, mode } = &handle.access else {
            return Err(RenameDenial::NoReplacementGrant);
        };
        if *owner != goal {
            return Err(RenameDenial::NoReplacementGrant);
        }
        let mut buffer = [0; FILE_REPLACEMENT_MAX_BYTES];
        let contents = match (mode, proposal_length) {
            (FileGrantMode::StageReplacement(contents), None) => contents.as_bytes(),
            (
                FileGrantMode::StageReplacementLimit {
                    maximum,
                    base_revision,
                },
                Some(length),
            ) => {
                if fs.revision.0 != *base_revision {
                    return Err(RenameDenial::BaseChanged);
                }
                if length > *maximum {
                    return Err(RenameDenial::ReplacementTooLarge);
                }
                copy_replacement(&mut buffer, length, copy)?
            }
            _ => return Err(RenameDenial::NoReplacementGrant),
        };
        fs.stage_file_change(
            handle.node,
            FileChange::Replace(contents),
            policy,
            LaunchParent::Agent(child),
        )
    }

    pub(crate) fn staged_file_change<'a>(
        &self,
        fd: usize,
        goal: usize,
        child: usize,
        changes: &'a StagedFileChanges,
    ) -> Option<(FileChange<'a>, u64)> {
        let handle = self.handle(fd)?;
        let Access::GoalFile { goal: owner, mode } = &handle.access else {
            return None;
        };
        if *owner != goal {
            return None;
        }
        let staged = changes
            .iter()
            .find(|change| change.staged_by(handle.node, child))?;
        let change = staged.diff().change;
        match change {
            FileChange::Rename(_) if mode.is_for_rename() => Some((change, staged.base_revision())),
            FileChange::Replace(_) if mode.is_for_replacement() => {
                Some((change, staged.base_revision()))
            }
            FileChange::Delete if mode.is_for_deletion() => Some((change, staged.base_revision())),
            _ => None,
        }
    }

    pub(crate) fn exact_file_pair(
        &self,
        goal: usize,
        files: [usize; 2],
        changes: [GrantedFileChange; 2],
    ) -> Option<[ExactFileStage<'_>; 2]> {
        let [first, second, ..] = &self.slots;
        Some([
            first
                .as_ref()?
                .exact_file_stage(files[0], goal, changes[0])?,
            second
                .as_ref()?
                .exact_file_stage(files[1], goal, changes[1])?,
        ])
    }

    pub(crate) fn granted_rename_destination(
        &self,
        fd: usize,
        granting_goal: usize,
    ) -> Result<&[u8], RenameDenial> {
        let (_, destination) = self.rename_grant(fd, granting_goal)?;
        destination
            .map(GrantArgument::as_bytes)
            .ok_or(RenameDenial::DestinationRequired)
    }

    pub(crate) fn rename_source_version(
        &self,
        fs: &RamFs,
        fd: usize,
        goal: usize,
    ) -> Result<super::RenameSourceVersion, RenameDenial> {
        let (handle, _) = self.rename_grant(fd, goal)?;
        fs.rename_source_version(handle.node)
            .ok_or(RenameDenial::InvalidSource)
    }

    pub(crate) fn permits_rename_and_helper(
        &self,
        fd: usize,
        goal: usize,
        helper: Program,
        argument: &[u8],
    ) -> bool {
        self.handle(fd).is_some_and(|handle| {
            matches!(
                &handle.access,
                Access::GoalFile {
                    goal: owner,
                    mode: FileGrantMode::StageRenameAndDelegate { recipient, argument: pinned, .. },
                } if *owner == goal && *recipient == helper && pinned.as_bytes() == argument
            )
        })
    }

    fn rename_grant(
        &self,
        fd: usize,
        granting_goal: usize,
    ) -> Result<(&Handle, Option<&GrantArgument>), RenameDenial> {
        let handle = self.handle(fd).ok_or(RenameDenial::NoRenameGrant)?;
        match &handle.access {
            Access::GoalFile { goal, mode } if *goal == granting_goal => {
                Ok((handle, mode.rename_destination()?))
            }
            _ => Err(RenameDenial::NoRenameGrant),
        }
    }

    fn from_grant(fs: &mut RamFs, node: Node, access: Access) -> Option<Self> {
        let handle = Handle::allocate(fs, access, |_| Some(node))?;
        let mut child = Self::empty();
        child.slots[0] = Some(handle);
        Some(child)
    }

    /// Startup handles follow grant order. A pair fills both leading slots.
    pub(crate) fn startup_grant(&self) -> Option<(usize, GrantKind, Option<usize>)> {
        let first = self.slots[0].as_ref()?;
        match &self.slots[1] {
            Some(second) => {
                let rename = |handle: &Handle| matches!(&handle.access, Access::GoalFile { mode, .. } if mode.is_for_rename());
                let read = |handle: &Handle| {
                    matches!(
                        handle.access,
                        Access::ReadOnly
                            | Access::GoalFile {
                                mode: FileGrantMode::Read,
                                ..
                            }
                    )
                };
                let kind = if read(first) && read(second) {
                    GrantKind::ReadPair
                } else if rename(first) && rename(second) {
                    GrantKind::RenamePair
                } else {
                    GrantKind::FileChangePair
                };
                Some((first.id, kind, Some(second.id)))
            }
            None => Some((first.id, first.node.grant_kind(), None)),
        }
    }

    pub(crate) fn open(
        &mut self,
        fs: &mut RamFs,
        path: &[u8],
        mode: OpenMode,
        allowed_protection: FileProtection,
    ) -> Option<usize> {
        let base = PathBase::WorkingDirectory(self.cwd?);
        let access = match mode {
            OpenMode::Read => Access::ReadOnly,
            OpenMode::WriteTruncate(_) => Access::ReadWrite,
        };
        self.open_with_access(fs, access, |fs| {
            fs.open(base, path, mode, allowed_protection)
        })
    }

    pub(crate) fn open_at(
        &mut self,
        fs: &mut RamFs,
        directory_fd: usize,
        path: &[u8],
        allowed_protection: FileProtection,
    ) -> Option<usize> {
        let root = self.handle(directory_fd)?;
        let Node::Directory(directory) = root.node else {
            return None;
        };
        let access = match root.access {
            Access::GoalFile { goal, .. } => Access::GoalFile {
                goal,
                mode: FileGrantMode::Read,
            },
            _ => Access::ReadOnly,
        };
        let base = PathBase::Confined(directory);
        self.open_with_access(fs, access, |fs| {
            fs.open(base, path, OpenMode::Read, allowed_protection)
        })
    }

    pub(crate) fn directory_for_handle(&self, fd: usize) -> Option<DirectoryId> {
        let Node::Directory(directory) = self.node_for_handle(fd)? else {
            return None;
        };
        Some(directory)
    }

    pub(super) fn node_for_handle(&self, fd: usize) -> Option<Node> {
        Some(self.handle(fd)?.node)
    }

    fn handle(&self, fd: usize) -> Option<&Handle> {
        self.slots.iter().flatten().find(|handle| handle.id == fd)
    }

    fn handle_mut(&mut self, fd: usize) -> Option<&mut Handle> {
        self.slots
            .iter_mut()
            .flatten()
            .find(|handle| handle.id == fd)
    }

    fn open_with_access(
        &mut self,
        fs: &mut RamFs,
        access: Access,
        resolve: impl FnOnce(&mut RamFs) -> Option<Node>,
    ) -> Option<usize> {
        let slot = self.slots.iter().position(Option::is_none)?;
        let handle = Handle::allocate(fs, access, resolve)?;
        let id = handle.id;
        self.slots[slot] = Some(handle);
        Some(id)
    }

    pub(crate) fn mkdir(&self, fs: &mut RamFs, path: &[u8]) -> Option<usize> {
        fs.mkdir(self.cwd?, path)
    }

    pub(crate) fn rmdir<'a>(
        &self,
        fs: &mut RamFs,
        path: &[u8],
        mut live_task_fs: impl Iterator<Item = &'a TaskFs>,
        goal_pins: impl FnOnce(DirectoryId) -> bool,
    ) -> Option<usize> {
        fs.rmdir(self.cwd?, path, |directory| {
            goal_pins(directory) || live_task_fs.any(|task_fs| task_fs.uses_directory(directory))
        })
    }

    pub(crate) fn unlink(&self, fs: &mut RamFs, path: &[u8]) -> Option<usize> {
        fs.unlink(self.cwd?, path)
    }

    fn uses_directory(&self, directory: DirectoryId) -> bool {
        self.cwd == Some(directory)
            || self
                .slots
                .iter()
                .flatten()
                .any(|handle| matches!(handle.node, Node::Directory(open) if open == directory))
    }

    pub(crate) fn chdir(&mut self, fs: &RamFs, path: &[u8]) -> Option<usize> {
        self.cwd = Some(fs.resolve_directory(self.cwd?, path)?);
        Some(0)
    }

    pub(crate) fn getcwd(&self, fs: &RamFs, deliver: impl FnOnce(&[u8]) -> bool) -> Option<usize> {
        let mut buffer = [0; CWD_PATH_CAPACITY];
        let path = fs.absolute_path(self.cwd?, None, &mut buffer)?;
        deliver(path).then_some(path.len())
    }

    pub(crate) fn read(
        &mut self,
        fs: &RamFs,
        fd: usize,
        length: usize,
        whole: bool,
        deliver: impl FnOnce(Option<DirectoryId>, FileProtection, &[u8]) -> Result<(), FileReadError>,
    ) -> Result<usize, FileReadError> {
        let handle = self.handle_mut(fd).ok_or(FileReadError::Unavailable)?;
        if matches!(
            handle.access,
            Access::GoalFile {
                mode: FileGrantMode::StageDeletion { .. },
                ..
            }
        ) {
            return Err(FileReadError::Unavailable);
        }
        // Another handle can truncate the file below this cursor.
        let (contents, parent) = fs
            .readable_file(handle.node)
            .ok_or(FileReadError::Unavailable)?;
        let remaining = contents.get(handle.cursor..).unwrap_or(&[]);
        if whole && remaining.len() > length {
            return Err(FileReadError::Unavailable);
        }
        let bytes = &remaining[..remaining.len().min(length)];
        deliver(parent, fs.file_protection(handle.node), bytes)?;
        handle.cursor += bytes.len();
        Ok(bytes.len())
    }

    pub(crate) fn write(&mut self, fs: &mut RamFs, fd: usize, bytes: &[u8]) -> Option<usize> {
        let handle = self.handle_mut(fd)?;
        if handle.access != Access::ReadWrite {
            return None;
        }
        let count = fs.write_at(handle.node, handle.cursor, bytes)?;
        handle.cursor += count;
        Some(count)
    }

    pub(crate) fn readdir(
        &mut self,
        fs: &RamFs,
        fd: usize,
        allowed_protection: FileProtection,
        deliver: impl FnOnce(Option<DirectoryId>, FileProtection, &[u8]) -> Result<(), FileReadError>,
    ) -> Result<usize, FileReadError> {
        let handle = self.handle_mut(fd).ok_or(FileReadError::Unavailable)?;
        let Node::Directory(directory) = handle.node else {
            return Err(FileReadError::Unavailable);
        };
        let (next, name) = fs
            .next_entry(directory, handle.cursor, allowed_protection)
            .unwrap_or((handle.cursor, &[]));
        deliver(Some(directory), FileProtection::Ordinary, name)?;
        handle.cursor = next;
        Ok(name.len())
    }

    pub(crate) fn close(&mut self, fs: &mut RamFs, fd: usize) -> Option<usize> {
        let handle = self
            .slots
            .iter_mut()
            .find_map(|slot| slot.take_if(|handle| handle.id == fd))?;
        fs.release(handle.node);
        Some(0)
    }

    pub(crate) fn goal_file_descriptor_count(&self, goal: usize) -> usize {
        self.slots
            .iter()
            .flatten()
            .filter(|handle| handle.is_goal_file(goal))
            .count()
    }

    pub(crate) fn revoke_goal_file(&mut self, fs: &mut RamFs, goal: usize) -> usize {
        let mut revoked = 0;
        for slot in &mut self.slots {
            if let Some(handle) = slot.take_if(|handle| handle.is_goal_file(goal)) {
                fs.release(handle.node);
                revoked += 1;
            }
        }
        revoked
    }

    pub(crate) fn close_all(&mut self, fs: &mut RamFs) {
        for handle in self.slots.iter_mut().filter_map(Option::take) {
            fs.release(handle.node);
        }
    }
}
