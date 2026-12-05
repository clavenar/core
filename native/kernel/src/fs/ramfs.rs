mod durable;
mod handles;
mod rename;

pub(crate) use durable::{RenameJournalFormat, SavedFiles};
pub(crate) use handles::{FileGrant, FileGrantMode, GrantArgument, GrantReplacement, TaskFs};
pub(crate) use rename::{
    DurableRename, FileCreationGrant, PreparedFileChanges, RenamePolicy, StagedFileChange,
    StagedFileChanges,
};

const LEGACY_FILE_COUNT: usize = 4;
const WRITABLE_FILE_COUNT: usize = 8;
const DIRECTORY_COUNT: usize = 4;
const NAME_LIMIT: usize = 64;
const CWD_PATH_CAPACITY: usize = DIRECTORY_COUNT * (NAME_LIMIT + 1);
pub(crate) const WRITABLE_FILE_CAPACITY: usize = 256;
pub(crate) const HELLO_FILE_CONTENTS: &[u8] = b"Hello from RamFS\r\n";
const GUEST_ONLY_FILE_NAME: &[u8] = b"guest-only.txt";
const INITRD_DIRECTORY_NAME: &[u8] = b"initrd";
// The worker reads one extra byte to detect input above its sealed stdin limit.
pub(crate) const INITRD_FILE_MAX_BYTES: usize =
    if clv_abi::wasm::MAX_MODULE_BYTES > clv_abi::wasm::MAX_STDIN_BYTES {
        clv_abi::wasm::MAX_MODULE_BYTES
    } else {
        clv_abi::wasm::MAX_STDIN_BYTES + 1
    };
// Stock bundle assets, an optional WASI command and its sealed input, and one SD input.
pub(crate) const INITRD_FILE_COUNT: usize = 18;

pub(crate) struct InitrdAssets([Option<InitrdFile>; INITRD_FILE_COUNT]);

struct InitrdFile {
    name: Name,
    contents: [u8; INITRD_FILE_MAX_BYTES],
    length: usize,
    protection: FileProtection,
}

impl InitrdAssets {
    pub(crate) const fn empty() -> Self {
        Self([const { None }; INITRD_FILE_COUNT])
    }

    pub(crate) fn clear(&mut self) {
        self.0.fill_with(|| None);
    }

    pub(crate) fn insert(
        &mut self,
        basename: &[u8],
        contents: &[u8],
        protection: FileProtection,
    ) -> Option<()> {
        if !basename
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
            || self.index(basename).is_some()
        {
            return None;
        }
        let slot = self.0.iter_mut().find(|file| file.is_none())?;
        let mut file = InitrdFile {
            name: Name::new(basename)?,
            contents: [0; INITRD_FILE_MAX_BYTES],
            length: contents.len(),
            protection,
        };
        file.contents
            .get_mut(..file.length)?
            .copy_from_slice(contents);
        *slot = Some(file);
        Some(())
    }

    fn index(&self, name: &[u8]) -> Option<usize> {
        self.0.iter().position(|file| {
            file.as_ref()
                .is_some_and(|file| file.name.as_bytes() == name)
        })
    }

    fn is_empty(&self) -> bool {
        self.0.iter().all(Option::is_none)
    }
}

struct BootFile {
    name: &'static [u8],
    contents: &'static [u8],
    protection: FileProtection,
}

const BOOT_FILES: [BootFile; 3] = [
    BootFile {
        name: b"hello.txt",
        contents: HELLO_FILE_CONTENTS,
        protection: FileProtection::Ordinary,
    },
    BootFile {
        name: b"about.txt",
        contents:
            b"Clavenar is a Rust operating system for bounded, capability-based autonomy.\r\n",
        protection: FileProtection::Ordinary,
    },
    BootFile {
        name: GUEST_ONLY_FILE_NAME,
        contents: b"Hello from guest-only RamFS\r\n",
        protection: FileProtection::GuestOnly,
    },
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirectoryId {
    Root,
    Initrd,
    Child(usize),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReadSource {
    File,
    VerifiedFile,
    Directory,
}

impl DirectoryId {
    pub(crate) fn contains(self, fs: &RamFs, directory: Self) -> bool {
        core::iter::successors(Some(directory), |dir| dir.parent(fs)).any(|dir| dir == self)
    }

    fn parent(self, fs: &RamFs) -> Option<Self> {
        match self {
            Self::Root => None,
            Self::Initrd => Some(Self::Root),
            Self::Child(index) => Some(fs.directories[index].as_ref()?.parent),
        }
    }
}

enum PathBase {
    WorkingDirectory(DirectoryId),
    Confined(DirectoryId),
}

#[derive(Clone, Copy)]
pub(crate) enum OpenMode {
    Read,
    WriteTruncate(FileProtection),
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum FileProtection {
    Ordinary,
    Internal,
    GuestOnly,
    Confidential,
    Secret,
}

impl FileProtection {
    pub(crate) const fn for_goal(egress: clv_abi::goal::EgressPolicy) -> Self {
        use clv_abi::goal::EgressPolicy;
        match egress {
            EgressPolicy::Scoped | EgressPolicy::Offline => Self::Ordinary,
            EgressPolicy::Internal => Self::Internal,
            EgressPolicy::GuestOnly => Self::GuestOnly,
            EgressPolicy::Confidential => Self::Confidential,
            EgressPolicy::Secret => Self::Secret,
        }
    }

    pub(crate) const fn is_protected(self) -> bool {
        !matches!(self, Self::Ordinary)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Node {
    Directory(DirectoryId),
    BootFile(usize),
    InitrdFile(usize),
    WritableFile(usize),
}

enum ResolvedPath<'a> {
    Directory(DirectoryId),
    Entry(DirectoryId, &'a [u8]),
}

#[derive(Clone)]
struct Name {
    bytes: [u8; NAME_LIMIT],
    length: usize,
}

impl Name {
    fn valid(name: &[u8]) -> bool {
        (1..=NAME_LIMIT).contains(&name.len())
            && name != b"."
            && name != b".."
            && !name.iter().any(|&byte| byte == b'/' || byte == 0)
    }

    fn new(name: &[u8]) -> Option<Self> {
        if !Self::valid(name) {
            return None;
        }
        let mut bytes = [0; NAME_LIMIT];
        bytes[..name.len()].copy_from_slice(name);
        Some(Self {
            bytes,
            length: name.len(),
        })
    }

    fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.length]
    }
}

struct Directory {
    parent: DirectoryId,
    name: Name,
}

struct WritableFile {
    parent: DirectoryId,
    name: Name,
    contents: [u8; WRITABLE_FILE_CAPACITY],
    length: usize,
    linked: bool,
    protection: FileProtection,
    last_modified: Revision,
    // Handles, goal transactions and the journal binding retain this file's identity.
    references: usize,
}

impl WritableFile {
    fn new(parent: DirectoryId, name: &[u8], protection: FileProtection) -> Option<Self> {
        Some(Self {
            parent,
            name: Name::new(name)?,
            contents: [0; WRITABLE_FILE_CAPACITY],
            length: 0,
            linked: true,
            protection,
            last_modified: Revision(0),
            references: 0,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Revision(u64);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct RenameSourceVersion {
    index: usize,
    revision: Revision,
}

impl Revision {
    fn next(self) -> Option<Self> {
        self.0.checked_add(1).map(Self)
    }

    fn advance(&mut self) -> Option<()> {
        *self = self.next()?;
        Some(())
    }
}

pub(crate) struct RamFs {
    initrd: InitrdAssets,
    initrd_mounted: bool,
    directories: [Option<Directory>; DIRECTORY_COUNT],
    writable_file_limit: usize,
    writable: [Option<WritableFile>; WRITABLE_FILE_COUNT],
    durable_files: [Option<durable::SavedFile>; WRITABLE_FILE_COUNT],
    durable_directories: [bool; DIRECTORY_COUNT],
    durable_publication: Option<durable::DurablePublication>,
    next_handle_id: usize,
    revision: Revision,
}

impl RamFs {
    pub(crate) const fn new() -> Self {
        Self {
            initrd: InitrdAssets::empty(),
            initrd_mounted: false,
            directories: [const { None }; DIRECTORY_COUNT],
            writable_file_limit: LEGACY_FILE_COUNT,
            writable: [const { None }; WRITABLE_FILE_COUNT],
            durable_files: [const { None }; WRITABLE_FILE_COUNT],
            durable_directories: [false; DIRECTORY_COUNT],
            durable_publication: None,
            next_handle_id: 0,
            revision: Revision(0),
        }
    }

    pub(crate) fn boot_assets(&mut self) -> &mut InitrdAssets {
        &mut self.initrd
    }

    pub(crate) fn mount_initrd(&mut self) -> bool {
        if self.initrd_mounted || self.initrd.is_empty() {
            return true;
        }
        if self
            .lookup(DirectoryId::Root, INITRD_DIRECTORY_NAME)
            .is_some()
        {
            self.initrd.clear();
            return false;
        }
        self.initrd_mounted = true;
        true
    }

    fn file_protection(&self, node: Node) -> FileProtection {
        match node {
            Node::Directory(_) => FileProtection::Ordinary,
            Node::BootFile(index) => BOOT_FILES[index].protection,
            Node::InitrdFile(index) => {
                self.initrd.0[index]
                    .as_ref()
                    .expect("mounted initrd file must exist")
                    .protection
            }
            Node::WritableFile(index) => self.writable[index]
                .as_ref()
                .map_or(FileProtection::Ordinary, |file| file.protection),
        }
    }

    fn rename_source(&self, node: Node) -> Option<(usize, &WritableFile)> {
        let Node::WritableFile(index) = node else {
            return None;
        };
        let file = self.writable[index]
            .as_ref()
            .filter(|file| file.linked && !file.protection.is_protected())?;
        Some((index, file))
    }

    fn rename_source_version(&self, node: Node) -> Option<RenameSourceVersion> {
        let (index, file) = self.rename_source(node)?;
        Some(RenameSourceVersion {
            index,
            revision: file.last_modified,
        })
    }

    fn open(
        &mut self,
        base: PathBase,
        path: &[u8],
        mode: OpenMode,
        allowed_protection: FileProtection,
    ) -> Option<Node> {
        let write_policy = match mode {
            OpenMode::Read => None,
            OpenMode::WriteTruncate(protection) => Some(protection),
        };
        let (parent, name) = match self.resolve_path(base, path)? {
            ResolvedPath::Directory(directory) => {
                return write_policy.is_none().then_some(Node::Directory(directory));
            }
            ResolvedPath::Entry(parent, name) => (parent, name),
        };
        let requires_directory = path.ends_with(b"/");
        if let Some(node) = self.lookup(parent, name) {
            if self.file_protection(node) > allowed_protection {
                return None;
            }
            return match node {
                Node::Directory(_) if write_policy.is_none() => Some(node),
                Node::BootFile(_) | Node::InitrdFile(_)
                    if write_policy.is_none() && !requires_directory =>
                {
                    Some(node)
                }
                Node::WritableFile(index) if !requires_directory => {
                    let file = self.writable[index].as_mut()?;
                    if let Some(protection) = write_policy {
                        if file.protection != protection {
                            return None;
                        }
                        self.revision.advance()?;
                        file.last_modified = self.revision;
                        file.contents.fill(0);
                        file.length = 0;
                    }
                    Some(node)
                }
                _ => None,
            };
        }
        if requires_directory || parent == DirectoryId::Initrd {
            return None;
        }

        let index = self.vacant_writable_file()?;
        let mut file = WritableFile::new(parent, name, write_policy?)?;
        self.revision.advance()?;
        file.last_modified = self.revision;
        self.writable[index] = Some(file);
        Some(Node::WritableFile(index))
    }

    fn vacant_writable_file(&self) -> Option<usize> {
        self.writable[..self.writable_file_limit]
            .iter()
            .position(Option::is_none)
    }

    fn mkdir(&mut self, cwd: DirectoryId, path: &[u8]) -> Option<usize> {
        let ResolvedPath::Entry(parent, name) =
            self.resolve_path(PathBase::WorkingDirectory(cwd), path)?
        else {
            return None;
        };
        if parent == DirectoryId::Initrd || self.lookup(parent, name).is_some() {
            return None;
        }
        let index = self.directories.iter().position(Option::is_none)?;
        let directory = Directory {
            parent,
            name: Name::new(name)?,
        };
        self.revision.advance()?;
        self.directories[index] = Some(directory);
        Some(0)
    }

    fn rmdir(
        &mut self,
        cwd: DirectoryId,
        path: &[u8],
        in_use: impl FnOnce(DirectoryId) -> bool,
    ) -> Option<usize> {
        let ResolvedPath::Entry(parent, name) =
            self.resolve_path(PathBase::WorkingDirectory(cwd), path)?
        else {
            return None;
        };
        let Node::Directory(directory @ DirectoryId::Child(index)) = self.lookup(parent, name)?
        else {
            return None;
        };
        if self
            .next_entry(directory, 0, FileProtection::Secret)
            .is_some()
            || self.durable_directory_in_use(directory)
            || in_use(directory)
        {
            return None;
        }
        self.revision.advance()?;
        self.directories[index] = None;
        Some(0)
    }

    fn unlink(&mut self, cwd: DirectoryId, path: &[u8]) -> Option<usize> {
        if path.ends_with(b"/") {
            return None;
        }
        let ResolvedPath::Entry(parent, name) =
            self.resolve_path(PathBase::WorkingDirectory(cwd), path)?
        else {
            return None;
        };
        let Node::WritableFile(index) = self.lookup(parent, name)? else {
            return None;
        };
        self.revision.advance()?;
        self.unlink_writable(index);
        Some(0)
    }

    fn unlink_writable(&mut self, index: usize) {
        let slot = &mut self.writable[index];
        let file = slot.as_mut().expect("linked writable file");
        if file.references == 0 {
            *slot = None;
        } else {
            file.linked = false;
        }
    }

    fn absolute_path<'a>(
        &self,
        mut directory: DirectoryId,
        leaf: Option<&[u8]>,
        buffer: &'a mut [u8],
    ) -> Option<&'a [u8]> {
        let mut start = buffer.len();
        let mut prepend = |name: &[u8]| {
            let end = start;
            start = start.checked_sub(name.len() + 1)?;
            buffer[start] = b'/';
            buffer[start + 1..end].copy_from_slice(name);
            Some(())
        };
        if let Some(name) = leaf {
            prepend(name)?;
        }
        while let DirectoryId::Child(index) = directory {
            let entry = self.directories[index].as_ref()?;
            prepend(entry.name.as_bytes())?;
            directory = entry.parent;
        }
        if directory == DirectoryId::Initrd {
            prepend(INITRD_DIRECTORY_NAME)?;
        }
        if start == buffer.len() {
            start = start.checked_sub(1)?;
            buffer[start] = b'/';
        }
        Some(&buffer[start..])
    }

    fn resolve_directory(&self, cwd: DirectoryId, path: &[u8]) -> Option<DirectoryId> {
        match self.resolve_path(PathBase::WorkingDirectory(cwd), path)? {
            ResolvedPath::Directory(directory) => Some(directory),
            ResolvedPath::Entry(parent, name) => match self.lookup(parent, name)? {
                Node::Directory(directory) => Some(directory),
                _ => None,
            },
        }
    }

    fn resolve_path<'a>(&self, base: PathBase, path: &'a [u8]) -> Option<ResolvedPath<'a>> {
        if path.is_empty() {
            return None;
        }
        let absolute = path.starts_with(b"/");
        let (mut directory, boundary) = match base {
            PathBase::WorkingDirectory(_) if absolute => (DirectoryId::Root, None),
            PathBase::WorkingDirectory(directory) => (directory, None),
            PathBase::Confined(directory) if !absolute => (directory, Some(directory)),
            PathBase::Confined(_) => return None,
        };
        let mut components = path
            .split(|&byte| byte == b'/')
            .filter(|part| !part.is_empty())
            .peekable();
        while let Some(component) = components.next() {
            match component {
                b"." => {}
                b".." => {
                    if boundary == Some(directory) {
                        return None;
                    }
                    if directory != DirectoryId::Root {
                        directory = directory.parent(self)?;
                    }
                }
                name if components.peek().is_none() => {
                    return Some(ResolvedPath::Entry(directory, name));
                }
                name => {
                    let Node::Directory(next) = self.lookup(directory, name)? else {
                        return None;
                    };
                    directory = next;
                }
            }
        }
        Some(ResolvedPath::Directory(directory))
    }

    fn lookup(&self, parent: DirectoryId, name: &[u8]) -> Option<Node> {
        if parent == DirectoryId::Initrd {
            return self
                .initrd
                .index(name)
                .filter(|_| self.initrd_mounted)
                .map(Node::InitrdFile);
        }
        if parent == DirectoryId::Root && name == INITRD_DIRECTORY_NAME && self.initrd_mounted {
            return Some(Node::Directory(DirectoryId::Initrd));
        }
        if parent == DirectoryId::Root
            && let Some(index) = BOOT_FILES
                .iter()
                .position(|file| file.name == name && self.boot_file_visible(file))
        {
            return Some(Node::BootFile(index));
        }
        if let Some(index) = self.directories.iter().position(|slot| {
            slot.as_ref()
                .is_some_and(|dir| dir.parent == parent && dir.name.as_bytes() == name)
        }) {
            return Some(Node::Directory(DirectoryId::Child(index)));
        }
        self.writable
            .iter()
            .position(|slot| {
                slot.as_ref().is_some_and(|file| {
                    file.linked && file.parent == parent && file.name.as_bytes() == name
                })
            })
            .map(Node::WritableFile)
    }

    fn boot_file_visible(&self, file: &BootFile) -> bool {
        // A durable journal from an earlier kernel may already own the fixture's name.
        file.name != GUEST_ONLY_FILE_NAME
            || !self.writable.iter().flatten().any(|saved| {
                saved.linked
                    && saved.parent == DirectoryId::Root
                    && saved.name.as_bytes() == file.name
            })
    }

    fn retain(&mut self, node: Node) {
        if let Node::WritableFile(index) = node {
            let file = self.writable[index]
                .as_mut()
                .expect("writable file must exist when retained");
            file.references += 1;
        }
    }

    fn release(&mut self, node: Node) {
        if let Node::WritableFile(index) = node {
            let slot = &mut self.writable[index];
            let file = slot
                .as_mut()
                .expect("retained writable file must still occupy its slot");
            file.references -= 1;
            if file.references == 0 && !file.linked {
                *slot = None;
            }
        }
    }

    /// A retained, unlinked file still has contents but no directory in the live tree.
    fn readable_file(&self, node: Node) -> Option<(&[u8], Option<DirectoryId>)> {
        match node {
            Node::Directory(_) => None,
            Node::BootFile(index) => Some((BOOT_FILES[index].contents, Some(DirectoryId::Root))),
            Node::InitrdFile(index) => {
                let file = self.initrd.0[index].as_ref()?;
                Some((&file.contents[..file.length], Some(DirectoryId::Initrd)))
            }
            Node::WritableFile(index) => {
                let file = self.writable[index].as_ref()?;
                Some((
                    &file.contents[..file.length],
                    file.linked.then_some(file.parent),
                ))
            }
        }
    }

    fn write_at(&mut self, node: Node, offset: usize, bytes: &[u8]) -> Option<usize> {
        let Node::WritableFile(index) = node else {
            return None;
        };
        if bytes.is_empty() {
            return Some(0);
        }
        let file = self.writable[index].as_mut()?;
        let end = offset.checked_add(bytes.len())?;
        let destination = file.contents.get_mut(offset..end)?;
        if file.linked {
            self.revision.advance()?;
            file.last_modified = self.revision;
        }
        destination.copy_from_slice(bytes);
        file.length = file.length.max(end);
        Some(bytes.len())
    }

    fn next_entry(
        &self,
        parent: DirectoryId,
        cursor: usize,
        allowed_protection: FileProtection,
    ) -> Option<(usize, &[u8])> {
        let boot_names = BOOT_FILES.iter().map(|file| {
            (parent == DirectoryId::Root
                && file.protection <= allowed_protection
                && self.boot_file_visible(file))
            .then_some(file.name)
        });
        let file_names = self.writable[..self.writable_file_limit]
            .iter()
            .map(|slot| {
                let file = slot.as_ref().filter(|file| {
                    file.linked && file.parent == parent && file.protection <= allowed_protection
                })?;
                Some(file.name.as_bytes())
            });
        let directory_names = self.directories.iter().map(|slot| {
            let dir = slot.as_ref().filter(|dir| dir.parent == parent)?;
            Some(dir.name.as_bytes())
        });
        let mount =
            (parent == DirectoryId::Root && self.initrd_mounted).then_some(INITRD_DIRECTORY_NAME);
        let initrd_names = self.initrd.0.iter().map(|file| {
            let file = file.as_ref().filter(|file| {
                parent == DirectoryId::Initrd
                    && self.initrd_mounted
                    && file.protection <= allowed_protection
            })?;
            Some(file.name.as_bytes())
        });
        // Keep cursor positions tied to slots across removals.
        boot_names
            .chain(file_names)
            .chain(directory_names)
            .chain(core::iter::once(mount))
            .chain(initrd_names)
            .enumerate()
            .skip(cursor)
            .find_map(|(index, name)| name.map(|name| (index + 1, name)))
    }
}
