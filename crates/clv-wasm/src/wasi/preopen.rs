use crate::{Error, Fuel, Memory};

use super::{
    BADF, DIRECTORY_INODE, Descriptor, FAULT, FD_FILESTAT_GET, FDFLAG_NONBLOCK, FILETYPE_DIRECTORY,
    FILETYPE_REGULAR_FILE, INPUT_INODE, INVAL, MAX_STDIN_BYTES, NOTCAPABLE, STDIN_RIGHTS, SUCCESS,
    SealedInput, implied_rights, write_descriptor_result, write_filestat,
};

const DIRECTORY_FD: i32 = 3;
const FIRST_OPEN_FD: i32 = 4;
const MAX_OPEN_DESCRIPTORS: usize = 4;
const PATH_OPEN: u64 = 1 << 13;
const FD_READDIR: u64 = 1 << 14;
const PATH_READLINK: u64 = 1 << 15;
const PATH_FILESTAT_GET: u64 = 1 << 18;
const DIRECTORY_RIGHTS: u64 =
    PATH_OPEN | FD_READDIR | PATH_READLINK | PATH_FILESTAT_GET | FD_FILESTAT_GET;
const ISDIR: i32 = 31;
const MFILE: i32 = 33;
const NAMETOOLONG: i32 = 37;
const NOENT: i32 = 44;
const NOTDIR: i32 = 54;
const OPEN_DIRECTORY: i64 = 1 << 1;
const SYMLINK_FOLLOW: i64 = 1;
const MAX_PATH_BYTES: usize = 64;
const DIRECTORY_NAME: &[u8] = b".";
const INPUT_NAME: &[u8] = b"input";
const DIRENT_BYTES: usize = 24;
const MAX_DIRECTORY_BYTES: usize = (DIRENT_BYTES + MAX_PATH_BYTES) * MAX_PREOPEN_FILES;

pub const MAX_PREOPEN_FILES: usize = 4;
pub const MAX_PREOPEN_BYTES: usize = MAX_STDIN_BYTES;

/// One immutable file with a relative path under the command's preopen.
#[derive(Clone, Copy)]
pub struct WasiInputFile<'a> {
    pub name: &'a [u8],
    pub bytes: &'a [u8],
}

impl WasiInputFile<'_> {
    /// Validate a bounded archive's file paths and byte count before use.
    pub fn validate(files: &[Self]) -> Result<(), Error> {
        if files.len() > MAX_PREOPEN_FILES {
            return Err(Error::LimitExceeded);
        }
        let mut bytes = 0usize;
        for (index, file) in files.iter().enumerate() {
            if !valid_file_name(file.name)
                || files[..index]
                    .iter()
                    .any(|other| overlapping_paths(other.name, file.name))
            {
                return Err(Error::InvalidArgument);
            }
            bytes = bytes
                .checked_add(file.bytes.len())
                .ok_or(Error::LimitExceeded)?;
            if bytes > MAX_PREOPEN_BYTES {
                return Err(Error::LimitExceeded);
            }
        }
        Ok(())
    }
}

pub(crate) struct Preopen<'a> {
    files: [WasiInputFile<'a>; MAX_PREOPEN_FILES],
    file_count: usize,
    first_inode: u64,
    descriptor: Descriptor,
    opened: [Option<Opened<'a>>; MAX_OPEN_DESCRIPTORS],
}

enum Opened<'a> {
    File(SealedInput<'a>),
    Directory(Directory<'a>, Descriptor),
}

#[derive(Clone, Copy)]
struct Directory<'a> {
    prefix: &'a [u8],
    inode: u64,
}

const ROOT_DIRECTORY: Directory<'static> = Directory {
    prefix: b"",
    inode: DIRECTORY_INODE,
};

impl Opened<'_> {
    fn descriptor(&self) -> (u8, &Descriptor) {
        match self {
            Self::File(input) => (FILETYPE_REGULAR_FILE, &input.descriptor),
            Self::Directory(_, descriptor) => (FILETYPE_DIRECTORY, descriptor),
        }
    }
}

impl<'a> Preopen<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self::with_files(
            &[WasiInputFile {
                name: INPUT_NAME,
                bytes,
            }],
            INPUT_INODE,
        )
    }

    pub(crate) fn from_files(files: &[WasiInputFile<'a>]) -> Result<Self, Error> {
        WasiInputFile::validate(files)?;
        // Explicit files are independent of stdin and have their own inode numbers.
        Ok(Self::with_files(files, INPUT_INODE + 1))
    }

    fn with_files(files: &[WasiInputFile<'a>], first_inode: u64) -> Self {
        let mut descriptor = Descriptor::new(DIRECTORY_RIGHTS);
        descriptor.inheriting = STDIN_RIGHTS | DIRECTORY_RIGHTS;
        let mut entries = [WasiInputFile {
            name: b"",
            bytes: b"",
        }; MAX_PREOPEN_FILES];
        entries[..files.len()].copy_from_slice(files);
        Self {
            files: entries,
            file_count: files.len(),
            first_inode,
            descriptor,
            opened: [const { None }; MAX_OPEN_DESCRIPTORS],
        }
    }

    fn files(&self) -> &[WasiInputFile<'a>] {
        &self.files[..self.file_count]
    }

    fn index(fd: i32) -> Option<usize> {
        let index = usize::try_from(fd.checked_sub(FIRST_OPEN_FD)?).ok()?;
        (index < MAX_OPEN_DESCRIPTORS).then_some(index)
    }

    pub(super) fn input(&self, fd: i32) -> Option<&SealedInput<'a>> {
        match self.opened.get(Self::index(fd)?)?.as_ref()? {
            Opened::File(input) => Some(input),
            Opened::Directory(_, _) => None,
        }
    }

    pub(super) fn input_mut(&mut self, fd: i32) -> Option<&mut SealedInput<'a>> {
        match self.opened.get_mut(Self::index(fd)?)?.as_mut()? {
            Opened::File(input) => Some(input),
            Opened::Directory(_, _) => None,
        }
    }

    pub(super) fn descriptor(&self, fd: i32) -> Option<(u8, &Descriptor)> {
        if fd == DIRECTORY_FD {
            return Some((FILETYPE_DIRECTORY, &self.descriptor));
        }
        Some(self.opened.get(Self::index(fd)?)?.as_ref()?.descriptor())
    }

    pub(super) fn descriptor_mut(&mut self, fd: i32) -> Option<&mut Descriptor> {
        if fd == DIRECTORY_FD {
            return Some(&mut self.descriptor);
        }
        Some(match self.opened.get_mut(Self::index(fd)?)?.as_mut()? {
            Opened::File(input) => &mut input.descriptor,
            Opened::Directory(_, descriptor) => descriptor,
        })
    }

    pub(super) fn renumber_opened(&mut self, from: i32, to: i32) -> i32 {
        let [Some(source), Some(target)] = [from, to].map(Self::index) else {
            return NOTCAPABLE;
        };
        if self.opened[target]
            .as_ref()
            .is_none_or(|entry| entry.descriptor().1.closed)
        {
            return BADF;
        }
        // The caller checked that the source is open. Move the descriptor and its state together.
        let Some(mut entry) = self.opened[source].take() else {
            return BADF;
        };
        if let Opened::File(input) = &mut entry {
            input.fd = to;
        }
        self.opened[target] = Some(entry);
        SUCCESS
    }

    fn directory(&self, fd: i32) -> Option<(Directory<'a>, &Descriptor)> {
        if fd == DIRECTORY_FD {
            return Some((ROOT_DIRECTORY, &self.descriptor));
        }
        match self.opened.get(Self::index(fd)?)?.as_ref()? {
            Opened::Directory(directory, descriptor) => Some((*directory, descriptor)),
            Opened::File(_) => None,
        }
    }

    fn subdirectory(&self, file: usize, prefix_bytes: usize) -> Directory<'a> {
        // The first file under a prefix and the prefix length identify each synthetic directory.
        let inode =
            self.first_inode + (MAX_PREOPEN_FILES + file * MAX_PATH_BYTES + prefix_bytes) as u64;
        Directory {
            prefix: &self.files[file].name[..prefix_bytes],
            inode,
        }
    }

    fn status(&self, fd: i32, rights: u64) -> i32 {
        self.directory(fd)
            .map_or(BADF, |(_, descriptor)| descriptor.status(rights))
    }

    pub(super) fn refuse_path_change(&self, directories: &[i32]) -> i32 {
        // Check the directory capabilities before reading any path buffers.
        if directories.iter().any(|&fd| self.status(fd, 0) != SUCCESS) {
            return BADF;
        }
        NOTCAPABLE
    }

    pub(super) fn prestat(
        &self,
        fd: i32,
        address: i32,
        memory: &mut Memory,
        fuel: &mut Fuel,
    ) -> Result<i32, Error> {
        if fd != DIRECTORY_FD {
            return Ok(BADF);
        }
        let status = self.descriptor.status(0);
        if status != SUCCESS {
            return Ok(status);
        }
        let mut prestat = [0; 8];
        prestat[4..8].copy_from_slice(&(DIRECTORY_NAME.len() as u32).to_le_bytes());
        write_descriptor_result(address, &prestat, memory, fuel)
    }

    pub(super) fn prestat_name(
        &self,
        fd: i32,
        address: i32,
        length: i32,
        memory: &mut Memory,
        fuel: &mut Fuel,
    ) -> Result<i32, Error> {
        if fd != DIRECTORY_FD {
            return Ok(BADF);
        }
        let status = self.descriptor.status(0);
        if status != SUCCESS {
            return Ok(status);
        }
        let length = length as u32 as usize;
        if length < DIRECTORY_NAME.len() {
            return Ok(NAMETOOLONG);
        }
        if memory.check_range(address as u32, length).is_err() {
            return Ok(FAULT);
        }
        write_descriptor_result(address, DIRECTORY_NAME, memory, fuel)
    }

    pub(super) fn open(
        &mut self,
        &[
            fd,
            lookup,
            path,
            length,
            flags,
            rights,
            inheriting,
            fd_flags,
            result,
        ]: &[i64; 9],
        memory: &mut Memory,
        fuel: &mut Fuel,
    ) -> Result<i32, Error> {
        let Some((directory, parent)) = self.directory(fd as i32) else {
            return Ok(BADF);
        };
        let status = parent.status(PATH_OPEN);
        if status != SUCCESS {
            return Ok(status);
        }
        let rights = implied_rights(rights as u64);
        let inheriting = implied_rights(inheriting as u64);
        if flags & !OPEN_DIRECTORY != 0
            || fd_flags & !i64::from(FDFLAG_NONBLOCK) != 0
            || lookup & !SYMLINK_FOLLOW != 0
            || (rights | inheriting) & !parent.inheriting != 0
        {
            return Ok(NOTCAPABLE);
        }
        let mut descriptor = Descriptor::new(rights);
        descriptor.flags = fd_flags as u16;
        let mut entry =
            match self.lookup_path(directory, path as u32, length as u32, memory, fuel)? {
                PathLookup::File(_) if flags != 0 => return Ok(NOTDIR),
                PathLookup::File(index) => {
                    descriptor.rights &= STDIN_RIGHTS;
                    Opened::File(SealedInput {
                        fd: 0,
                        inode: self.first_inode + index as u64,
                        bytes: self.files[index].bytes,
                        position: 0,
                        descriptor,
                    })
                }
                PathLookup::Directory(_) if flags == 0 => return Ok(ISDIR),
                PathLookup::Directory(scope) => {
                    descriptor.rights &= DIRECTORY_RIGHTS;
                    descriptor.inheriting = inheriting;
                    Opened::Directory(scope, descriptor)
                }
                PathLookup::Rejected(error) => return Ok(error),
            };
        let Some((index, slot)) = self.opened.iter_mut().enumerate().find(|(_, slot)| {
            slot.as_ref()
                .is_none_or(|entry| entry.descriptor().1.closed)
        }) else {
            return Ok(MFILE);
        };
        let fd = FIRST_OPEN_FD + index as i32;
        let status = write_descriptor_result(result as i32, &fd.to_le_bytes(), memory, fuel)?;
        if status == SUCCESS {
            if let Opened::File(file) = &mut entry {
                file.fd = fd;
            }
            *slot = Some(entry);
        }
        Ok(status)
    }

    pub(super) fn read_directory(
        &self,
        [fd, buffer, length, result]: [i32; 4],
        cookie: u64,
        memory: &mut Memory,
        fuel: &mut Fuel,
    ) -> Result<i32, Error> {
        let Some((scope, descriptor)) = self.directory(fd) else {
            return Ok(BADF);
        };
        let status = descriptor.status(FD_READDIR);
        if status != SUCCESS {
            return Ok(status);
        }
        let length = length as u32 as usize;
        if memory.check_range(buffer as u32, length).is_err()
            || memory.check_range(result as u32, size_of::<u32>()).is_err()
        {
            return Ok(FAULT);
        }
        let Ok(start) = usize::try_from(cookie) else {
            return Ok(INVAL);
        };
        let mut directory = [0; MAX_DIRECTORY_BYTES];
        let mut names: [&[u8]; MAX_PREOPEN_FILES] = [b""; MAX_PREOPEN_FILES];
        let mut entries = 0;
        let mut end = 0;
        for (index, file) in self.files().iter().enumerate() {
            let Some(relative) = file.name.strip_prefix(scope.prefix) else {
                continue;
            };
            let (name, inode, kind) = match relative.iter().position(|&byte| byte == b'/') {
                Some(separator) => {
                    let prefix_bytes = scope.prefix.len() + separator + 1;
                    let directory = self.subdirectory(index, prefix_bytes);
                    (&relative[..separator], directory.inode, FILETYPE_DIRECTORY)
                }
                None => (
                    relative,
                    self.first_inode + index as u64,
                    FILETYPE_REGULAR_FILE,
                ),
            };
            if names[..entries].contains(&name) {
                continue;
            }
            names[entries] = name;
            entries += 1;
            if entries <= start || end >= length {
                continue;
            }
            let next = end + DIRENT_BYTES + name.len();
            let entry = &mut directory[end..next];
            entry[..8].copy_from_slice(&(entries as u64).to_le_bytes());
            entry[8..16].copy_from_slice(&inode.to_le_bytes());
            entry[16..20].copy_from_slice(&(name.len() as u32).to_le_bytes());
            entry[20] = kind;
            entry[DIRENT_BYTES..].copy_from_slice(name);
            end = next;
        }
        if start > entries {
            return Ok(INVAL);
        }
        let count = end.min(length);
        fuel.charge(count + size_of::<u32>())?;
        memory.write(buffer as u32, 0, &directory[..count])?;
        memory.write(result as u32, 0, &(count as u32).to_le_bytes())?;
        Ok(SUCCESS)
    }

    pub(super) fn filestat(
        &self,
        fd: i32,
        result: i32,
        memory: &mut Memory,
        fuel: &mut Fuel,
    ) -> Result<i32, Error> {
        if let Some(file) = self.input(fd) {
            return file.filestat(result, memory, fuel);
        }
        let Some((directory, descriptor)) = self.directory(fd) else {
            return Ok(BADF);
        };
        let status = descriptor.status(FD_FILESTAT_GET);
        if status != SUCCESS {
            return Ok(status);
        }
        write_filestat(FILETYPE_DIRECTORY, directory.inode, 0, result, memory, fuel)
    }

    pub(super) fn path_filestat(
        &self,
        [fd, flags, path, length, result]: [i32; 5],
        memory: &mut Memory,
        fuel: &mut Fuel,
    ) -> Result<i32, Error> {
        let Some((directory, descriptor)) = self.directory(fd) else {
            return Ok(BADF);
        };
        let status = descriptor.status(PATH_FILESTAT_GET);
        if status != SUCCESS {
            return Ok(status);
        }
        if i64::from(flags) & !SYMLINK_FOLLOW != 0 {
            return Ok(NOTCAPABLE);
        }
        match self.lookup_path(directory, path as u32, length as u32, memory, fuel)? {
            PathLookup::File(index) => write_filestat(
                FILETYPE_REGULAR_FILE,
                self.first_inode + index as u64,
                self.files[index].bytes.len(),
                result,
                memory,
                fuel,
            ),
            PathLookup::Directory(found) => {
                write_filestat(FILETYPE_DIRECTORY, found.inode, 0, result, memory, fuel)
            }
            PathLookup::Rejected(error) => Ok(error),
        }
    }

    pub(super) fn read_link(
        &self,
        [fd, path, length, output, capacity, result]: [i32; 6],
        memory: &Memory,
        fuel: &mut Fuel,
    ) -> Result<i32, Error> {
        let Some((directory, descriptor)) = self.directory(fd) else {
            return Ok(BADF);
        };
        let status = descriptor.status(PATH_READLINK);
        if status != SUCCESS {
            return Ok(status);
        }
        if memory
            .check_range(output as u32, capacity as u32 as usize)
            .is_err()
            || memory.check_range(result as u32, size_of::<u32>()).is_err()
        {
            return Ok(FAULT);
        }
        Ok(
            match self.lookup_path(directory, path as u32, length as u32, memory, fuel)? {
                PathLookup::File(_) | PathLookup::Directory(_) => INVAL,
                PathLookup::Rejected(error) => error,
            },
        )
    }

    fn lookup_path(
        &self,
        directory: Directory<'a>,
        path: u32,
        length: u32,
        memory: &Memory,
        fuel: &mut Fuel,
    ) -> Result<PathLookup<'a>, Error> {
        let length = length as usize;
        if length > MAX_PATH_BYTES {
            return Ok(PathLookup::Rejected(NAMETOOLONG));
        }
        let mut name = [0; MAX_PATH_BYTES];
        if memory.read(path, 0, &mut name[..length]).is_err() {
            return Ok(PathLookup::Rejected(FAULT));
        }
        fuel.charge(length)?;
        let mut name = &name[..length];
        while let Some(tail) = name.strip_prefix(b"./") {
            name = tail;
        }
        if name == DIRECTORY_NAME || (name.is_empty() && length != 0) {
            return Ok(PathLookup::Directory(directory));
        }
        if !valid_file_name(name) {
            return Ok(PathLookup::Rejected(NOENT));
        }
        for (index, file) in self.files().iter().enumerate() {
            let Some(relative) = file.name.strip_prefix(directory.prefix) else {
                continue;
            };
            if relative == name {
                return Ok(PathLookup::File(index));
            }
            if is_below(relative, name) {
                let prefix_bytes = directory.prefix.len() + name.len() + 1;
                return Ok(PathLookup::Directory(
                    self.subdirectory(index, prefix_bytes),
                ));
            }
        }
        Ok(PathLookup::Rejected(NOENT))
    }
}

enum PathLookup<'a> {
    File(usize),
    Directory(Directory<'a>),
    Rejected(i32),
}

fn valid_file_name(name: &[u8]) -> bool {
    name.len() <= MAX_PATH_BYTES
        && !name.contains(&0)
        && name
            .split(|&byte| byte == b'/')
            .all(|component| !matches!(component, b"" | b"." | b".."))
}

fn is_below(path: &[u8], parent: &[u8]) -> bool {
    path.strip_prefix(parent)
        .is_some_and(|suffix| suffix.starts_with(b"/"))
}

fn overlapping_paths(left: &[u8], right: &[u8]) -> bool {
    left == right || is_below(left, right) || is_below(right, left)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        MemoryLimits,
        wasi::{FD_READ, FD_WRITE, close},
    };

    #[test]
    fn subdirectory_scope_survives_reopen_and_renumber() {
        let mut memory = Memory::new(Some(MemoryLimits {
            initial: 1,
            maximum: 1,
        }));
        let mut preopen = Preopen::from_files(&[
            WasiInputFile {
                name: b"models/a/weights",
                bytes: b"local",
            },
            WasiInputFile {
                name: b"models/b/weights",
                bytes: b"other",
            },
        ])
        .unwrap();
        let mut fuel = Fuel::new(1024).unwrap();
        let rights = (DIRECTORY_RIGHTS | FD_READ) as i64;
        let child = i64::from(FIRST_OPEN_FD);
        let alias = child + 1;
        let mut open = [
            i64::from(DIRECTORY_FD),
            0,
            0,
            8,
            OPEN_DIRECTORY,
            rights,
            rights,
            0,
            64,
        ];
        memory.write(0, 0, b"models/a").unwrap();
        assert_eq!(preopen.open(&open, &mut memory, &mut fuel), Ok(SUCCESS));

        assert_eq!(
            preopen.filestat(child as i32, 96, &mut memory, &mut fuel),
            Ok(SUCCESS)
        );
        let mut stat = [0; 64];
        memory.read(96, 0, &mut stat).unwrap();
        assert_ne!(stat[8..16], DIRECTORY_INODE.to_le_bytes());
        assert_eq!(stat[16], FILETYPE_DIRECTORY);

        memory.write(0, 0, b".").unwrap();
        open[0] = child;
        open[3] = 1;
        assert_eq!(preopen.open(&open, &mut memory, &mut fuel), Ok(SUCCESS));
        assert_eq!(preopen.renumber_opened(child as i32, alias as i32), SUCCESS);
        assert!(preopen.descriptor(child as i32).is_none());
        assert_eq!(
            preopen.filestat(alias as i32, 96, &mut memory, &mut fuel),
            Ok(SUCCESS)
        );
        let mut moved_stat = [0; 64];
        memory.read(96, 0, &mut moved_stat).unwrap();
        assert_eq!(moved_stat, stat);

        let read = [alias as i32, 96, 64, 64];
        assert_eq!(
            preopen.read_directory(read, 0, &mut memory, &mut fuel),
            Ok(SUCCESS)
        );
        let mut entry = [0; DIRENT_BYTES + 7];
        memory.read(96, 0, &mut entry).unwrap();
        assert_eq!(
            (entry[0], entry[20], &entry[DIRENT_BYTES..]),
            (1, FILETYPE_REGULAR_FILE, &b"weights"[..])
        );
        assert_eq!(
            preopen.read_directory(read, 2, &mut memory, &mut fuel),
            Ok(INVAL)
        );

        open = [alias, 0, 0, 7, 0, FD_READ as i64, 0, 0, 64];
        memory.write(0, 0, b"weights").unwrap();
        assert_eq!(preopen.open(&open, &mut memory, &mut fuel), Ok(SUCCESS));
        assert_eq!(preopen.input(child as i32).unwrap().bytes, b"local");
        memory.write(0, 0, b"../b/weights").unwrap();
        open[3] = 12;
        assert_eq!(preopen.open(&open, &mut memory, &mut fuel), Ok(NOENT));
    }

    #[test]
    fn renumber_moves_a_file_position_without_leaving_an_alias() {
        let mut memory = Memory::new(Some(MemoryLimits {
            initial: 1,
            maximum: 1,
        }));
        memory.write(0, 0, b"input").unwrap();
        let mut directory = Preopen::new(b"safe");
        let args = [
            i64::from(DIRECTORY_FD),
            0,
            0,
            5,
            0,
            FD_READ as i64,
            0,
            0,
            16,
        ];
        let mut fuel = Fuel::new(64).unwrap();
        let from = FIRST_OPEN_FD;
        let to = from + 1;

        assert_eq!(directory.open(&args, &mut memory, &mut fuel), Ok(SUCCESS));
        directory.input_mut(from).unwrap().position = 2;
        assert_eq!(directory.renumber_opened(from, to), BADF);
        assert_eq!(directory.renumber_opened(from, DIRECTORY_FD), NOTCAPABLE);
        assert_eq!(directory.input(from).unwrap().position, 2);

        assert_eq!(directory.open(&args, &mut memory, &mut fuel), Ok(SUCCESS));
        assert_eq!(directory.renumber_opened(from, to), SUCCESS);
        assert!(directory.descriptor(from).is_none());
        let moved = directory.input(to).unwrap();
        assert_eq!(
            (moved.fd, moved.position, moved.descriptor.rights),
            (to, 2, FD_READ)
        );
        assert_eq!(directory.open(&args, &mut memory, &mut fuel), Ok(SUCCESS));
        assert_eq!(directory.input(from).unwrap().position, 0);
    }

    #[test]
    fn opens_only_the_sealed_file_with_an_independent_read_cursor() {
        let mut memory = Memory::new(Some(MemoryLimits {
            initial: 1,
            maximum: 1,
        }));
        memory.write(0, 0, b"input../input").unwrap();
        memory.write(64, 0, b"./input./").unwrap();
        let mut directory = Preopen::new(b"safe");
        let mut args = [
            i64::from(DIRECTORY_FD),
            0,
            0,
            5,
            0,
            FD_READ as i64,
            0,
            0,
            16,
        ];
        let mut fuel = Fuel::new(128).unwrap();
        assert_eq!(
            directory.prestat(DIRECTORY_FD, 20, &mut memory, &mut fuel),
            Ok(SUCCESS)
        );
        assert_eq!(
            directory.prestat_name(DIRECTORY_FD, 28, 1, &mut memory, &mut fuel),
            Ok(SUCCESS)
        );
        let mut prestat = [0; 9];
        memory.read(20, 0, &mut prestat).unwrap();
        assert_eq!(prestat, [0, 0, 0, 0, 1, 0, 0, 0, b'.']);

        args[2] = 5;
        args[3] = 8;
        assert_eq!(directory.open(&args, &mut memory, &mut fuel), Ok(NOENT));
        args[2] = 0;
        args[3] = 5;
        args[5] = FD_WRITE as i64;
        assert_eq!(
            directory.open(&args, &mut memory, &mut fuel),
            Ok(NOTCAPABLE)
        );
        args[5] = FD_READ as i64;
        let mut short_fuel = Fuel::new(8).unwrap();
        assert_eq!(
            directory.open(&args, &mut memory, &mut short_fuel),
            Err(Error::FuelExhausted)
        );
        assert!(directory.input(FIRST_OPEN_FD).is_none());
        args[2] = 64;
        args[3] = 7;
        for expected in FIRST_OPEN_FD..FIRST_OPEN_FD + MAX_OPEN_DESCRIPTORS as i32 {
            assert_eq!(directory.open(&args, &mut memory, &mut fuel), Ok(SUCCESS));
            let mut fd = [0; 4];
            memory.read(16, 0, &mut fd).unwrap();
            assert_eq!(i32::from_le_bytes(fd), expected);
        }
        assert_eq!(directory.open(&args, &mut memory, &mut fuel), Ok(MFILE));
        args[2] = 71;
        args[3] = 2;
        assert_eq!(directory.open(&args, &mut memory, &mut fuel), Ok(ISDIR));
        args[2] = 0;
        args[3] = 5;
        directory.input_mut(FIRST_OPEN_FD).unwrap().position = 2;
        assert_eq!(directory.input(FIRST_OPEN_FD + 1).unwrap().position, 0);
        assert_eq!(
            close(FIRST_OPEN_FD, None, None, Some(&mut directory)),
            SUCCESS
        );
        assert_eq!(close(FIRST_OPEN_FD, None, None, Some(&mut directory)), BADF);
        assert_eq!(directory.open(&args, &mut memory, &mut fuel), Ok(SUCCESS));
        assert_eq!(directory.input(FIRST_OPEN_FD).unwrap().position, 0);
        assert!(directory.input(i32::MIN).is_none());

        assert_eq!(directory.descriptor.attenuate(PATH_OPEN, 0), SUCCESS);
        assert_eq!(
            directory.open(&args, &mut memory, &mut fuel),
            Ok(NOTCAPABLE)
        );
    }

    #[test]
    fn reads_a_single_directory_entry_and_its_metadata() {
        let mut memory = Memory::new(Some(MemoryLimits {
            initial: 1,
            maximum: 1,
        }));
        let mut directory = Preopen::new(b"safe");
        let mut fuel = Fuel::new(384).unwrap();
        let read = [DIRECTORY_FD, 0, 29, 32];
        assert_eq!(
            directory.read_directory(read, 0, &mut memory, &mut fuel),
            Ok(SUCCESS)
        );
        let mut entry = [0; 29];
        memory.read(0, 0, &mut entry).unwrap();
        assert_eq!(entry[0], 1);
        assert_eq!(entry[8..16], INPUT_INODE.to_le_bytes());
        assert_eq!(
            (entry[16], entry[20], &entry[24..]),
            (5, FILETYPE_REGULAR_FILE, INPUT_NAME)
        );
        assert_eq!(
            directory.read_directory(read, 1, &mut memory, &mut fuel),
            Ok(SUCCESS)
        );
        let mut used = [1; 4];
        memory.read(32, 0, &mut used).unwrap();
        assert_eq!(used, [0; 4]);
        assert_eq!(
            directory.read_directory(read, 2, &mut memory, &mut fuel),
            Ok(INVAL)
        );
        let stat = [DIRECTORY_FD, 0, 24, 5, 64];
        assert_eq!(
            directory.path_filestat(stat, &mut memory, &mut fuel),
            Ok(SUCCESS)
        );
        let mut record = [0; 64];
        memory.read(64, 0, &mut record).unwrap();
        assert_eq!((record[16], record[32]), (FILETYPE_REGULAR_FILE, 4));
        assert_eq!(record[8..16], entry[8..16]);
        assert_eq!(record[24..32], 1u64.to_le_bytes());
        let input = SealedInput::new(b"safe").unwrap();
        assert_eq!(input.filestat(128, &mut memory, &mut fuel), Ok(SUCCESS));
        let mut input_record = [0; 64];
        memory.read(128, 0, &mut input_record).unwrap();
        assert_eq!(input_record, record);
        memory.write(40, 0, b"./input./").unwrap();
        assert_eq!(
            directory.path_filestat([DIRECTORY_FD, 0, 40, 7, 64], &mut memory, &mut fuel),
            Ok(SUCCESS)
        );
        memory.read(64, 0, &mut record).unwrap();
        assert_eq!((record[16], record[32]), (FILETYPE_REGULAR_FILE, 4));
        assert_eq!(
            directory.path_filestat([DIRECTORY_FD, 0, 47, 2, 64], &mut memory, &mut fuel),
            Ok(SUCCESS)
        );
        memory.read(64, 0, &mut record).unwrap();
        assert_eq!((record[16], record[32]), (FILETYPE_DIRECTORY, 0));
        assert_ne!(record[8..16], [0; 8]);
        assert_ne!(record[8..16], input_record[8..16]);
        assert_eq!(directory.descriptor.attenuate(FD_READDIR, 0), SUCCESS);
        assert_eq!(
            directory.path_filestat(stat, &mut memory, &mut fuel),
            Ok(NOTCAPABLE)
        );
    }

    #[test]
    fn probes_only_the_sealed_directory_for_symbolic_links() {
        let mut memory = Memory::new(Some(MemoryLimits {
            initial: 1,
            maximum: 1,
        }));
        memory.write(0, 0, b"inputmissing").unwrap();
        memory.write(32, 0, b"keepthis").unwrap();
        let mut directory = Preopen::new(b"safe");
        let mut fuel = Fuel::new(32).unwrap();
        let read = [DIRECTORY_FD, 0, 5, 32, 4, 36];
        assert_eq!(directory.read_link(read, &memory, &mut fuel), Ok(INVAL));
        assert_eq!(
            directory.read_link([DIRECTORY_FD, 5, 7, 32, 4, 36], &memory, &mut fuel),
            Ok(NOENT)
        );
        assert_eq!(
            directory.read_link([DIRECTORY_FD, 0, 5, -1, 4, 36], &memory, &mut fuel),
            Ok(FAULT)
        );
        assert_eq!(
            directory.read_link([0, 0, 5, 32, 4, 36], &memory, &mut fuel),
            Ok(BADF)
        );
        assert_eq!(directory.descriptor.attenuate(PATH_OPEN, 0), SUCCESS);
        assert_eq!(
            directory.read_link(read, &memory, &mut fuel),
            Ok(NOTCAPABLE)
        );
        assert_eq!(fuel.remaining(), 20);
        let mut output = [0; 8];
        memory.read(32, 0, &mut output).unwrap();
        assert_eq!(&output, b"keepthis");
    }

    #[test]
    fn directory_alias_keeps_only_the_requested_rights() {
        let mut memory = Memory::new(Some(MemoryLimits {
            initial: 1,
            maximum: 1,
        }));
        memory.write(0, 0, b".input").unwrap();
        let mut directory = Preopen::new(b"safe");
        let mut fuel = Fuel::new(256).unwrap();
        let all_rights = (DIRECTORY_RIGHTS | STDIN_RIGHTS) as i64;
        let [root, alias] = [i64::from(DIRECTORY_FD), i64::from(FIRST_OPEN_FD)];
        let mut open = [root, 0, 1, 5, OPEN_DIRECTORY, all_rights, all_rights, 0, 16];
        assert_eq!(directory.open(&open, &mut memory, &mut fuel), Ok(NOTDIR));
        open[2..4].copy_from_slice(&[0, 1]);
        open[6] = FD_READ as i64;
        assert_eq!(directory.open(&open, &mut memory, &mut fuel), Ok(SUCCESS));
        let (kind, rights) = directory.descriptor(FIRST_OPEN_FD).unwrap();
        assert_eq!(kind, FILETYPE_DIRECTORY);
        assert_eq!(
            (rights.rights, rights.inheriting),
            (DIRECTORY_RIGHTS, FD_READ)
        );
        assert_eq!(
            directory.prestat(FIRST_OPEN_FD, 16, &mut memory, &mut fuel),
            Ok(BADF)
        );
        assert_eq!(
            directory.filestat(FIRST_OPEN_FD, 96, &mut memory, &mut fuel),
            Ok(SUCCESS)
        );
        assert_eq!(
            directory.read_directory([FIRST_OPEN_FD, 32, 29, 64], 0, &mut memory, &mut fuel),
            Ok(SUCCESS)
        );
        let file = [alias, 0, 1, 5, 0, FD_READ as i64, FD_READ as i64, 0, 20];
        assert_eq!(directory.open(&file, &mut memory, &mut fuel), Ok(SUCCESS));
        let (kind, rights) = directory.descriptor(FIRST_OPEN_FD + 1).unwrap();
        assert_eq!(kind, FILETYPE_REGULAR_FILE);
        assert_eq!((rights.rights, rights.inheriting), (FD_READ, 0));
        let mut denied = file;
        denied[5] = FD_WRITE as i64;
        assert_eq!(
            directory.open(&denied, &mut memory, &mut fuel),
            Ok(NOTCAPABLE)
        );
        assert_eq!(
            close(DIRECTORY_FD, None, None, Some(&mut directory)),
            SUCCESS
        );
        assert_eq!(directory.open(&open, &mut memory, &mut fuel), Ok(BADF));
        assert_eq!(directory.open(&file, &mut memory, &mut fuel), Ok(SUCCESS));
    }
}
