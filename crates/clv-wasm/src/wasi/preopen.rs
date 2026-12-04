use crate::{Error, Fuel, Memory};

use super::{
    BADF, Descriptor, FAULT, FD_FILESTAT_GET, FDFLAG_NONBLOCK, FILETYPE_DIRECTORY,
    FILETYPE_REGULAR_FILE, INPUT_INODE, INVAL, NOTCAPABLE, STDIN_RIGHTS, SUCCESS, SealedInput,
    implied_rights, write_descriptor_result, write_filestat,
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
const END_COOKIE: u64 = 1;

/// One immutable file over the goal's existing sealed input bytes.
pub(crate) struct Preopen<'a> {
    bytes: &'a [u8],
    descriptor: Descriptor,
    opened: [Option<Opened<'a>>; MAX_OPEN_DESCRIPTORS],
}

enum Opened<'a> {
    File(SealedInput<'a>),
    Directory(Descriptor),
}

impl Opened<'_> {
    fn descriptor(&self) -> (u8, &Descriptor) {
        match self {
            Self::File(input) => (FILETYPE_REGULAR_FILE, &input.descriptor),
            Self::Directory(descriptor) => (FILETYPE_DIRECTORY, descriptor),
        }
    }
}

impl<'a> Preopen<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        let mut descriptor = Descriptor::new(DIRECTORY_RIGHTS);
        descriptor.inheriting = STDIN_RIGHTS | DIRECTORY_RIGHTS;
        Self {
            bytes,
            descriptor,
            opened: [const { None }; MAX_OPEN_DESCRIPTORS],
        }
    }

    fn index(fd: i32) -> Option<usize> {
        let index = usize::try_from(fd.checked_sub(FIRST_OPEN_FD)?).ok()?;
        (index < MAX_OPEN_DESCRIPTORS).then_some(index)
    }

    pub(super) fn input(&self, fd: i32) -> Option<&SealedInput<'a>> {
        match self.opened.get(Self::index(fd)?)?.as_ref()? {
            Opened::File(input) => Some(input),
            Opened::Directory(_) => None,
        }
    }

    pub(super) fn input_mut(&mut self, fd: i32) -> Option<&mut SealedInput<'a>> {
        match self.opened.get_mut(Self::index(fd)?)?.as_mut()? {
            Opened::File(input) => Some(input),
            Opened::Directory(_) => None,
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
            Opened::Directory(descriptor) => descriptor,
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

    fn directory(&self, fd: i32) -> Option<&Descriptor> {
        let (file_type, descriptor) = self.descriptor(fd)?;
        (file_type == FILETYPE_DIRECTORY).then_some(descriptor)
    }

    fn status(&self, fd: i32, rights: u64) -> i32 {
        self.directory(fd)
            .map_or(BADF, |descriptor| descriptor.status(rights))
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
        let Some(parent) = self.directory(fd as i32) else {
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
        let is_directory = match lookup_path(path as u32, length as u32, memory, fuel)? {
            PathLookup::Input if flags != 0 => return Ok(NOTDIR),
            PathLookup::Input => false,
            PathLookup::Directory if flags == 0 => return Ok(ISDIR),
            PathLookup::Directory => true,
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
            let applicable_rights = if is_directory {
                DIRECTORY_RIGHTS
            } else {
                STDIN_RIGHTS
            };
            let mut descriptor = Descriptor::new(rights & applicable_rights);
            descriptor.flags = fd_flags as u16;
            *slot = Some(if is_directory {
                descriptor.inheriting = inheriting;
                Opened::Directory(descriptor)
            } else {
                Opened::File(SealedInput {
                    fd,
                    bytes: self.bytes,
                    position: 0,
                    descriptor,
                })
            });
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
        let status = self.status(fd, FD_READDIR);
        if status != SUCCESS {
            return Ok(status);
        }
        let length = length as u32 as usize;
        if memory.check_range(buffer as u32, length).is_err()
            || memory.check_range(result as u32, size_of::<u32>()).is_err()
        {
            return Ok(FAULT);
        }
        let mut entry = [0; DIRENT_BYTES + INPUT_NAME.len()];
        let count = match cookie {
            0 => {
                entry[..8].copy_from_slice(&END_COOKIE.to_le_bytes());
                entry[8..16].copy_from_slice(&INPUT_INODE.to_le_bytes());
                entry[16..20].copy_from_slice(&(INPUT_NAME.len() as u32).to_le_bytes());
                entry[20] = FILETYPE_REGULAR_FILE;
                entry[DIRENT_BYTES..].copy_from_slice(INPUT_NAME);
                length.min(entry.len())
            }
            END_COOKIE => 0,
            _ => return Ok(INVAL),
        };
        fuel.charge(count + size_of::<u32>())?;
        memory.write(buffer as u32, 0, &entry[..count])?;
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
        let Some((file_type, descriptor)) = self.descriptor(fd) else {
            return Ok(BADF);
        };
        let status = descriptor.status(FD_FILESTAT_GET);
        if status != SUCCESS {
            return Ok(status);
        }
        let size = if file_type == FILETYPE_DIRECTORY {
            0
        } else {
            self.bytes.len()
        };
        write_filestat(file_type, size, result, memory, fuel)
    }

    pub(super) fn path_filestat(
        &self,
        [fd, flags, path, length, result]: [i32; 5],
        memory: &mut Memory,
        fuel: &mut Fuel,
    ) -> Result<i32, Error> {
        let status = self.status(fd, PATH_FILESTAT_GET);
        if status != SUCCESS {
            return Ok(status);
        }
        if i64::from(flags) & !SYMLINK_FOLLOW != 0 {
            return Ok(NOTCAPABLE);
        }
        match lookup_path(path as u32, length as u32, memory, fuel)? {
            PathLookup::Input => write_filestat(
                FILETYPE_REGULAR_FILE,
                self.bytes.len(),
                result,
                memory,
                fuel,
            ),
            PathLookup::Directory => write_filestat(FILETYPE_DIRECTORY, 0, result, memory, fuel),
            PathLookup::Rejected(error) => Ok(error),
        }
    }

    pub(super) fn read_link(
        &self,
        [fd, path, length, output, capacity, result]: [i32; 6],
        memory: &Memory,
        fuel: &mut Fuel,
    ) -> Result<i32, Error> {
        let status = self.status(fd, PATH_READLINK);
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
            match lookup_path(path as u32, length as u32, memory, fuel)? {
                PathLookup::Input | PathLookup::Directory => INVAL,
                PathLookup::Rejected(error) => error,
            },
        )
    }
}

enum PathLookup {
    Input,
    Directory,
    Rejected(i32),
}

fn lookup_path(
    path: u32,
    length: u32,
    memory: &Memory,
    fuel: &mut Fuel,
) -> Result<PathLookup, Error> {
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
    Ok(match name {
        INPUT_NAME => PathLookup::Input,
        DIRECTORY_NAME => PathLookup::Directory,
        b"" if length != 0 => PathLookup::Directory,
        _ => PathLookup::Rejected(NOENT),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        MemoryLimits,
        wasi::{FD_READ, FD_WRITE, close},
    };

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
