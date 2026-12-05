use super::ramfs::{FileProtection, OpenMode, RamFs, TaskFs, WRITABLE_FILE_CAPACITY};
use crate::memory::usercopy::UserMemory;
use clv_abi::{
    OPEN_READ, OPEN_WRITE_CONFIDENTIAL, OPEN_WRITE_GUEST_ONLY, OPEN_WRITE_INTERNAL,
    OPEN_WRITE_SECRET, OPEN_WRITE_TRUNCATE, PATH_MAX_BYTES, SYS_CHDIR, SYS_MKDIR, SYS_UNLINK,
};

pub(crate) fn open_mode(mode: usize, shell: bool) -> Option<OpenMode> {
    match mode {
        OPEN_READ => Some(OpenMode::Read),
        OPEN_WRITE_TRUNCATE => Some(OpenMode::WriteTruncate(FileProtection::Ordinary)),
        OPEN_WRITE_INTERNAL if shell => Some(OpenMode::WriteTruncate(FileProtection::Internal)),
        OPEN_WRITE_GUEST_ONLY if shell => Some(OpenMode::WriteTruncate(FileProtection::GuestOnly)),
        OPEN_WRITE_CONFIDENTIAL if shell => {
            Some(OpenMode::WriteTruncate(FileProtection::Confidential))
        }
        OPEN_WRITE_SECRET if shell => Some(OpenMode::WriteTruncate(FileProtection::Secret)),
        _ => None,
    }
}

pub(crate) fn with_user_path(
    memory: UserMemory,
    address: usize,
    length: usize,
    operation: impl FnOnce(&[u8]) -> Option<usize>,
) -> Option<usize> {
    let mut buffer = [0; PATH_MAX_BYTES];
    operation(memory.read_buffer(address, length, &mut buffer)?)
}

pub(crate) fn write_file(
    task_fs: &mut TaskFs,
    fs: &mut RamFs,
    memory: UserMemory,
    fd: usize,
    address: usize,
    length: usize,
) -> Option<usize> {
    let mut buffer = [0; WRITABLE_FILE_CAPACITY];
    let bytes = memory.read_buffer(address, length, &mut buffer)?;
    task_fs.write(fs, fd, bytes)
}

pub(crate) fn path_operation(
    number: usize,
    handles: &mut TaskFs,
    fs: &mut RamFs,
    memory: UserMemory,
    address: usize,
    length: usize,
) -> Option<usize> {
    with_user_path(memory, address, length, |path| match number {
        SYS_MKDIR => handles.mkdir(fs, path),
        SYS_CHDIR => handles.chdir(fs, path),
        SYS_UNLINK => handles.unlink(fs, path),
        _ => None,
    })
}
