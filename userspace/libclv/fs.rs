use clv_abi::agent::SHA256_BYTES;
use clv_abi::{
    FileReadError, PATH_MAX_BYTES, READ_SHOW_PROTECTED, READ_VERIFY_SHA256, SYS_CHDIR, SYS_CLOSE,
    SYS_GETCWD, SYS_MKDIR, SYS_OPEN, SYS_OPEN_AT, SYS_READ, SYS_READDIR, SYS_RMDIR, SYS_UNLINK,
    SYS_WRITE,
};

use super::{ecall, syscall, with_stack_bytes, write_from};

pub(super) fn submit_rename(name: &[u8], call: impl FnOnce(usize, usize) -> usize) -> bool {
    // The resource handler audits an overlong name before reading its address.
    if name.len() > PATH_MAX_BYTES {
        return call(0, name.len()) == 0;
    }
    with_stack_bytes::<PATH_MAX_BYTES>(name, call) == Some(0)
}

fn path_call(number: usize, path: &[u8], mode: usize) -> Option<usize> {
    with_stack_bytes::<PATH_MAX_BYTES>(path, |address, length| {
        syscall(number, address, length, mode)
    })
}

pub fn open(path: &[u8], mode: usize) -> Option<usize> {
    path_call(SYS_OPEN, path, mode)
}

pub fn open_at(directory: usize, path: &[u8]) -> Option<usize> {
    with_stack_bytes::<PATH_MAX_BYTES>(path, |address, length| {
        syscall(SYS_OPEN_AT, directory, address, length)
    })
}

pub fn close(handle: usize) -> bool {
    syscall(SYS_CLOSE, handle, 0, 0) == 0
}

pub fn chdir(path: &[u8]) -> bool {
    path_call(SYS_CHDIR, path, 0).is_some()
}

pub fn mkdir(path: &[u8]) -> bool {
    path_call(SYS_MKDIR, path, 0).is_some()
}

pub fn rmdir(path: &[u8]) -> bool {
    path_call(SYS_RMDIR, path, 0).is_some()
}

pub fn unlink(path: &[u8]) -> bool {
    path_call(SYS_UNLINK, path, 0).is_some()
}

pub fn getcwd(buffer: &mut [u8]) -> Option<&[u8]> {
    let count = syscall(
        SYS_GETCWD,
        buffer.as_mut_ptr().expose_provenance(),
        buffer.len(),
        0,
    );
    buffer.get(..count)
}

pub fn read(handle: usize, buffer: &mut [u8]) -> Option<&[u8]> {
    read_with_options(handle, buffer, false).ok()
}

/// Reads at most one buffer and releases the owned file handle.
pub fn read_and_close(handle: usize, buffer: &mut [u8]) -> Option<&[u8]> {
    let bytes = read(handle, buffer);
    close(handle);
    bytes
}

/// Reads the remaining file when it fits and matches the expected SHA-256.
pub fn read_verified<'a>(
    handle: usize,
    buffer: &'a mut [u8],
    expected: &[u8; SHA256_BYTES],
) -> Result<&'a [u8], FileReadError> {
    read_request(
        handle,
        buffer,
        READ_VERIFY_SHA256,
        expected.as_ptr().expose_provenance(),
    )
}

pub(crate) fn read_verified_wasi_stdin<'a>(
    handle: usize,
    buffer: &'a mut [u8],
    expected: &[u8; SHA256_BYTES],
) -> Result<&'a [u8], FileReadError> {
    read_request(
        handle,
        buffer,
        READ_VERIFY_SHA256 | clv_abi::wasm::READ_VERIFY_WASI_STDIN,
        expected.as_ptr().expose_provenance(),
    )
}

/// Reads file bytes or reports that the shell needs to opt in to the read.
pub fn read_with_options(
    handle: usize,
    buffer: &mut [u8],
    show_protected: bool,
) -> Result<&[u8], FileReadError> {
    let flags = if show_protected {
        READ_SHOW_PROTECTED
    } else {
        0
    };
    read_request(handle, buffer, flags, 0)
}

fn read_request(
    handle: usize,
    buffer: &mut [u8],
    flags: usize,
    expected: usize,
) -> Result<&[u8], FileReadError> {
    let count = ecall(
        SYS_READ,
        handle,
        buffer.as_mut_ptr().expose_provenance(),
        buffer.len(),
        flags,
        expected,
    )
    .0;
    if count == FileReadError::Protected as usize {
        return Err(FileReadError::Protected);
    }
    if count == FileReadError::DigestMismatch as usize {
        return Err(FileReadError::DigestMismatch);
    }
    buffer.get(..count).ok_or(FileReadError::Unavailable)
}

pub fn readdir(handle: usize, buffer: &mut [u8]) -> Option<&[u8]> {
    readdir_with_options(handle, buffer, false)
}

/// Lists one entry, with a shell-only option to include protected names.
pub fn readdir_with_options(
    handle: usize,
    buffer: &mut [u8],
    show_protected: bool,
) -> Option<&[u8]> {
    let flags = if show_protected {
        READ_SHOW_PROTECTED
    } else {
        0
    };
    let (length, ..) = ecall(
        SYS_READDIR,
        handle,
        buffer.as_mut_ptr().expose_provenance(),
        buffer.len(),
        flags,
        0,
    );
    buffer.get(..length)
}

/// Writes from a caller-owned stack buffer.
pub fn write(handle: usize, bytes: &[u8]) -> Option<usize> {
    write_from(SYS_WRITE, handle, bytes)
}
