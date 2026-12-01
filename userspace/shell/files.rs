use clv::{fs, print};
use clv_abi::{FileReadError, OPEN_READ, OPEN_WRITE_GUEST_ONLY, OPEN_WRITE_TRUNCATE};

use super::{LINE_LIMIT, command::Command, help::Entry, split_show_protected, split_word};

/// Owns one RamFS descriptor in the shell's handle table until it leaves scope.
pub(super) struct OpenHandle(usize);

impl OpenHandle {
    pub(super) fn open(path: &[u8], mode: usize) -> Option<Self> {
        fs::open(path, mode).map(Self)
    }

    pub(super) fn id(&self) -> usize {
        self.0
    }
}

impl Drop for OpenHandle {
    fn drop(&mut self) {
        fs::close(self.0);
    }
}

pub(super) fn cd(path: &[u8]) {
    path_command(fs::chdir, path, Entry::Cd, b"cannot change directory\r\n");
}

pub(super) fn mkdir(path: &[u8]) {
    path_command(
        fs::mkdir,
        path,
        Entry::Mkdir,
        b"cannot create directory\r\n",
    );
}

pub(super) fn rmdir(path: &[u8]) {
    path_command(
        fs::rmdir,
        path,
        Entry::Rmdir,
        b"cannot remove directory\r\n",
    );
}

pub(super) fn rm(path: &[u8]) {
    path_command(fs::unlink, path, Entry::Rm, b"cannot remove path\r\n");
}

fn path_command(operation: fn(&[u8]) -> bool, path: &[u8], entry: Entry, error: &[u8]) {
    if path.is_empty() {
        entry.usage();
    } else if !operation(path) {
        print(error);
    }
}

pub(super) fn pwd() {
    // The absolute path can span several separately entered components.
    let mut buffer = [0; 512];
    if let Some(path) = fs::getcwd(&mut buffer) {
        print(path);
        print(b"\r\n");
    } else {
        print(b"cannot get current directory\r\n");
    }
}

pub(super) fn ls(arguments: &[u8]) {
    let (show_protected, path) = split_show_protected(arguments);
    show(
        if path.is_empty() { b"." } else { path },
        DisplayMode::Directory { show_protected },
    );
}

pub(super) fn cat(arguments: &[u8]) {
    let (show_protected, path) = split_show_protected(arguments);
    if path.is_empty() {
        Entry::Cat.usage();
    } else {
        show(path, DisplayMode::File { show_protected });
    }
}

enum DisplayMode {
    Directory { show_protected: bool },
    File { show_protected: bool },
}

fn show(path: &[u8], mode: DisplayMode) {
    let Some(handle) = OpenHandle::open(path, OPEN_READ) else {
        return print(b"cannot open path\r\n");
    };
    let mut buffer = [0; 64];
    loop {
        let read = match mode {
            DisplayMode::Directory { show_protected } => {
                fs::readdir_with_options(handle.id(), &mut buffer, show_protected)
                    .ok_or(FileReadError::Unavailable)
            }
            DisplayMode::File { show_protected } => {
                fs::read_with_options(handle.id(), &mut buffer, show_protected)
            }
        };
        match read {
            Ok([]) => break,
            Ok(bytes) => {
                clv::write_console(bytes);
                if matches!(mode, DisplayMode::Directory { .. }) {
                    print(b"\r\n");
                }
            }
            Err(FileReadError::Protected) => {
                return print(b"protected file. Use cat --show-protected.\r\n");
            }
            Err(FileReadError::Unavailable) => return print(b"cannot read path\r\n"),
        }
    }
}

pub(super) fn has_protected_write_text(line: &[u8]) -> bool {
    let (command, arguments) = split_word(line.trim_ascii());
    if !matches!(Command::parse(command), Command::Write) {
        return false;
    }
    let (mode, _, text) = write_arguments(arguments);
    mode == OPEN_WRITE_GUEST_ONLY && !text.is_empty()
}

fn write_arguments(arguments: &[u8]) -> (usize, &[u8], &[u8]) {
    let (path, text) = split_word(arguments);
    if path == b"--guest-only" {
        let (path, text) = split_word(text);
        (OPEN_WRITE_GUEST_ONLY, path, text)
    } else {
        (OPEN_WRITE_TRUNCATE, path, text)
    }
}

pub(super) fn write_file(arguments: &[u8]) {
    let (mode, path, text) = write_arguments(arguments);
    if text.is_empty() {
        return Entry::Write.usage();
    }
    let mut buffer = [0; LINE_LIMIT + 2];
    buffer[..text.len()].copy_from_slice(text);
    let length = text.len() + 2;
    buffer[text.len()..length].copy_from_slice(b"\r\n");
    let Some(handle) = OpenHandle::open(path, mode) else {
        return print(b"cannot open path\r\n");
    };
    if fs::write(handle.id(), &buffer[..length]) != Some(length) {
        print(b"cannot write path\r\n");
    }
}
