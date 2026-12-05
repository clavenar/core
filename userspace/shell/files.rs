use clv::{fs, print};
use clv_abi::{
    FileReadError, OPEN_READ, OPEN_WRITE_CONFIDENTIAL, OPEN_WRITE_GUEST_ONLY, OPEN_WRITE_INTERNAL,
    OPEN_WRITE_SECRET, OPEN_WRITE_TRUNCATE,
};

use super::{
    LINE_LIMIT, command::Command, decode_hex, help::Entry, split_show_protected, split_word,
};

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
            Err(_) => return print(b"cannot read path\r\n"),
        }
    }
}

pub(super) fn has_protected_write_text(line: &[u8]) -> bool {
    let (command, arguments) = split_word(line.trim_ascii());
    if !matches!(Command::parse(command), Command::Write) {
        return false;
    }
    let (mode, _, _, text) = write_arguments(arguments);
    mode != OPEN_WRITE_TRUNCATE && !text.is_empty()
}

fn write_arguments(mut arguments: &[u8]) -> (usize, bool, &[u8], &[u8]) {
    let mut mode = OPEN_WRITE_TRUNCATE;
    let mut hexadecimal = false;
    loop {
        let (word, rest) = split_word(arguments);
        match word {
            b"--internal" if mode == OPEN_WRITE_TRUNCATE => mode = OPEN_WRITE_INTERNAL,
            b"--guest-only" if mode == OPEN_WRITE_TRUNCATE => mode = OPEN_WRITE_GUEST_ONLY,
            b"--confidential" if mode == OPEN_WRITE_TRUNCATE => mode = OPEN_WRITE_CONFIDENTIAL,
            b"--secret" if mode == OPEN_WRITE_TRUNCATE => mode = OPEN_WRITE_SECRET,
            b"--hex" if !hexadecimal => hexadecimal = true,
            _ => return (mode, hexadecimal, word, rest),
        }
        arguments = rest;
    }
}

pub(super) fn write_file(arguments: &[u8]) {
    let (mode, hexadecimal, path, text) = write_arguments(arguments);
    if text.is_empty() {
        return Entry::Write.usage();
    }
    let mut buffer = [0; LINE_LIMIT + 2];
    let result = (|| -> Result<(), &'static [u8]> {
        let bytes = if hexadecimal {
            decode_hex(text, &mut buffer).ok_or(&b"invalid hexadecimal file contents\r\n"[..])?
        } else {
            buffer[..text.len()].copy_from_slice(text);
            let length = text.len() + 2;
            buffer[text.len()..length].copy_from_slice(b"\r\n");
            &buffer[..length]
        };
        let handle = OpenHandle::open(path, mode).ok_or(&b"cannot open path\r\n"[..])?;
        if fs::write(handle.id(), bytes) != Some(bytes.len()) {
            return Err(b"cannot write path\r\n");
        }
        Ok(())
    })();
    if mode != OPEN_WRITE_TRUNCATE {
        clv::net::erase_secret(&mut buffer);
    }
    if let Err(message) = result {
        print(message);
    }
}
