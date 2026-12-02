//! A private offline snapshot of the Hosted goal ledger.

use crate::local::{lock_directory, verify_runtime};
use crate::sandbox::read_regular;
use crate::store::{APPLICATION_ID, SCHEMA_VERSION};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::ffi::CString;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;

const DATABASE: &str = "goals.sqlite3";
const MANIFEST: &str = "backup.json";
const MAX_DATABASE_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Backup {
    pub version: u16,
    pub schema: u32,
    pub bytes: usize,
    pub database_sha256: String,
}

#[derive(Serialize)]
pub struct Receipt {
    manifest_sha256: String,
    backup: Backup,
}

pub fn capture(state: &Path, destination: &Path) -> io::Result<Receipt> {
    verify_runtime(state)?;
    let _lock = lock_directory(state, "state.lock")?;
    let database = state.join(DATABASE);
    let bytes = read_regular(&database, MAX_DATABASE_BYTES)?;
    let backup = describe(&database, &bytes)?;
    let manifest = serde_json::to_vec(&backup)?;
    write_directory(destination, &[(DATABASE, &bytes), (MANIFEST, &manifest)])?;
    Ok(Receipt {
        manifest_sha256: digest(&manifest),
        backup,
    })
}

pub fn verify(source: &Path, expected: &str) -> io::Result<Receipt> {
    let (receipt, _) = read_verified(source, expected)?;
    Ok(receipt)
}

pub fn restore(source: &Path, destination: &Path, expected: &str) -> io::Result<Receipt> {
    let (receipt, bytes) = read_verified(source, expected)?;
    write_directory(destination, &[(DATABASE, &bytes)])?;
    Ok(receipt)
}

fn read_verified(source: &Path, expected: &str) -> io::Result<(Receipt, Vec<u8>)> {
    verify_runtime(source)?;
    let manifest = read_regular(&source.join(MANIFEST), 4096)?;
    let manifest_sha256 = digest(&manifest);
    if manifest_sha256 != expected {
        return Err(invalid("Hosted backup manifest SHA-256 differs"));
    }
    let backup: Backup = serde_json::from_slice(&manifest)?;
    let database = source.join(DATABASE);
    let bytes = read_regular(&database, MAX_DATABASE_BYTES)?;
    if backup != describe(&database, &bytes)? {
        return Err(invalid("Hosted backup database differs from its manifest"));
    }
    Ok((
        Receipt {
            manifest_sha256,
            backup,
        },
        bytes,
    ))
}

fn describe(path: &Path, bytes: &[u8]) -> io::Result<Backup> {
    if ["-journal", "-wal", "-shm"].into_iter().any(|suffix| {
        path.with_file_name(format!("{DATABASE}{suffix}"))
            .symlink_metadata()
            .is_ok()
    }) {
        return Err(invalid(
            "recover the Hosted state before taking an offline backup",
        ));
    }
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let database = Connection::open_with_flags(path, flags).map_err(io::Error::other)?;
    let application: u32 = database
        .pragma_query_value(None, "application_id", |row| row.get(0))
        .map_err(io::Error::other)?;
    let schema: u32 = database
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(io::Error::other)?;
    let integrity: String = database
        .query_row("PRAGMA quick_check(1)", [], |row| row.get(0))
        .map_err(io::Error::other)?;
    if application != APPLICATION_ID || !(1..=SCHEMA_VERSION).contains(&schema) || integrity != "ok"
    {
        return Err(invalid("invalid or unsupported Hosted ledger"));
    }
    let mut statement = database
        .prepare("PRAGMA foreign_key_check")
        .map_err(io::Error::other)?;
    let mut violations = statement.query([]).map_err(io::Error::other)?;
    if violations.next().map_err(io::Error::other)?.is_some() {
        return Err(invalid("the Hosted ledger has orphaned records"));
    }
    Ok(Backup {
        version: 1,
        schema,
        bytes: bytes.len(),
        database_sha256: digest(bytes),
    })
}

fn write_directory(directory: &Path, files: &[(&str, &[u8])]) -> io::Result<()> {
    let parent = directory
        .parent()
        .ok_or_else(|| invalid("expected a snapshot destination"))?;
    let name = directory
        .file_name()
        .ok_or_else(|| invalid("expected a snapshot directory name"))?;
    let destination = CString::new(name.as_bytes()).map_err(io::Error::other)?;
    let parent_fd = File::open(parent)?;
    let pending = format!(".clavenar-snapshot-{}", crate::protocol::random_id()?);
    let source = CString::new(pending.as_bytes()).map_err(io::Error::other)?;
    let staging = parent.join(pending);
    DirBuilder::new().mode(0o700).create(&staging)?;
    let written = (|| {
        for (name, bytes) in files {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(staging.join(name))?;
            file.write_all(bytes)?;
            file.sync_all()?;
        }
        File::open(&staging)?.sync_all()?;
        // SAFETY: Both names are terminated and relative to the live parent directory.
        let renamed = unsafe {
            libc::renameat2(
                parent_fd.as_raw_fd(),
                source.as_ptr(),
                parent_fd.as_raw_fd(),
                destination.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if renamed != 0 {
            return Err(io::Error::last_os_error());
        }
        parent_fd.sync_all()
    })();
    if written.is_err() {
        let _ = fs::remove_dir_all(&staging);
    }
    written
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
