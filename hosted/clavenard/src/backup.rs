//! A private offline snapshot of the Hosted goal ledger.

use crate::goals::{GoalId, MAX_GOALS};
use crate::local::{lock_directory, verify_runtime};
use crate::protocol::valid_sha256;
use crate::publication::{self, FileIdentity, Publication, PublicationRoot, PublicationState};
use crate::sandbox::read_regular;
use crate::store::{self, APPLICATION_ID, SCHEMA_VERSION};
use rusqlite::{Connection, MAIN_DB, OpenFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::ffi::CString;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

const DATABASE: &str = "goals.sqlite3";
const MANIFEST: &str = "backup.json";
const RECOVERY_MANIFEST: &str = "publication-recovery.json";
const MAX_MANIFEST_BYTES: u64 = 32768;
const MAX_DATABASE_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Backup {
    pub version: u16,
    pub schema: u32,
    pub bytes: usize,
    pub database_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    publication_directory: Option<FileIdentity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    publications: Vec<ArchivedPublication>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    inherited_manifest_sha256: Option<String>,
}

impl Backup {
    fn archive_directory(&self) -> io::Result<&FileIdentity> {
        let directory = self
            .publication_directory
            .as_ref()
            .ok_or_else(|| invalid("publication archive has no original directory identity"))?;
        if self.version != 2
            || self.inherited_manifest_sha256.is_some()
            || self.publications.is_empty()
            || self.publications.len() > MAX_GOALS
            || self
                .publications
                .windows(2)
                .any(|entries| entries[0].goal_id >= entries[1].goal_id)
        {
            return Err(invalid(
                "Hosted publication manifest has inconsistent goal IDs or version",
            ));
        }
        Ok(directory)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ArchivedPublication {
    goal_id: GoalId,
    target: String,
    review_sha256: String,
    output_sha256: String,
    bytes: u16,
}

impl ArchivedPublication {
    fn from_record(record: &Publication) -> Self {
        Self {
            goal_id: record.scope.id.clone(),
            target: record.scope.target.clone(),
            review_sha256: record.review_sha256.clone(),
            output_sha256: record.scope.output_sha256.clone(),
            bytes: record.scope.bytes,
        }
    }

    fn filename(&self) -> String {
        format!("publication-{}.bin", self.goal_id.as_str())
    }
}

struct Payload {
    filename: String,
    contents: Vec<u8>,
}

#[derive(Serialize)]
pub struct ExtractedPublication {
    manifest_sha256: String,
    publication: ArchivedPublication,
}

struct VerifiedBackup {
    receipt: Receipt,
    database: Vec<u8>,
    recovered: Option<Recovery>,
}

struct Recovery {
    manifest: Vec<u8>,
    authority: Backup,
    payloads: Vec<Payload>,
}

#[derive(Serialize)]
pub struct Receipt {
    manifest_sha256: String,
    backup: Backup,
}

#[derive(Serialize)]
pub struct MigrationReceipt {
    #[serde(flatten)]
    receipt: Receipt,
    migrated_schema: u32,
}

pub enum PublicationSelection<'a> {
    Ledger,
    Live(&'a Path),
    Recovered(&'a str),
}

pub fn capture(
    state: &Path,
    destination: &Path,
    selection: PublicationSelection<'_>,
) -> io::Result<Receipt> {
    verify_runtime(state)?;
    let _lock = lock_directory(state, "state.lock")?;
    let path = state.join(DATABASE);
    let bytes = read_regular(&path, MAX_DATABASE_BYTES)?;
    let (mut backup, database) = describe(&path, &bytes)?;
    let mut recovered_manifest = None;
    let payloads = match selection {
        PublicationSelection::Ledger => Vec::new(),
        PublicationSelection::Recovered(expected) => {
            if !valid_sha256(expected) {
                return Err(invalid("expected a lowercase publication archive SHA-256"));
            }
            let directory = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
                .open(state)?;
            let recovered = read_recovery(&database, expected, |name, limit| {
                read_private_at(&directory, name, limit)
            })?;
            backup.version = 3;
            backup.inherited_manifest_sha256 = Some(expected.to_owned());
            recovered_manifest = Some(recovered.manifest);
            recovered.payloads
        }
        PublicationSelection::Live(directory) => {
            capture_publications(&database, &mut backup, directory)?
        }
    };
    let manifest = serde_json::to_vec(&backup)?;
    let mut files = vec![
        (DATABASE, bytes.as_slice()),
        (MANIFEST, manifest.as_slice()),
    ];
    if let Some(recovered) = &recovered_manifest {
        files.push((RECOVERY_MANIFEST, recovered.as_slice()));
    }
    files.extend(
        payloads
            .iter()
            .map(|file| (file.filename.as_str(), file.contents.as_slice())),
    );
    write_directory(destination, &files)?;
    Ok(Receipt {
        manifest_sha256: digest(&manifest),
        backup,
    })
}

fn capture_publications(
    database: &Connection,
    backup: &mut Backup,
    directory: &Path,
) -> io::Result<Vec<Payload>> {
    let mut payloads = Vec::new();
    verify_runtime(directory)?;
    let root = PublicationRoot::open(directory)?;
    let ids = published_ids(database)?;
    for id in ids {
        let Some(receipt) = publication::get(database, &id)? else {
            continue;
        };
        if !root.matches(&receipt.scope) {
            continue;
        }
        if receipt.state == PublicationState::Publishing {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "recover the Hosted publication before archiving its directory",
            ));
        }
        if receipt.state == PublicationState::Published {
            let metadata = ArchivedPublication::from_record(&receipt);
            payloads.push(Payload {
                filename: metadata.filename(),
                contents: root.snapshot(&receipt)?,
            });
            backup.publication_directory = Some(receipt.scope.directory);
            backup.publications.push(metadata);
        }
    }
    if !backup.publications.is_empty() {
        backup.version = 2;
    }
    Ok(payloads)
}

fn published_ids(database: &Connection) -> io::Result<Vec<GoalId>> {
    let present: bool = database
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='publications' AND type='table')",
            [],
            |row| row.get(0),
        )
        .map_err(io::Error::other)?;
    if !present {
        return Ok(Vec::new());
    }
    let mut query = database
        .prepare("SELECT goal_id FROM publications ORDER BY goal_id LIMIT ?1")
        .map_err(io::Error::other)?;
    let mut rows = query
        .query([(MAX_GOALS + 1) as i64])
        .map_err(io::Error::other)?;
    let mut ids = Vec::new();
    while let Some(row) = rows.next().map_err(io::Error::other)? {
        let id = row.get::<_, String>(0).map_err(io::Error::other)?;
        if ids.len() == MAX_GOALS {
            return Err(invalid("too many publication rows in the Hosted snapshot"));
        }
        ids.push(GoalId::try_from(id).map_err(invalid)?);
    }
    Ok(ids)
}

pub fn verify(source: &Path, expected: &str) -> io::Result<Receipt> {
    Ok(read_verified(source, expected)?.receipt)
}

pub fn verify_migration(source: &Path, expected: &str) -> io::Result<MigrationReceipt> {
    let checked = read_verified(source, expected)?;
    let mut database = Connection::open_in_memory().map_err(io::Error::other)?;
    database
        .deserialize_read_exact(
            MAIN_DB,
            checked.database.as_slice(),
            checked.database.len(),
            false,
        )
        .map_err(io::Error::other)?;
    database
        .pragma_update(None, "foreign_keys", true)
        .map_err(io::Error::other)?;
    store::initialize(&mut database).map_err(io::Error::other)?;
    check_integrity(&database)?;
    let migrated_schema = database
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(io::Error::other)?;
    Ok(MigrationReceipt {
        receipt: checked.receipt,
        migrated_schema,
    })
}

pub fn restore(source: &Path, destination: &Path, expected: &str) -> io::Result<Receipt> {
    let checked = read_verified(source, expected)?;
    let mut files = vec![(DATABASE, checked.database.as_slice())];
    if let Some(recovered) = &checked.recovered {
        files.push((RECOVERY_MANIFEST, recovered.manifest.as_slice()));
        files.extend(
            recovered
                .payloads
                .iter()
                .map(|asset| (asset.filename.as_str(), asset.contents.as_slice())),
        );
    }
    write_directory(destination, &files)?;
    Ok(checked.receipt)
}

pub fn recovered_publication(
    directory: &File,
    expected: &str,
    record: &Publication,
) -> io::Result<Vec<u8>> {
    if !valid_sha256(expected) || record.state != PublicationState::Published {
        return Err(invalid(
            "expected a published receipt and archive manifest SHA-256",
        ));
    }
    let bytes = read_private_at(directory, RECOVERY_MANIFEST, MAX_MANIFEST_BYTES)?;
    let backup = parse_recovery_manifest(&bytes, expected)?;
    let wanted = ArchivedPublication::from_record(record);
    if backup.archive_directory()? != &record.scope.directory
        || !backup.publications.contains(&wanted)
    {
        return Err(invalid(
            "restored publication differs from its original approval",
        ));
    }
    let bytes = read_private_at(directory, &wanted.filename(), u64::from(wanted.bytes))?;
    if !record.scope.matches_output(&bytes) {
        return Err(invalid(
            "restored bytes differ from the approved publication",
        ));
    }
    Ok(bytes)
}

fn read_private_at(directory: &File, name: &str, limit: u64) -> io::Result<Vec<u8>> {
    let name = CString::new(name).map_err(io::Error::other)?;
    // SAFETY: name is a terminated basename, and the directory remains open.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: The successful open returned an owned descriptor.
    let file = unsafe { File::from_raw_fd(fd) };
    let info = file.metadata()?;
    if !info.is_file()
        || info.uid() != directory.metadata()?.uid()
        || info.mode() & 0o077 != 0
        || info.nlink() != 1
        || info.len() > limit
    {
        return Err(invalid(
            "expected a private regular recovered publication file",
        ));
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(invalid(
            "the recovered publication file grew beyond its limit",
        ));
    }
    Ok(bytes)
}

pub fn verify_publication(
    source: &Path,
    expected: &str,
    original: &str,
    publication: &Publication,
) -> io::Result<()> {
    let checked = read_verified(source, expected)?;
    let wanted = ArchivedPublication::from_record(publication);
    if !checked.recovered.as_ref().is_some_and(|recovered| {
        digest(&recovered.manifest) == original
            && recovered.authority.publications.contains(&wanted)
            && recovered.authority.publication_directory.as_ref()
                == Some(&publication.scope.directory)
    }) {
        return Err(invalid(
            "the exact audited publication is absent from the pinned backup",
        ));
    }
    Ok(())
}

pub fn extract(
    source: &Path,
    expected: &str,
    goal: &GoalId,
    review: &str,
    destination: &Path,
) -> io::Result<ExtractedPublication> {
    let checked = read_verified(source, expected)?;
    let recovered = checked
        .recovered
        .ok_or_else(|| invalid("the pinned backup has no publication catalogue"))?;
    let (metadata, payload) = recovered
        .authority
        .publications
        .into_iter()
        .zip(recovered.payloads)
        .find(|(metadata, _)| &metadata.goal_id == goal && metadata.review_sha256 == review)
        .ok_or_else(|| invalid("publication differs from the requested archived approval"))?;
    let directory = destination
        .parent()
        .ok_or_else(|| invalid("expected an extraction directory"))?;
    let target = destination
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| publication::valid_target(name))
        .ok_or_else(|| invalid("expected a safe publication basename"))?;
    verify_runtime(directory)?;
    let root = PublicationRoot::open(directory)?;
    root.copy_snapshot(target, &payload.contents)?;
    Ok(ExtractedPublication {
        manifest_sha256: checked.receipt.manifest_sha256,
        publication: metadata,
    })
}

fn read_verified(source: &Path, expected: &str) -> io::Result<VerifiedBackup> {
    verify_runtime(source)?;
    let manifest = read_regular(&source.join(MANIFEST), MAX_MANIFEST_BYTES)?;
    let manifest_sha256 = digest(&manifest);
    if manifest_sha256 != expected {
        return Err(invalid("Hosted backup manifest SHA-256 differs"));
    }
    let backup: Backup = serde_json::from_slice(&manifest)?;
    let path = source.join(DATABASE);
    let bytes = read_regular(&path, MAX_DATABASE_BYTES)?;
    let (measured, database) = describe(&path, &bytes)?;
    if backup.schema != measured.schema
        || backup.bytes != measured.bytes
        || backup.database_sha256 != measured.database_sha256
    {
        return Err(invalid("Hosted backup database differs from its manifest"));
    }
    let read = |name: &str, limit| read_regular(&source.join(name), limit);
    let ledger_only = backup.publications.is_empty() && backup.publication_directory.is_none();
    let recovered = match (backup.version, backup.inherited_manifest_sha256.as_deref()) {
        (1, None) if ledger_only => None,
        (2, None) => Some(Recovery {
            payloads: archived_payloads(&database, &backup, read)?,
            manifest,
            authority: backup.clone(),
        }),
        (3, Some(pin)) if ledger_only => Some(read_recovery(&database, pin, read)?),
        _ => return Err(invalid("unsupported or inconsistent Hosted backup version")),
    };
    Ok(VerifiedBackup {
        receipt: Receipt {
            manifest_sha256,
            backup,
        },
        database: bytes,
        recovered,
    })
}

fn read_recovery(
    database: &Connection,
    expected: &str,
    mut read: impl FnMut(&str, u64) -> io::Result<Vec<u8>>,
) -> io::Result<Recovery> {
    let manifest = read(RECOVERY_MANIFEST, MAX_MANIFEST_BYTES)?;
    let authority = parse_recovery_manifest(&manifest, expected)?;
    let payloads = archived_payloads(database, &authority, read)?;
    Ok(Recovery {
        manifest,
        authority,
        payloads,
    })
}

fn parse_recovery_manifest(manifest: &[u8], expected: &str) -> io::Result<Backup> {
    if digest(manifest) != expected {
        return Err(invalid(
            "restored publication manifest differs from the requested backup",
        ));
    }
    Ok(serde_json::from_slice(manifest)?)
}

fn archived_payloads(
    database: &Connection,
    authority: &Backup,
    mut read: impl FnMut(&str, u64) -> io::Result<Vec<u8>>,
) -> io::Result<Vec<Payload>> {
    let directory = authority.archive_directory()?;
    let mut payloads = Vec::new();
    for archived in &authority.publications {
        let record = publication::get(database, &archived.goal_id)?
            .filter(|receipt| {
                receipt.state == PublicationState::Published
                    && ArchivedPublication::from_record(receipt) == *archived
            })
            .ok_or_else(|| invalid("archived publication differs from its recorded approval"))?;
        if &record.scope.directory != directory {
            return Err(invalid(
                "archived publication comes from a different reviewed directory",
            ));
        }
        let filename = archived.filename();
        let contents = read(&filename, u64::from(archived.bytes))?;
        if !record.scope.matches_output(&contents) {
            return Err(invalid(
                "archived publication bytes differ from the approved output",
            ));
        }
        payloads.push(Payload { filename, contents });
    }
    Ok(payloads)
}

fn describe(path: &Path, bytes: &[u8]) -> io::Result<(Backup, Connection)> {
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
    if application != APPLICATION_ID || !(1..=SCHEMA_VERSION).contains(&schema) {
        return Err(invalid("invalid or unsupported Hosted ledger"));
    }
    check_integrity(&database)?;
    let measurement = Backup {
        version: 1,
        schema,
        bytes: bytes.len(),
        database_sha256: digest(bytes),
        publication_directory: None,
        inherited_manifest_sha256: None,
        publications: Vec::new(),
    };
    Ok((measurement, database))
}

fn check_integrity(database: &Connection) -> io::Result<()> {
    let integrity: String = database
        .query_row("PRAGMA quick_check(1)", [], |row| row.get(0))
        .map_err(io::Error::other)?;
    if integrity != "ok" {
        return Err(invalid("invalid or unsupported Hosted ledger"));
    }
    let orphaned = database
        .prepare("PRAGMA foreign_key_check")
        .and_then(|mut statement| statement.exists([]))
        .map_err(io::Error::other)?;
    if orphaned {
        return Err(invalid("the Hosted ledger has orphaned records"));
    }
    Ok(())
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
