//! Stage an owned worker result for review against one private publication directory.

use crate::goals::GoalId;
use crate::local::{ensure_private_directory, lock_directory};
use crate::tool_ledger::ToolEvidence;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const CREATE_LEDGER: &str = "CREATE TABLE publications (
    goal_id TEXT PRIMARY KEY NOT NULL REFERENCES goals(id) ON DELETE CASCADE,
    receipt TEXT NOT NULL
) STRICT;";

const APPROVAL_LIFETIME_MS: u64 = 5 * 60 * 1_000;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ApprovalDeadline {
    boot: String,
    expires_ms: u64,
}

fn boot_clock() -> io::Result<(String, u64)> {
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let mut time = MaybeUninit::uninit();
    // SAFETY: clock_gettime writes a timespec to the supplied pointer on success.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, time.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: The successful call initialized both fields of the timespec.
    let time = unsafe { time.assume_init() };
    let elapsed = Duration::new(time.tv_sec as u64, time.tv_nsec as u32);
    let millis = u64::try_from(elapsed.as_millis()).map_err(io::Error::other)?;
    Ok((boot.trim().to_owned(), millis))
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FileIdentity {
    device: u64,
    inode: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewScope {
    pub id: GoalId,
    pub target: String,
    pub directory: FileIdentity,
    pub output_sha256: String,
    pub bytes: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<ToolEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_publication: Option<PublicationSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module_sha256: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PublicationSource {
    pub goal_id: GoalId,
    pub target: String,
    pub review_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_manifest_sha256: Option<String>,
}

impl PublicationSource {
    pub fn valid_for(&self, destination: &GoalId) -> bool {
        &self.goal_id != destination
            && valid_target(&self.target)
            && self
                .archive_manifest_sha256
                .as_deref()
                .is_none_or(crate::protocol::valid_sha256)
            && crate::protocol::valid_sha256(&self.review_sha256)
    }

    pub fn permits_reissue_from(&self, other: &Self) -> bool {
        self.goal_id == other.goal_id
            && self.target == other.target
            && self.review_sha256 == other.review_sha256
            && self
                .archive_manifest_sha256
                .as_ref()
                .is_none_or(|pin| other.archive_manifest_sha256.as_ref() == Some(pin))
    }

    pub fn matches_receipt(&self, receipt: &Publication) -> bool {
        self.goal_id == receipt.scope.id
            && self.target == receipt.scope.target
            && self.review_sha256 == receipt.review_sha256
    }

    pub fn from_receipt(receipt: &Publication) -> Self {
        Self {
            goal_id: receipt.scope.id.clone(),
            target: receipt.scope.target.clone(),
            archive_manifest_sha256: None,
            review_sha256: receipt.review_sha256.clone(),
        }
    }
}

pub struct ReviewOrigin {
    pub tool: Option<ToolEvidence>,
    pub worker_sha256: Option<String>,
    pub input_sha256: Option<String>,
    pub sandbox_sha256: Option<String>,
    pub module_sha256: Option<String>,
    pub input_publication: Option<PublicationSource>,
}

impl ReviewScope {
    pub fn matches_input(&self, input: &[u8]) -> bool {
        self.input_sha256
            .as_ref()
            .is_some_and(|expected| *expected == format!("{:x}", Sha256::digest(input)))
    }

    pub fn matches_output(&self, output: &[u8]) -> bool {
        usize::from(self.bytes) == output.len()
            && self.output_sha256 == format!("{:x}", Sha256::digest(output))
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub struct ArchiveChange {
    path_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<String>,
    kind: ArchiveChangeKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    before: Option<ArchiveFileDigest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    after: Option<ArchiveFileDigest>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
enum ArchiveChangeKind {
    Created,
    Replaced,
    Deleted,
}

#[derive(Debug, Deserialize, Serialize)]
struct ArchiveFileDigest {
    sha256: String,
    bytes: usize,
}

impl ArchiveFileDigest {
    fn measure(contents: &[u8]) -> Self {
        Self {
            sha256: format!("{:x}", Sha256::digest(contents)),
            bytes: contents.len(),
        }
    }
}

pub fn compare_archives(base: &[u8], candidate: &[u8]) -> io::Result<Vec<ArchiveChange>> {
    let mut paths = BTreeMap::<_, (Option<_>, Option<_>)>::new();
    for file in crate::sandbox::archive_files(base)? {
        paths.entry(file.name).or_default().0 = Some(file.bytes);
    }
    for file in crate::sandbox::archive_files(candidate)? {
        paths.entry(file.name).or_default().1 = Some(file.bytes);
    }
    Ok(paths
        .into_iter()
        .filter_map(|(path, (before, after))| {
            if before == after {
                return None;
            }
            let kind = match (before, after) {
                (None, _) => ArchiveChangeKind::Created,
                (_, None) => ArchiveChangeKind::Deleted,
                _ => ArchiveChangeKind::Replaced,
            };
            Some(ArchiveChange {
                path_hex: crate::protocol::encode_hex(path),
                path: std::str::from_utf8(path).ok().map(str::to_owned),
                kind,
                before: before.map(ArchiveFileDigest::measure),
                after: after.map(ArchiveFileDigest::measure),
            })
        })
        .collect())
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PublicationState {
    Staged,
    Approved,
    Publishing,
    Published,
    Conflict,
    Discarded,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Publication {
    pub scope: ReviewScope,
    pub review_sha256: String,
    pub state: PublicationState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<FileIdentity>,
}

impl Publication {
    pub fn validates(&self, id: &GoalId) -> io::Result<bool> {
        let linked = matches!(
            self.state,
            PublicationState::Publishing | PublicationState::Published
        );
        Ok(&self.scope.id == id
            && valid_target(&self.scope.target)
            && self.scope.input_publication.as_ref().is_none_or(|source| {
                source.valid_for(id)
                    && self
                        .scope
                        .input_sha256
                        .as_deref()
                        .is_some_and(crate::protocol::valid_sha256)
            })
            && linked == self.file.is_some()
            && self.review_sha256 == review_sha256(&self.scope)?)
    }
}

pub struct PublicationRoot {
    path: PathBuf,
    directory: File,
    identity: FileIdentity,
    _lock: File,
}

impl PublicationRoot {
    pub fn open(path: &Path) -> io::Result<Self> {
        ensure_private_directory(path)?;
        let lock = lock_directory(path, ".publication.lock")?;
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(path)?;
        let info = directory.metadata()?;
        let identity = FileIdentity {
            device: info.dev(),
            inode: info.ino(),
        };
        Ok(Self {
            path: path.to_owned(),
            directory,
            identity,
            _lock: lock,
        })
    }

    pub fn review(
        &self,
        id: GoalId,
        target: String,
        output: &[u8],
        origin: ReviewOrigin,
    ) -> io::Result<Publication> {
        let scope = ReviewScope {
            id,
            target,
            directory: self.identity.clone(),
            output_sha256: format!("{:x}", Sha256::digest(output)),
            bytes: u16::try_from(output.len()).map_err(io::Error::other)?,
            tool: origin.tool,
            worker_sha256: origin.worker_sha256,
            input_sha256: origin.input_sha256,
            sandbox_sha256: origin.sandbox_sha256,
            input_publication: origin.input_publication,
            module_sha256: origin.module_sha256,
        };
        Ok(Publication {
            review_sha256: review_sha256(&scope)?,
            scope,
            state: PublicationState::Staged,
            file: None,
        })
    }

    pub fn matches(&self, scope: &ReviewScope) -> bool {
        self.identity == scope.directory && self.available()
    }

    pub fn available(&self) -> bool {
        fs::symlink_metadata(&self.path).is_ok_and(|info| {
            info.is_dir()
                && info.mode() & 0o077 == 0
                && info.dev() == self.identity.device
                && info.ino() == self.identity.inode
        })
    }

    pub fn prepare(&self, output: &[u8]) -> io::Result<(File, FileIdentity)> {
        // SAFETY: dot names the already-open directory, and the mode matches O_TMPFILE.
        let fd = unsafe {
            libc::openat(
                self.directory.as_raw_fd(),
                c".".as_ptr(),
                libc::O_TMPFILE | libc::O_RDWR | libc::O_CLOEXEC,
                0o600 as libc::mode_t,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openat returned a new descriptor owned by the daemon.
        let mut file = unsafe { File::from_raw_fd(fd) };
        file.write_all(output)?;
        file.sync_all()?;
        let info = file.metadata()?;
        Ok((
            file,
            FileIdentity {
                device: info.dev(),
                inode: info.ino(),
            },
        ))
    }

    pub fn install(&self, file: &File, target: &str) -> io::Result<()> {
        let source = CString::new(format!("/proc/self/fd/{}", file.as_raw_fd()))
            .map_err(io::Error::other)?;
        let target = CString::new(target).map_err(io::Error::other)?;
        // SAFETY: Both path arguments are terminated. file pins the source inode until linkat returns.
        let result = unsafe {
            libc::linkat(
                libc::AT_FDCWD,
                source.as_ptr(),
                self.directory.as_raw_fd(),
                target.as_ptr(),
                libc::AT_SYMLINK_FOLLOW,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn sync(&self) -> io::Result<()> {
        self.directory.sync_all()
    }

    pub fn reconcile(&self, pending: &Publication) -> io::Result<Publication> {
        if pending.state != PublicationState::Publishing || !self.matches(&pending.scope) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "publication directory differs from the review",
            ));
        }
        let mut receipt = pending.clone();
        let Some(path) = self.target_handle(&pending.scope.target)? else {
            receipt.state = PublicationState::Approved;
            receipt.file = None;
            return Ok(receipt);
        };
        if let Some((file, _)) = read_reviewed_file(pending, &path)? {
            file.sync_all()?;
            self.sync()?;
            receipt.state = PublicationState::Published;
            return Ok(receipt);
        }
        receipt.state = PublicationState::Conflict;
        receipt.file = None;
        Ok(receipt)
    }

    pub fn snapshot(&self, receipt: &Publication) -> io::Result<Vec<u8>> {
        if receipt.state != PublicationState::Published || !self.matches(&receipt.scope) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a published result in this directory",
            ));
        }
        let path = self.target_handle(&receipt.scope.target)?.ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "published result is missing")
        })?;
        read_reviewed_file(receipt, &path)?
            .map(|(_, output)| output)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "published file differs from its approval",
                )
            })
    }

    pub fn copy_snapshot(&self, target: &str, contents: &[u8]) -> io::Result<()> {
        let (file, _) = self.prepare(contents)?;
        if let Err(error) = self.install(&file, target) {
            if error.kind() != io::ErrorKind::AlreadyExists {
                return Err(error);
            }
            let existing = self.target_handle(target)?.ok_or(error)?;
            let info = existing.metadata()?;
            if !info.is_file() || info.len() != contents.len() as u64 {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "different file occupies the extraction path",
                ));
            }
            let file = File::open(format!("/proc/self/fd/{}", existing.as_raw_fd()))?;
            let mut observed = Vec::new();
            (&file)
                .take(contents.len() as u64 + 1)
                .read_to_end(&mut observed)?;
            if observed != contents {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "different file occupies the extraction path",
                ));
            }
            file.sync_all()?;
        }
        self.sync()
    }

    fn target_handle(&self, target: &str) -> io::Result<Option<File>> {
        let name = CString::new(target).map_err(io::Error::other)?;
        // SAFETY: The basename is terminated and the opened directory pins the lookup.
        let fd = unsafe {
            libc::openat(
                self.directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let error = io::Error::last_os_error();
            return if error.kind() == io::ErrorKind::NotFound {
                Ok(None)
            } else {
                Err(error)
            };
        }
        // SAFETY: openat returned a new descriptor owned by the caller.
        Ok(Some(unsafe { File::from_raw_fd(fd) }))
    }

    pub fn exists(&self, target: &str) -> io::Result<bool> {
        let name = CString::new(target).map_err(io::Error::other)?;
        let mut info = MaybeUninit::<libc::stat>::uninit();
        // SAFETY: name is terminated and the opened directory and output buffer remain valid.
        let result = unsafe {
            libc::fstatat(
                self.directory.as_raw_fd(),
                name.as_ptr(),
                info.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        match result {
            0 => Ok(true),
            _ => {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::NotFound {
                    Ok(false)
                } else {
                    Err(error)
                }
            }
        }
    }
}

fn read_reviewed_file(receipt: &Publication, path: &File) -> io::Result<Option<(File, Vec<u8>)>> {
    let info = path.metadata()?;
    let identity = FileIdentity {
        device: info.dev(),
        inode: info.ino(),
    };
    if !info.is_file()
        || receipt.file.as_ref() != Some(&identity)
        || info.len() != u64::from(receipt.scope.bytes)
    {
        return Ok(None);
    }
    // The O_PATH descriptor keeps this inode stable while its contents are hashed.
    let file = File::open(format!("/proc/self/fd/{}", path.as_raw_fd()))?;
    let mut output = Vec::new();
    (&file)
        .take(u64::from(receipt.scope.bytes) + 1)
        .read_to_end(&mut output)?;
    Ok(receipt
        .scope
        .matches_output(&output)
        .then_some((file, output)))
}

pub fn valid_target(name: &str) -> bool {
    name.len() <= 48
        && name
            .bytes()
            .next()
            .is_some_and(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9'))
        && name.bytes().all(|byte| {
            matches!(byte,
            b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-')
        })
}

fn review_sha256(scope: &ReviewScope) -> io::Result<String> {
    let mut digest = Sha256::new();
    digest.update(b"clavenar-publication-create-v1\0");
    digest.update(serde_json::to_vec(scope)?);
    Ok(format!("{:x}", digest.finalize()))
}

pub fn discard_pending(database: &Connection, id: &GoalId) -> io::Result<()> {
    let Some(prior) = get(database, id)? else {
        return Ok(());
    };
    if prior.state == PublicationState::Publishing {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "publication needs recovery before goal close",
        ));
    }
    if matches!(
        prior.state,
        PublicationState::Staged | PublicationState::Approved
    ) {
        let mut discarded = prior.clone();
        discarded.state = PublicationState::Discarded;
        update(database, &prior, &discarded)?;
    }
    Ok(())
}

pub fn insert(database: &Connection, receipt: &Publication) -> io::Result<()> {
    let text = serde_json::to_string(receipt)?;
    database
        .execute(
            "INSERT INTO publications(goal_id,receipt) VALUES (?1,?2)",
            params![receipt.scope.id.as_str(), text],
        )
        .map_err(io::Error::other)?;
    Ok(())
}

pub fn update(database: &Connection, prior: &Publication, next: &Publication) -> io::Result<()> {
    if prior.scope != next.scope || prior.review_sha256 != next.review_sha256 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "publication scope changed",
        ));
    }
    let previous = serde_json::to_string(prior)?;
    // Only an explicit approval starts a new deadline. Reconciliation may
    // return an unfinished installation to Approved with the original limit.
    let deadline = if next.state == PublicationState::Approved
        && matches!(
            prior.state,
            PublicationState::Staged | PublicationState::Approved
        ) {
        let (boot, now) = boot_clock()?;
        let expires_ms = now.checked_add(APPROVAL_LIFETIME_MS).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "publication approval deadline overflow",
            )
        })?;
        Some(serde_json::to_string(&ApprovalDeadline {
            boot,
            expires_ms,
        })?)
    } else {
        None
    };
    let changed = database
        .execute(
            "UPDATE publications SET receipt=?2, approval_deadline=COALESCE(?4, approval_deadline)
             WHERE goal_id=?1 AND receipt=?3",
            params![
                next.scope.id.as_str(),
                serde_json::to_string(next)?,
                previous,
                deadline,
            ],
        )
        .map_err(io::Error::other)?;
    if changed != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "publication changed since review",
        ));
    }
    Ok(())
}

pub fn approval_current(database: &Connection, id: &GoalId) -> io::Result<bool> {
    let text: Option<String> = database
        .query_row(
            "SELECT approval_deadline FROM publications WHERE goal_id=?1",
            [id.as_str()],
            |row| row.get(0),
        )
        .map_err(io::Error::other)?;
    let Some(text) = text else { return Ok(false) };
    let deadline: ApprovalDeadline = serde_json::from_str(&text)?;
    // Boottime includes suspend. A different boot cannot reuse the approval.
    let (boot, now) = boot_clock()?;
    Ok(boot == deadline.boot && now < deadline.expires_ms)
}

pub fn get(database: &Connection, id: &GoalId) -> io::Result<Option<Publication>> {
    let text: Option<String> = database
        .query_row(
            "SELECT receipt FROM publications WHERE goal_id=?1",
            [id.as_str()],
            |row| row.get(0),
        )
        .optional()
        .map_err(io::Error::other)?;
    let Some(text) = text else { return Ok(None) };
    let receipt: Publication = serde_json::from_str(&text)?;
    if !receipt.validates(id)? {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid staged publication",
        ));
    }
    Ok(Some(receipt))
}
