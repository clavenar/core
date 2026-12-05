use core::num::{NonZeroU8, NonZeroU64};

use crate::agent::SHA256_BYTES;
use crate::audit::{DenialDetail, DenialEvent, DenialReason, EgressOperation, ReadLimitScope};
use crate::budget::ReplyBudget;
use crate::net::{HttpsPeer, HttpsRequest};
use crate::tool::ToolId;
use crate::{
    CompletionKind, MESSAGE_MAX_BYTES, NO_CHILD_HANDLE, NO_RAMFS_HANDLE, PATH_MAX_BYTES, Program,
};

/// Maximum number of successful member launches over the lifetime of a goal.
pub const MAX_CHILDREN: usize = 3;

/// Selects a read-only directory grant in a2 of SYS_GOAL_GRANT_FILE.
pub const GRANT_DIRECTORY: usize = 1;
/// Atomically grants the files or confined directories in `a1` and `a3`.
pub const GRANT_READ_PAIR: usize = 2;

/// Select the guest-only policy in SYS_GOAL_STATUS.
pub const GOAL_STATUS_GUEST_ONLY: usize = 1;

/// Select the HTTPS peer, unused grants and peer timeout in milliseconds in SYS_GOAL_STATUS.
pub const GOAL_STATUS_HTTPS: usize = 2;

/// Select the attached rename journal in SYS_GOAL_STATUS with a0 set to zero.
pub const GOAL_STATUS_DURABLE: usize = 3;
/// Copy the latest confirmed durable batch digest and return its optional revision.
pub const GOAL_STATUS_DURABLE_DIGEST: usize = 4;
/// Copy the selected TLS peer's configured policy fingerprint in SYS_GOAL_STATUS.
pub const GOAL_STATUS_HTTPS_FINGERPRINT: usize = 5;

/// Read the rename journal's storage condition and recovery warning.
pub const GOAL_STATUS_DURABLE_HEALTH: usize = 6;

/// Selects the goal egress policy in `goal_status`.
pub const GOAL_STATUS_EGRESS: usize = 7;

/// Reads the rename journal's last unconfirmed append and its failure cause.
pub const GOAL_STATUS_DURABLE_FAILURE: usize = 8;

/// Select a recovered local checkpoint in a1 of SYS_GOAL_CANCEL with a0 set to zero.
pub const GOAL_CANCEL_CHECKPOINT: usize = 1;

/// Maximum combined byte length of a canonical source path and a destination basename.
pub const RENAME_DIFF_MAX_BYTES: usize = 512;
pub const MAX_GOAL_RENAMES: usize = 2;
/// Selects a read-only digest of the pending file transaction in call 74.
pub const FILE_BATCH_DIGEST: usize = 2;
/// First bytes of the SHA-256 input, followed by the base, entry count and encoded diff.
pub const FILE_BATCH_DIGEST_DOMAIN: &[u8] = b"clavenar:file-batch:v1\0";
/// Require a matching batch digest by setting a4 in call 62.
pub const COMMIT_EXPECTED_DIGEST: usize = 1;
/// Copies the supervisor's batch preview without issuing an approval through call 75.
pub const PREVIEW_GRANTED_BATCH: usize = 1;
/// Submits the supervisor's expected batch digest through call 75.
pub const APPROVE_GRANTED_BATCH: usize = 2;
/// Declines the previewed publication batch through call 75.
pub const REJECT_GRANTED_BATCH: usize = 3;
/// Copies the original contents of one previewed batch entry through call 75.
pub const READ_GRANTED_ORIGINAL: usize = 4;
/// Selects the basename stored in the agent's file grant for call 64.
pub const STAGE_GRANTED_RENAME: usize = 1;
/// Reads the calling agent's pending basename through its live file grant in call 64.
pub const PREVIEW_GRANTED_RENAME: usize = 2;
/// Stages replacement contents through call 61.
pub const STAGE_FILE_REPLACEMENT: usize = 1;
/// Stages a new file at a canonical relative path under the publication directory through call 61.
pub const STAGE_FILE_CREATION: usize = 2;
/// Attaches an exact creation grant for a scoped relative path to the ready goal through call 61.
pub const GRANT_FILE_CREATION: usize = 3;
/// Stages removal of an existing file through call 61.
pub const STAGE_FILE_DELETION: usize = 4;
/// Output flag set when a discarded batch included a replacement.
pub const DISCARDED_REPLACEMENT: usize = 1;
/// Output flag set when a discarded batch included a file creation.
pub const DISCARDED_CREATION: usize = 2;
/// Output flag set when a discarded batch included a deletion.
pub const DISCARDED_DELETION: usize = 4;
/// Selects an exact replacement grant in call 63.
pub const GRANT_FILE_REPLACEMENT: usize = usize::MAX;
/// Selects a revision-bound replacement size limit in call 63.
pub const GRANT_FILE_REPLACEMENT_LIMIT: usize = usize::MAX - 1;
/// Selects an exact revision-bound deletion grant in call 63.
pub const GRANT_FILE_DELETION: usize = usize::MAX - 2;
/// Stages the replacement bytes held in the agent's live grant through call 64.
pub const STAGE_GRANTED_REPLACEMENT: usize = 3;
/// Reads the calling agent's pending replacement through its live file grant in call 64.
pub const PREVIEW_GRANTED_REPLACEMENT: usize = 4;
/// Stages proposed replacement bytes through a size-limited grant in call 64.
pub const STAGE_PROPOSED_REPLACEMENT: usize = 5;
/// Stages both exact startup grants together in call 64.
pub const STAGE_GRANTED_FILE_PAIR: usize = 6;
/// Stages the exact new file authorized by the goal's creation grant in call 64.
pub const STAGE_GRANTED_CREATION: usize = 7;
/// Stages deletion through the calling agent's live grant in call 64.
pub const STAGE_GRANTED_DELETION: usize = 8;
/// Reads the base revision of the calling agent's staged deletion in call 64.
pub const PREVIEW_GRANTED_DELETION: usize = 9;

pub const RENAME_DELEGATION_MAX_BYTES: usize = 1 + PATH_MAX_BYTES + MESSAGE_MAX_BYTES;

/// One bound rename basename and one exact helper argument in call 63.
#[derive(Clone, Copy)]
pub struct RenameDelegation<'a> {
    pub destination: &'a [u8],
    pub argument: &'a [u8],
}

impl<'a> RenameDelegation<'a> {
    pub fn encode(self, output: &mut [u8; RENAME_DELEGATION_MAX_BYTES]) -> Option<&[u8]> {
        let destination_len = self.destination.len();
        if !(1..=PATH_MAX_BYTES).contains(&destination_len)
            || self.argument.len() > MESSAGE_MAX_BYTES
        {
            return None;
        }
        let (header, bytes) = output.split_first_mut()?;
        *header = destination_len as u8;
        let (destination, rest) = bytes.split_at_mut(destination_len);
        destination.copy_from_slice(self.destination);
        rest[..self.argument.len()].copy_from_slice(self.argument);
        Some(&output[..1 + destination_len + self.argument.len()])
    }

    pub fn decode(input: &'a [u8]) -> Option<Self> {
        let (&length, bytes) = input.split_first()?;
        let (destination, argument) = bytes.split_at_checked(usize::from(length))?;
        ((1..=PATH_MAX_BYTES).contains(&destination.len()) && argument.len() <= MESSAGE_MAX_BYTES)
            .then_some(Self {
                destination,
                argument,
            })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RenameJournalFormat {
    Single = 1,
    Pair = 2,
    Snapshot = 3,
    Tree = 4,
    TreeWithDigest = 5,
    TreeWithRevision = 6,
    FullTree = 7,
    ExtendedTree = 8,
}

impl RenameJournalFormat {
    pub fn accepts_batch(self, count: usize) -> bool {
        match self {
            Self::Single => count == 1,
            Self::Pair => count == 2,
            _ => (1..=MAX_GOAL_RENAMES).contains(&count),
        }
    }

    pub const fn retains_saved_files(self) -> bool {
        !matches!(self, Self::Single | Self::Pair)
    }

    pub const fn supports_directories(self) -> bool {
        matches!(
            self,
            Self::Tree
                | Self::TreeWithDigest
                | Self::TreeWithRevision
                | Self::FullTree
                | Self::ExtendedTree
        )
    }

    pub const fn records_batch_digest(self) -> bool {
        matches!(
            self,
            Self::TreeWithDigest | Self::TreeWithRevision | Self::FullTree | Self::ExtendedTree
        )
    }

    pub const fn records_revision(self) -> bool {
        matches!(
            self,
            Self::TreeWithRevision | Self::FullTree | Self::ExtendedTree
        )
    }

    pub const fn saves_empty_directories(self) -> bool {
        matches!(self, Self::FullTree | Self::ExtendedTree)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum JournalWriteState {
    Ready = 1,
    ReadOnly,
    FlushUnavailable,
    ReadError,
    GenerationExhausted,
    RevisionExhausted,
    Failed,
    Unconfirmed,
}

impl JournalWriteState {
    const fn decode(value: usize) -> Option<Self> {
        Some(match value {
            1 => Self::Ready,
            2 => Self::ReadOnly,
            3 => Self::FlushUnavailable,
            4 => Self::ReadError,
            5 => Self::GenerationExhausted,
            6 => Self::RevisionExhausted,
            8 => Self::Unconfirmed,
            7 => Self::Failed,
            _ => return None,
        })
    }
}

/// Write availability and any slot ignored when recovering a journal.
pub struct JournalHealth {
    pub writes: JournalWriteState,
    pub invalid_slot_sector: Option<NonZeroU64>,
    pub attempt: Option<CommitReceipt>,
}

impl JournalHealth {
    pub fn registers(self) -> (usize, usize, usize, usize) {
        let (generation, checksum) = self.attempt.map_or((0, 0), CommitReceipt::registers);
        (
            self.writes as usize,
            self.invalid_slot_sector
                .map_or(0, |sector| sector.get() as usize),
            generation,
            checksum,
        )
    }

    pub fn from_registers(
        writes: usize,
        invalid_slot: usize,
        generation: usize,
        checksum: usize,
    ) -> Option<Self> {
        let writes = JournalWriteState::decode(writes)?;
        let attempt = if writes == JournalWriteState::Unconfirmed {
            Some(CommitReceipt {
                generation: NonZeroU64::new(generation as u64)?,
                checksum: checksum.try_into().ok()?,
            })
        } else if generation == 0 && checksum == 0 {
            None
        } else {
            return None;
        };
        Some(Self {
            writes,
            invalid_slot_sector: NonZeroU64::new(invalid_slot as u64),
            attempt,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum JournalFailureCause {
    Device = 1,
    Write = 2,
    Flush = 3,
    InvalidCompletion = 4,
    AppendTimeout = 5,
    FlushTimeout = 6,
}

/// The append whose outcome must be reconciled with the recovered journal.
pub struct JournalFailure {
    pub cause: JournalFailureCause,
    pub attempt: CommitReceipt,
}

impl JournalFailure {
    pub fn registers(self) -> (usize, usize, usize) {
        let (generation, checksum) = self.attempt.registers();
        (self.cause as usize, generation, checksum)
    }

    pub fn from_registers(cause: usize, generation: usize, checksum: usize) -> Option<Self> {
        let cause = match cause {
            1 => JournalFailureCause::Device,
            2 => JournalFailureCause::Write,
            3 => JournalFailureCause::Flush,
            4 => JournalFailureCause::InvalidCompletion,
            5 => JournalFailureCause::AppendTimeout,
            6 => JournalFailureCause::FlushTimeout,
            _ => return None,
        };
        Some(Self {
            cause,
            attempt: CommitReceipt {
                generation: NonZeroU64::new(generation as u64)?,
                checksum: checksum.try_into().ok()?,
            },
        })
    }
}

pub struct RenameJournalStatus {
    pub format: RenameJournalFormat,
    pub writable: bool,
    pub receipt: Option<CommitReceipt>,
}

impl RenameJournalStatus {
    pub fn registers(self) -> (usize, usize, usize, usize) {
        let (generation, checksum) = self.receipt.map_or((0, 0), CommitReceipt::registers);
        (
            self.format as usize,
            usize::from(self.writable),
            generation,
            checksum,
        )
    }

    pub fn from_registers(
        format: usize,
        writable: usize,
        generation: usize,
        checksum: usize,
    ) -> Option<Self> {
        let format = match format {
            1 => RenameJournalFormat::Single,
            2 => RenameJournalFormat::Pair,
            3 => RenameJournalFormat::Snapshot,
            4 => RenameJournalFormat::Tree,
            5 => RenameJournalFormat::TreeWithDigest,
            6 => RenameJournalFormat::TreeWithRevision,
            7 => RenameJournalFormat::FullTree,
            8 => RenameJournalFormat::ExtendedTree,
            _ => return None,
        };
        let writable = match writable {
            0 => false,
            1 => true,
            _ => return None,
        };
        let receipt = match NonZeroU64::new(generation as u64) {
            Some(generation) => Some(CommitReceipt {
                generation,
                checksum: checksum.try_into().ok()?,
            }),
            None if checksum == 0 => None,
            None => return None,
        };
        Some(Self {
            format,
            writable,
            receipt,
        })
    }
}
/// Two little-endian u16 lengths precede the names of each staged rename.
pub const RENAME_DIFF_HEADER_BYTES: usize = 4;
pub const RENAME_BATCH_DIFF_MAX_BYTES: usize =
    MAX_GOAL_RENAMES * (RENAME_DIFF_HEADER_BYTES + RENAME_DIFF_MAX_BYTES);

pub const FILE_REPLACEMENT_MAX_BYTES: usize = 256;
// An absolute RamFS source path has up to four directories and one file name.
pub const FILE_CHANGE_DIFF_MAX_BYTES: usize = 5 * (PATH_MAX_BYTES + 1) + FILE_REPLACEMENT_MAX_BYTES;
pub const FILE_CHANGE_BATCH_MAX_BYTES: usize =
    MAX_GOAL_RENAMES * (RENAME_DIFF_HEADER_BYTES + FILE_CHANGE_DIFF_MAX_BYTES);
const REPLACEMENT_FLAG: u16 = 1 << 15;
const CREATION_FLAG: u16 = 1 << 14;
const DELETION_FLAG: u16 = REPLACEMENT_FLAG | CREATION_FLAG;

/// Goal lifetime, independent of member completion and the lifetime of a review token.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum GoalDeadline {
    Unlimited,
    At(u64),
    Expired,
}

impl GoalDeadline {
    pub fn after_millis(now_ns: u64, timeout_ms: usize) -> Option<Self> {
        let duration = (timeout_ms as u64).checked_mul(1_000_000)?;
        let at = now_ns.checked_add(duration)?;
        (duration != 0 && at != u64::MAX).then_some(Self::At(at))
    }

    /// Call 35 returns the absolute guest time in nanoseconds, with two reserved values.
    pub const fn register(self) -> usize {
        match self {
            Self::Unlimited => 0,
            Self::At(ns) => ns as usize,
            Self::Expired => usize::MAX,
        }
    }

    pub const fn from_register(value: usize) -> Self {
        match value {
            0 => Self::Unlimited,
            usize::MAX => Self::Expired,
            ns => Self::At(ns as u64),
        }
    }
}

/// A boot-local handle for one reviewed change. Zero denotes the absence of a token.
pub type ReviewToken = core::num::NonZeroUsize;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TimedReviewToken {
    pub token: ReviewToken,
    /// Absolute deadline on the guest monotonic clock, in nanoseconds.
    pub deadline_ns: u64,
}

/// Failures encountered while reviewing or publishing a rename.
/// The discriminants are the blocked verdict codes for owner and delegated reviews.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum PublicationError {
    Conflict = 2,
    PostconditionFailed = 3,
    Unavailable = 4,
    ReviewerRejected = 6,
}

impl PublicationError {
    pub const fn from_register(value: usize) -> Option<Self> {
        match value {
            2 => Some(Self::Conflict),
            3 => Some(Self::PostconditionFailed),
            4 => Some(Self::Unavailable),
            6 => Some(Self::ReviewerRejected),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TimedRenameReview {
    Preview,
    Ready(TimedReviewToken),
    Blocked(PublicationError),
    SupervisorRequired,
}

impl TimedRenameReview {
    /// The owner receives an approval token and deadline, or a zero token and verdict.
    pub const fn registers(self) -> (usize, usize) {
        match self {
            Self::Preview => (0, 0),
            Self::Ready(review) => (review.token.get(), review.deadline_ns as usize),
            Self::Blocked(reason) => (0, reason as usize),
            Self::SupervisorRequired => (0, 5),
        }
    }

    pub const fn from_registers(token: usize, detail: usize) -> Option<Self> {
        match (ReviewToken::new(token), detail) {
            (Some(token), deadline) if deadline != 0 => Some(Self::Ready(TimedReviewToken {
                token,
                deadline_ns: deadline as u64,
            })),
            (None, 0) => Some(Self::Preview),
            (None, 5) => Some(Self::SupervisorRequired),
            (None, verdict) => match PublicationError::from_register(verdict) {
                Some(reason) => Some(Self::Blocked(reason)),
                None => None,
            },
            _ => None,
        }
    }
}

pub type EncodedRenameReviewReceipt = [[u8; 8]; 5];

/// The owner's receipt for a review performed by a single authorized launch.
pub struct RenameReviewReceipt {
    pub reviewer: usize,
    pub goal: usize,
    pub base_revision: u64,
    pub review: TimedRenameReview,
}

impl RenameReviewReceipt {
    pub fn encode(&self) -> EncodedRenameReviewReceipt {
        let (token, detail) = self.review.registers();
        [
            self.reviewer as u64,
            self.goal as u64,
            self.base_revision,
            token as u64,
            detail as u64,
        ]
        .map(u64::to_le_bytes)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (words, []) = bytes.as_chunks::<8>() else {
            return None;
        };
        let words: &EncodedRenameReviewReceipt = words.try_into().ok()?;
        let [reviewer, goal, base_revision, token, detail] = words.map(u64::from_le_bytes);
        let review = TimedRenameReview::from_registers(token as usize, detail as usize)?;
        if reviewer == 0
            || goal == 0
            || !matches!(
                review,
                TimedRenameReview::Ready(_) | TimedRenameReview::Blocked(_)
            )
        {
            return None;
        }
        Some(Self {
            reviewer: reviewer as usize,
            goal: goal as usize,
            base_revision,
            review,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum CommitResult {
    Committed = 0,
    Conflict = 1,
    PostconditionFailed = 2,
    ReviewExpired = 3,
    // Publication audit reserves outcome codes 4 through 8.
    StorageFailed = 9,
    StorageOutcomeUnknown = 10,
    DigestMismatch = 11,
}

impl CommitResult {
    pub const fn from_register(value: usize) -> Option<Self> {
        Some(match value {
            0 => Self::Committed,
            1 => Self::Conflict,
            2 => Self::PostconditionFailed,
            3 => Self::ReviewExpired,
            9 => Self::StorageFailed,
            10 => Self::StorageOutcomeUnknown,
            11 => Self::DigestMismatch,
            _ => return None,
        })
    }
}

/// Identifies a record on the attached durable journal for recovery comparison.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CommitReceipt {
    pub generation: NonZeroU64,
    pub checksum: u32,
}

impl CommitReceipt {
    fn registers(self) -> (usize, usize) {
        (self.generation.get() as usize, self.checksum as usize)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CommitOutcome {
    pub result: CommitResult,
    pub receipt: Option<CommitReceipt>,
}

impl CommitOutcome {
    /// Call 62 returns the result in a0 and the journal generation and CRC-32 in a2 and a3.
    pub fn registers(self) -> (usize, usize, usize) {
        let (generation, checksum) = self.receipt.map_or((0, 0), CommitReceipt::registers);
        (self.result as usize, generation, checksum)
    }

    pub fn from_registers(result: usize, generation: usize, checksum: usize) -> Option<Self> {
        let result = CommitResult::from_register(result)?;
        let receipt = match NonZeroU64::new(generation as u64) {
            Some(generation)
                if matches!(
                    result,
                    CommitResult::Committed | CommitResult::StorageOutcomeUnknown
                ) =>
            {
                Some(CommitReceipt {
                    generation,
                    checksum: checksum.try_into().ok()?,
                })
            }
            None if checksum == 0 && result != CommitResult::StorageOutcomeUnknown => None,
            _ => return None,
        };
        Some(Self { result, receipt })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum DiscardResult {
    Discarded = 0,
    Empty = 1,
}

#[derive(Clone, Copy)]
pub struct RenameDiff<'a> {
    pub source: &'a [u8],
    pub new_name: &'a [u8],
}

pub type RenameBatchDiff<'a> = [Option<RenameDiff<'a>>; MAX_GOAL_RENAMES];

#[derive(Clone, Copy)]
pub enum FileChange<'a> {
    Rename(&'a [u8]),
    Replace(&'a [u8]),
    Create(&'a [u8]),
    Delete,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum FileChangeKind {
    Rename,
    Replace,
    Create,
    Delete,
}

impl<'a> FileChange<'a> {
    pub fn kind(self) -> FileChangeKind {
        match self {
            Self::Rename(_) => FileChangeKind::Rename,
            Self::Replace(_) => FileChangeKind::Replace,
            Self::Create(_) => FileChangeKind::Create,
            Self::Delete => FileChangeKind::Delete,
        }
    }

    pub fn payload(self) -> &'a [u8] {
        match self {
            Self::Rename(bytes) | Self::Replace(bytes) | Self::Create(bytes) => bytes,
            Self::Delete => &[],
        }
    }
}

#[derive(Clone, Copy, Default)]
pub struct FileChangeCounts {
    pub renames: usize,
    pub replacements: usize,
    pub creations: usize,
    pub deletions: usize,
}

impl FileChangeCounts {
    pub fn count(changes: impl Iterator<Item = FileChangeKind>) -> Self {
        let mut counts = Self::default();
        for kind in changes {
            match kind {
                FileChangeKind::Rename => counts.renames += 1,
                FileChangeKind::Replace => counts.replacements += 1,
                FileChangeKind::Create => counts.creations += 1,
                FileChangeKind::Delete => counts.deletions += 1,
            }
        }
        counts
    }

    pub fn discard_flags(self) -> usize {
        usize::from(self.replacements != 0) * DISCARDED_REPLACEMENT
            | usize::from(self.creations != 0) * DISCARDED_CREATION
            | usize::from(self.deletions != 0) * DISCARDED_DELETION
    }
}

pub struct FileChangeDiff<'a> {
    pub source: &'a [u8],
    pub change: FileChange<'a>,
}

pub type FileChangeBatch<'a> = [Option<FileChangeDiff<'a>>; MAX_GOAL_RENAMES];

impl<'a> FileChangeDiff<'a> {
    pub fn payload(&self) -> &'a [u8] {
        self.change.payload()
    }

    pub fn header(&self) -> [u8; RENAME_DIFF_HEADER_BYTES] {
        let length = self.payload().len() as u16;
        let flags = match self.change {
            FileChange::Rename(_) => length,
            FileChange::Replace(_) => REPLACEMENT_FLAG | length,
            FileChange::Create(_) => CREATION_FLAG | length,
            FileChange::Delete => DELETION_FLAG,
        };
        let [lo, hi] = (self.source.len() as u16).to_le_bytes();
        let [payload_lo, payload_hi] = flags.to_le_bytes();
        [lo, hi, payload_lo, payload_hi]
    }
}

pub fn decode_file_changes(mut bytes: &[u8], count: usize) -> Option<FileChangeBatch<'_>> {
    let mut changes = [const { None }; MAX_GOAL_RENAMES];
    for change in changes.get_mut(..count)? {
        let (&[source_lo, source_hi, name_lo, name_hi], names) =
            bytes.split_first_chunk::<RENAME_DIFF_HEADER_BYTES>()?;
        let source_len = u16::from_le_bytes([source_lo, source_hi]) as usize;
        let tagged_len = u16::from_le_bytes([name_lo, name_hi]);
        let change_tag = tagged_len & DELETION_FLAG;
        let length = usize::from(tagged_len ^ change_tag);
        let total = source_len + length;
        let in_range = match change_tag {
            0 => (1..=PATH_MAX_BYTES).contains(&length) && total <= RENAME_DIFF_MAX_BYTES,
            CREATION_FLAG | REPLACEMENT_FLAG => {
                length <= FILE_REPLACEMENT_MAX_BYTES && total <= FILE_CHANGE_DIFF_MAX_BYTES
            }
            DELETION_FLAG => length == 0 && total <= RENAME_DIFF_MAX_BYTES,
            _ => false,
        };
        if !in_range {
            return None;
        }
        let (entry, remaining) = names.split_at_checked(total)?;
        let (source, payload) = entry.split_at(source_len);
        if !source.starts_with(b"/") {
            return None;
        }
        *change = Some(FileChangeDiff {
            source,
            change: match change_tag {
                0 => FileChange::Rename(payload),
                REPLACEMENT_FLAG => FileChange::Replace(payload),
                CREATION_FLAG => FileChange::Create(payload),
                DELETION_FLAG => FileChange::Delete,
                _ => return None,
            },
        });
        bytes = remaining;
    }
    bytes.is_empty().then_some(changes)
}

pub fn decode_rename_batch(bytes: &[u8], count: usize) -> Option<RenameBatchDiff<'_>> {
    let mut result = [None; MAX_GOAL_RENAMES];
    for (entry, slot) in decode_file_changes(bytes, count)?
        .into_iter()
        .flatten()
        .zip(&mut result)
    {
        let FileChange::Rename(new_name) = entry.change else {
            return None;
        };
        *slot = Some(RenameDiff {
            source: entry.source,
            new_name,
        });
    }
    Some(result)
}

/// Cumulative RamFS byte limits for the whole goal and for its delegated helpers together.
#[derive(Clone, Copy, Default)]
pub struct ReadLimits {
    pub goal: Option<usize>,
    pub helpers: Option<usize>,
}

/// A nonempty byte literal required in every staged file's published contents.
#[derive(Clone, Copy)]
pub struct RenameText {
    bytes: [u8; MESSAGE_MAX_BYTES],
    length: NonZeroU8,
}

impl RenameText {
    pub fn new(literal: &[u8]) -> Option<Self> {
        let length = NonZeroU8::new(literal.len().try_into().ok()?)?;
        let mut bytes = [0; MESSAGE_MAX_BYTES];
        bytes.get_mut(..literal.len())?.copy_from_slice(literal);
        Some(Self { bytes, length })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.length.get())]
    }
}

/// Rename scope and postconditions the owner binds at goal creation.
#[derive(Clone, Copy, Default)]
pub struct RenameOptions {
    pub directory: Option<usize>,
    pub preserve_files: [Option<usize>; MAX_GOAL_RENAMES],
    pub required_text: Option<RenameText>,
    pub replacement_limit: Option<usize>,
    /// Full boot ELF measurement for a required external reviewer.
    pub reviewer_digest: Option<[u8; SHA256_BYTES]>,
}

/// Owner's descriptors for the independent RamFS policies of one goal.
#[derive(Clone, Copy, Default)]
pub struct FileOptions {
    pub read_directory: Option<usize>,
    pub rename: RenameOptions,
}

/// Immutable options for goal creation. The helper restriction applies to delegation.
#[derive(Clone, Copy)]
pub struct CreateOptions {
    pub child_limit: usize,
    pub reply_limit: Option<usize>,
    pub allowed_helper: Option<Program>,
}

impl CreateOptions {
    const REPLY_LIMIT: usize = 1;
    const ALLOWED_HELPER: usize = 2;
    const READ_LIMIT: usize = 4;
    const HELPER_READ_LIMIT: usize = 8;
    const ALLOWED_TOOL: usize = 16;

    /// The first four policy words hold the child limit, flags, reply limit and selector.
    pub fn registers(self) -> (usize, usize, usize, usize) {
        let mut flags = 0;
        if self.reply_limit.is_some() {
            flags |= Self::REPLY_LIMIT;
        }
        if self.allowed_helper.is_some() {
            flags |= Self::ALLOWED_HELPER;
        }
        (
            self.child_limit,
            flags,
            self.reply_limit.unwrap_or(0),
            self.allowed_helper.map_or(0, |program| program as usize),
        )
    }

    pub fn from_registers(
        child_limit: usize,
        flags: usize,
        reply_limit: usize,
        selector: usize,
    ) -> Option<Self> {
        if !(1..=MAX_CHILDREN).contains(&child_limit)
            || flags & !(Self::REPLY_LIMIT | Self::ALLOWED_HELPER) != 0
        {
            return None;
        }
        let allowed_helper = if flags & Self::ALLOWED_HELPER != 0 {
            Some(Program::from_raw(selector)?)
        } else {
            None
        };
        Some(Self {
            child_limit,
            reply_limit: (flags & Self::REPLY_LIMIT != 0).then_some(reply_limit),
            allowed_helper,
        })
    }

    /// Bit 2 enables the shared RamFS read limit, including a zero-byte limit.
    pub fn registers_with_read_limit(
        self,
        limit: Option<usize>,
    ) -> (usize, usize, usize, usize, usize) {
        let (children, flags, replies, helper) = self.registers();
        let flags = if limit.is_some() {
            flags | Self::READ_LIMIT
        } else {
            flags
        };
        (children, flags, replies, helper, limit.unwrap_or(0))
    }

    pub fn from_registers_with_read_limit(
        children: usize,
        flags: usize,
        replies: usize,
        helper: usize,
        limit: usize,
    ) -> Option<(Self, Option<usize>)> {
        let options = Self::from_registers(children, flags & !Self::READ_LIMIT, replies, helper)?;
        Some((options, (flags & Self::READ_LIMIT != 0).then_some(limit)))
    }

    /// Bit 3 enables a helper read limit independently of the goal limit.
    pub fn registers_with_read_limits(self, limits: ReadLimits) -> [usize; 6] {
        let (children, mut flags, replies, helper, reads) =
            self.registers_with_read_limit(limits.goal);
        if limits.helpers.is_some() {
            flags |= Self::HELPER_READ_LIMIT;
        }
        [
            children,
            flags,
            replies,
            helper,
            reads,
            limits.helpers.unwrap_or(0),
        ]
    }

    pub fn from_registers_with_read_limits(
        [children, flags, replies, helper, reads, helper_reads]: [usize; 6],
    ) -> Option<(Self, ReadLimits)> {
        let (options, goal) = Self::from_registers_with_read_limit(
            children,
            flags & !Self::HELPER_READ_LIMIT,
            replies,
            helper,
            reads,
        )?;
        let helpers = (flags & Self::HELPER_READ_LIMIT != 0).then_some(helper_reads);
        Some((options, ReadLimits { goal, helpers }))
    }

    /// Bit 4 uses the selector word for an exact tool ID. Bit 1 uses it for a program.
    pub fn registers_with_allowed_tool(
        self,
        limits: ReadLimits,
        allowed_tool: Option<ToolId>,
    ) -> Option<[usize; 6]> {
        let mut registers = self.registers_with_read_limits(limits);
        if let Some(id) = allowed_tool {
            if self.allowed_helper.is_some() {
                return None;
            }
            registers[1] |= Self::ALLOWED_TOOL;
            registers[3] = id.0.try_into().ok()?;
        }
        Some(registers)
    }

    pub fn from_registers_with_allowed_tool(
        mut registers: [usize; 6],
    ) -> Option<(Self, ReadLimits, Option<ToolId>)> {
        let allowed_tool = if registers[1] & Self::ALLOWED_TOOL != 0 {
            if registers[1] & Self::ALLOWED_HELPER != 0 {
                return None;
            }
            registers[1] &= !Self::ALLOWED_TOOL;
            Some(ToolId(registers[3] as u64))
        } else {
            None
        };
        let (options, limits) = Self::from_registers_with_read_limits(registers)?;
        Some((options, limits, allowed_tool))
    }
}

/// Controls which outputs and service requests a goal may use.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(usize)]
pub enum EgressPolicy {
    #[default]
    Scoped = 0,
    GuestOnly = 1,
    Offline = 2,
    /// Goal-wide Confidential classification with guest-only input and output.
    Confidential = 3,
    /// Local processing without durable checkpoints.
    Secret = 4,
    /// Protected local output and one explicitly granted native inference request.
    Internal = 5,
}

impl EgressPolicy {
    pub const fn is_guest_only(self) -> bool {
        matches!(self, Self::GuestOnly | Self::Confidential | Self::Secret)
    }

    pub const fn protects_output(self) -> bool {
        self.is_guest_only() || matches!(self, Self::Internal)
    }

    pub const fn from_raw(value: usize) -> Option<Self> {
        match value {
            0 => Some(Self::Scoped),
            1 => Some(Self::GuestOnly),
            2 => Some(Self::Offline),
            3 => Some(Self::Confidential),
            4 => Some(Self::Secret),
            5 => Some(Self::Internal),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static [u8] {
        match self {
            Self::Scoped => b"scoped",
            Self::GuestOnly => b"guest-only",
            Self::Offline => b"offline",
            Self::Confidential => b"confidential",
            Self::Secret => b"secret",
            Self::Internal => b"internal",
        }
    }
}

/// Goal creation policy. The second tool ID follows the file and timeout fields.
pub struct CreatePolicy {
    pub options: CreateOptions,
    pub read_limits: ReadLimits,
    pub allowed_tools: [Option<ToolId>; 2],
    /// Selects the mandatory supervisor program for publication.
    pub required_reviewer: Option<Program>,
    /// Full boot ELF measurement required for the goal's direct agent.
    pub agent_digest: Option<[u8; SHA256_BYTES]>,
    pub rename_limit: usize,
    /// Flush the root-level batch to a journal that supports the requested rename count.
    pub durable: bool,
    /// Authorize one native HTTPS probe for a live agent in this goal.
    pub allow_https_probe: bool,
    /// Authorize one MCP initialization against the native fixture.
    pub allow_mcp_init: bool,
    /// Authorize one MCP tool discovery exchange against the native fixture.
    pub allow_mcp_list: bool,
    /// Authorize one MCP search invocation against the native fixture.
    pub allow_mcp_call: bool,
    /// Authorize one read of the peer's approved MCP resource.
    pub allow_mcp_read: bool,
    /// Authorize one bounded decision from the peer's approved inference model.
    pub allow_native_model_plan: bool,
    /// Optional token ceiling for the model grant.
    pub model_token_limit: Option<usize>,
    /// Select the peer for all HTTPS grants in this goal.
    pub https_peer: HttpsPeer,
    /// Bound the cumulative request-tagged HTTPS Ethernet frames sent by netd.
    pub https_tx_limit: Option<usize>,
    /// Bound the cumulative request-tagged HTTPS Ethernet frames delivered to netd.
    pub https_rx_limit: Option<usize>,
    /// Bound the aggregate user-mode execution of the goal members.
    pub cpu_limit_ms: Option<usize>,
    /// Bound the aggregate user-mode execution of all delegated helpers.
    pub helper_cpu_limit_ms: Option<usize>,
    /// Bound writable stack and data pages across all live members.
    pub writable_page_limit: Option<usize>,
    pub helper_writable_page_limit: Option<usize>,
    pub egress: EgressPolicy,
}

impl CreatePolicy {
    const REQUIRE_RENAME_REVIEW: usize = 1 << 5;
    const ALLOW_TWO_RENAMES: usize = 1 << 6;
    const DURABLE: usize = 1 << 7;
    const ALLOW_HTTPS_PROBE: usize = 1 << 8;
    const ALLOW_MCP_INIT: usize = 1 << 9;
    const ALLOW_MCP_LIST: usize = 1 << 10;
    const ALLOW_MCP_CALL: usize = 1 << 11;
    const HTTPS_PEER_LOW: usize = 1 << 12;
    const LIMIT_HTTPS_TX: usize = 1 << 13;
    const GUEST_ONLY: usize = 1 << 14;
    const LIMIT_HTTPS_RX: usize = 1 << 15;
    const HTTPS_PEER_MIDDLE: usize = 1 << 16;
    const EXTERNAL_REVIEWER: usize = 1 << 17;
    const OFFLINE: usize = 1 << 20;
    const HTTPS_PEER_HIGH: usize = 1 << 21;
    const ALLOW_MCP_READ: usize = 1 << 22;
    const ALLOW_NATIVE_MODEL_PLAN: usize = 1 << 23;
    const CONFIDENTIAL: usize = 1 << 25;
    const SECRET: usize = 1 << 26;
    const INTERNAL: usize = 1 << 27;

    pub fn publication_reviewer(&self) -> Option<Program> {
        self.required_reviewer
            .or(self.durable.then_some(Program::Echo))
    }

    pub fn registers(&self) -> Option<[usize; 6]> {
        if self.durable && self.egress.protects_output() {
            return None;
        }
        if let [first, Some(second)] = self.allowed_tools
            && (first.is_none() || first == Some(second) || second.0 == 0)
        {
            return None;
        }
        let mut words = self
            .options
            .registers_with_allowed_tool(self.read_limits, self.allowed_tools[0])?;
        words[1] |= match self.required_reviewer {
            None => 0,
            Some(Program::Echo) => Self::REQUIRE_RENAME_REVIEW,
            Some(Program::External) => Self::REQUIRE_RENAME_REVIEW | Self::EXTERNAL_REVIEWER,
            Some(_) => return None,
        };
        match self.rename_limit {
            1 => {}
            MAX_GOAL_RENAMES => words[1] |= Self::ALLOW_TWO_RENAMES,
            _ => return None,
        }
        if self.durable {
            words[1] |= Self::DURABLE;
        }
        if self.allow_https_probe {
            words[1] |= Self::ALLOW_HTTPS_PROBE;
        }
        if self.allow_mcp_init {
            words[1] |= Self::ALLOW_MCP_INIT;
        }
        if self.allow_mcp_list {
            words[1] |= Self::ALLOW_MCP_LIST;
        }
        if self.allow_mcp_call {
            words[1] |= Self::ALLOW_MCP_CALL;
        }
        if self.allow_mcp_read {
            words[1] |= Self::ALLOW_MCP_READ;
        }
        if self.allow_native_model_plan {
            words[1] |= Self::ALLOW_NATIVE_MODEL_PLAN;
        }
        let peer = self.https_peer as usize;
        if peer & 1 != 0 {
            words[1] |= Self::HTTPS_PEER_LOW;
        }
        if peer & 2 != 0 {
            words[1] |= Self::HTTPS_PEER_MIDDLE;
        }
        if peer & 4 != 0 {
            words[1] |= Self::HTTPS_PEER_HIGH;
        }
        if self.https_tx_limit.is_some() {
            words[1] |= Self::LIMIT_HTTPS_TX;
        }
        if self.https_rx_limit.is_some() {
            words[1] |= Self::LIMIT_HTTPS_RX;
        }
        words[1] |= match self.egress {
            EgressPolicy::Scoped => 0,
            EgressPolicy::GuestOnly => Self::GUEST_ONLY,
            EgressPolicy::Offline => Self::OFFLINE,
            EgressPolicy::Confidential => Self::CONFIDENTIAL,
            EgressPolicy::Secret => Self::SECRET,
            EgressPolicy::Internal => Self::INTERNAL,
        };
        Some(words)
    }

    pub fn from_registers(
        mut words: [usize; 6],
        second_tool: Option<ToolId>,
        tx_limit_word: Option<usize>,
        cpu_limit_ms: Option<usize>,
        helper_cpu_limit_ms: Option<usize>,
        rx_limit_word: Option<usize>,
    ) -> Option<Self> {
        let required_reviewer = match (
            words[1] & Self::REQUIRE_RENAME_REVIEW != 0,
            words[1] & Self::EXTERNAL_REVIEWER != 0,
        ) {
            (false, false) => None,
            (true, false) => Some(Program::Echo),
            (true, true) => Some(Program::External),
            (false, true) => return None,
        };
        let durable = words[1] & Self::DURABLE != 0;
        let allow_https_probe = words[1] & Self::ALLOW_HTTPS_PROBE != 0;
        let allow_mcp_init = words[1] & Self::ALLOW_MCP_INIT != 0;
        let allow_mcp_list = words[1] & Self::ALLOW_MCP_LIST != 0;
        let allow_mcp_call = words[1] & Self::ALLOW_MCP_CALL != 0;
        let allow_mcp_read = words[1] & Self::ALLOW_MCP_READ != 0;
        let allow_native_model_plan = words[1] & Self::ALLOW_NATIVE_MODEL_PLAN != 0;
        let egress = match words[1]
            & (Self::GUEST_ONLY
                | Self::OFFLINE
                | Self::CONFIDENTIAL
                | Self::SECRET
                | Self::INTERNAL)
        {
            0 => EgressPolicy::Scoped,
            Self::GUEST_ONLY => EgressPolicy::GuestOnly,
            Self::OFFLINE => EgressPolicy::Offline,
            Self::CONFIDENTIAL => EgressPolicy::Confidential,
            Self::SECRET => EgressPolicy::Secret,
            Self::INTERNAL => EgressPolicy::Internal,
            _ => return None,
        };
        if durable && egress.protects_output() {
            return None;
        }
        let peer_low = u64::from(words[1] & Self::HTTPS_PEER_LOW != 0);
        let peer_middle = u64::from(words[1] & Self::HTTPS_PEER_MIDDLE != 0);
        let peer_high = u64::from(words[1] & Self::HTTPS_PEER_HIGH != 0);
        let https_peer =
            HttpsPeer::from_selector(peer_low | (peer_middle << 1) | (peer_high << 2))?;
        let frame_limit = |flag, word| match (words[1] & flag != 0, word) {
            (true, Some(limit)) => Some(Some(limit)),
            (false, None | Some(0)) => Some(None),
            _ => None,
        };
        let https_tx_limit = frame_limit(Self::LIMIT_HTTPS_TX, tx_limit_word)?;
        let https_rx_limit = frame_limit(Self::LIMIT_HTTPS_RX, rx_limit_word)?;
        let rename_limit = if words[1] & Self::ALLOW_TWO_RENAMES != 0 {
            MAX_GOAL_RENAMES
        } else {
            1
        };
        words[1] &= !(Self::REQUIRE_RENAME_REVIEW
            | Self::EXTERNAL_REVIEWER
            | Self::ALLOW_TWO_RENAMES
            | Self::DURABLE
            | Self::ALLOW_HTTPS_PROBE
            | Self::ALLOW_MCP_INIT
            | Self::ALLOW_MCP_LIST
            | Self::ALLOW_MCP_CALL
            | Self::ALLOW_MCP_READ
            | Self::ALLOW_NATIVE_MODEL_PLAN
            | Self::HTTPS_PEER_LOW
            | Self::HTTPS_PEER_MIDDLE
            | Self::HTTPS_PEER_HIGH
            | Self::LIMIT_HTTPS_TX
            | Self::GUEST_ONLY
            | Self::OFFLINE
            | Self::CONFIDENTIAL
            | Self::SECRET
            | Self::INTERNAL
            | Self::LIMIT_HTTPS_RX);
        let (options, read_limits, allowed_tool) =
            CreateOptions::from_registers_with_allowed_tool(words)?;
        if second_tool.is_some() && (allowed_tool.is_none() || allowed_tool == second_tool) {
            return None;
        }
        Some(Self {
            options,
            read_limits,
            allowed_tools: [allowed_tool, second_tool],
            required_reviewer,
            agent_digest: None,
            rename_limit,
            durable,
            allow_https_probe,
            allow_mcp_init,
            allow_mcp_list,
            allow_mcp_call,
            allow_mcp_read,
            allow_native_model_plan,
            model_token_limit: None,
            https_peer,
            https_tx_limit,
            https_rx_limit,
            cpu_limit_ms,
            helper_cpu_limit_ms,
            writable_page_limit: None,
            helper_writable_page_limit: None,
            egress,
        })
    }
}

const GOAL_CREATE_V1_WORDS: usize = 11;
const GOAL_CREATE_V7_WORDS: usize = GOAL_CREATE_V1_WORDS + 6;
const GOAL_CREATE_V8_WORDS: usize = GOAL_CREATE_V7_WORDS + 1 + MESSAGE_MAX_BYTES.div_ceil(8);
const GOAL_CREATE_V9_WORDS: usize = GOAL_CREATE_V8_WORDS + 1;
const GOAL_CREATE_V10_WORDS: usize = GOAL_CREATE_V9_WORDS + SHA256_BYTES / 8;
const GOAL_CREATE_V11_WORDS: usize = GOAL_CREATE_V10_WORDS + SHA256_BYTES / 8;
const GOAL_CREATE_V12_WORDS: usize = GOAL_CREATE_V11_WORDS + 1;
const GOAL_CREATE_V13_WORDS: usize = GOAL_CREATE_V12_WORDS + 1;
const GOAL_CREATE_V14_WORDS: usize = GOAL_CREATE_V13_WORDS + 1;

/// Maximum request storage. Version 13 adds the writable page ceiling.
pub type EncodedGoalCreate = [[u8; 8]; GOAL_CREATE_V14_WORDS];

/// Request and result marker for the goal creation capability query on call 0.
pub const PROBE_GOAL_CREATE_SUPPORT: usize = 0x434c_5647;

/// Wire layouts and egress policies accepted by a native goal creation decoder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GoalCreateSupport {
    versions: usize,
    egress_policies: usize,
    pub maximum_bytes: usize,
}

impl GoalCreateSupport {
    pub const CURRENT: Self = Self {
        versions: (1 << GoalCreateRequest::LATEST_VERSION) - 1,
        egress_policies: (1 << EgressPolicy::Scoped as usize)
            | (1 << EgressPolicy::GuestOnly as usize)
            | (1 << EgressPolicy::Offline as usize)
            | (1 << EgressPolicy::Confidential as usize)
            | (1 << EgressPolicy::Secret as usize)
            | (1 << EgressPolicy::Internal as usize),
        maximum_bytes: size_of::<EncodedGoalCreate>(),
    };

    pub const fn registers(self) -> [usize; 4] {
        [
            PROBE_GOAL_CREATE_SUPPORT,
            self.versions,
            self.egress_policies,
            self.maximum_bytes,
        ]
    }

    pub fn from_registers(
        [marker, versions, egress_policies, maximum_bytes]: [usize; 4],
    ) -> Option<Self> {
        let word_bytes = size_of::<[u8; 8]>();
        if marker != PROBE_GOAL_CREATE_SUPPORT
            || maximum_bytes < GOAL_CREATE_V1_WORDS * word_bytes
            || !maximum_bytes.is_multiple_of(word_bytes)
        {
            return None;
        }
        Some(Self {
            versions,
            egress_policies,
            maximum_bytes,
        })
    }

    pub fn supports_version(self, version: u32) -> bool {
        (1..=usize::BITS).contains(&version) && self.versions & (1 << (version - 1)) != 0
    }

    pub const fn supports_egress(self, policy: EgressPolicy) -> bool {
        self.egress_policies & (1 << policy as usize) != 0
    }
}

pub struct GoalCreateRequest {
    pub policy: CreatePolicy,
    pub files: FileOptions,
    pub timeout_ms: Option<usize>,
}

impl GoalCreateRequest {
    const LATEST_VERSION: u64 = 14;
    const MAX_DURATION_MS: u64 = u64::MAX / 1_000_000;
    const REPLACEMENT_LIMIT: u64 = 1 << 18;
    const V11_REVIEWER_DIGEST: u64 = 1 << 19;
    const V12_AGENT_DIGEST: u64 = 1 << 24;
    const V13_MODEL_TOKEN_LIMIT: u64 = 1 << 28;

    fn word_count(version: u64) -> Option<usize> {
        Some(match version {
            1..=7 => GOAL_CREATE_V1_WORDS + version as usize - 1,
            8 => GOAL_CREATE_V8_WORDS,
            9 => GOAL_CREATE_V9_WORDS,
            10 => GOAL_CREATE_V10_WORDS,
            11 => GOAL_CREATE_V11_WORDS,
            12 => GOAL_CREATE_V12_WORDS,
            13 => GOAL_CREATE_V13_WORDS,
            Self::LATEST_VERSION => GOAL_CREATE_V14_WORDS,
            _ => return None,
        })
    }

    pub fn encode<'a>(&self, output: &'a mut EncodedGoalCreate) -> Option<&'a [[u8; 8]]> {
        let [first_file, second_file] = self.files.rename.preserve_files;
        if self.files.rename.preserve_files.iter().flatten().count() > self.policy.rename_limit {
            return None;
        }
        let handles = [
            self.files.read_directory,
            self.files.rename.directory,
            first_file,
            second_file,
        ];
        if !(1..=MAX_CHILDREN).contains(&self.policy.options.child_limit)
            || handles.contains(&Some(NO_RAMFS_HANDLE))
            || self.policy.writable_page_limit == Some(0)
            || self.policy.helper_writable_page_limit == Some(0)
            || [
                self.timeout_ms,
                self.policy.cpu_limit_ms,
                self.policy.helper_cpu_limit_ms,
            ]
            .into_iter()
            .flatten()
            .any(|ms| ms == 0 || ms as u64 > Self::MAX_DURATION_MS)
        {
            return None;
        }
        let [read_directory, rename_directory, first_file, second_file] =
            handles.map(|handle| handle.unwrap_or(NO_RAMFS_HANDLE) as u64);
        let [children, mut flags, replies, selector, reads, helper_reads] =
            self.policy.registers()?.map(|word| word as u64);
        let required_text = self.files.rename.required_text.as_ref();
        let replacement_limit = self.files.rename.replacement_limit;
        let reviewer_digest = self.files.rename.reviewer_digest.as_ref();
        let agent_digest = self.policy.agent_digest.as_ref();
        let model_token_limit = self.policy.model_token_limit;
        let writable_page_limit = self.policy.writable_page_limit;
        let helper_writable_page_limit = self.policy.helper_writable_page_limit;
        if reviewer_digest.is_some() && self.policy.required_reviewer != Some(Program::External) {
            return None;
        }
        if model_token_limit.is_some() && !self.policy.allow_native_model_plan {
            return None;
        }
        let version: u64 = if helper_writable_page_limit.is_some() {
            Self::LATEST_VERSION
        } else if writable_page_limit.is_some() {
            13
        } else if model_token_limit.is_some() {
            12
        } else if agent_digest.is_some() {
            11
        } else if reviewer_digest.is_some() {
            10
        } else if replacement_limit.is_some() {
            9
        } else if required_text.is_some() {
            8
        } else {
            7
        };
        if version >= 10 && replacement_limit.is_some() {
            flags |= Self::REPLACEMENT_LIMIT;
        }
        if version >= 11 && reviewer_digest.is_some() {
            flags |= Self::V11_REVIEWER_DIGEST;
        }
        if version >= 12 && agent_digest.is_some() {
            flags |= Self::V12_AGENT_DIGEST;
        }
        if version >= 13 && model_token_limit.is_some() {
            flags |= Self::V13_MODEL_TOKEN_LIMIT;
        }
        output[..GOAL_CREATE_V7_WORDS].copy_from_slice(
            &[
                version,
                children,
                flags,
                replies,
                selector,
                reads,
                helper_reads,
                read_directory,
                rename_directory,
                first_file,
                self.timeout_ms.unwrap_or(0) as u64,
                second_file,
                self.policy.allowed_tools[1].map_or(0, |tool| tool.0),
                self.policy.https_tx_limit.unwrap_or(0) as u64,
                self.policy.cpu_limit_ms.unwrap_or(0) as u64,
                self.policy.helper_cpu_limit_ms.unwrap_or(0) as u64,
                self.policy.https_rx_limit.unwrap_or(0) as u64,
            ]
            .map(u64::to_le_bytes),
        );
        if version >= 8 {
            let text = required_text.map_or(&[][..], RenameText::as_bytes);
            let (length, words) =
                output[GOAL_CREATE_V7_WORDS..GOAL_CREATE_V8_WORDS].split_first_mut()?;
            *length = (text.len() as u64).to_le_bytes();
            let (literal, padding) = words.as_flattened_mut().split_at_mut(text.len());
            literal.copy_from_slice(text);
            padding.fill(0);
        }
        if version >= 9 {
            output[GOAL_CREATE_V8_WORDS] = (replacement_limit.unwrap_or(0) as u64).to_le_bytes();
        }
        if version >= 10 {
            output[GOAL_CREATE_V9_WORDS..GOAL_CREATE_V10_WORDS]
                .as_flattened_mut()
                .copy_from_slice(reviewer_digest.unwrap_or(&[0; SHA256_BYTES]));
        }
        if version >= 11 {
            output[GOAL_CREATE_V10_WORDS..GOAL_CREATE_V11_WORDS]
                .as_flattened_mut()
                .copy_from_slice(agent_digest.unwrap_or(&[0; SHA256_BYTES]));
        }
        if version >= 12 {
            output[GOAL_CREATE_V11_WORDS] = (model_token_limit.unwrap_or(0) as u64).to_le_bytes();
        }
        if version >= 13 {
            output[GOAL_CREATE_V12_WORDS] = (writable_page_limit.unwrap_or(0) as u64).to_le_bytes();
        }
        if let Some(limit) = helper_writable_page_limit {
            output[GOAL_CREATE_V13_WORDS] = (limit as u64).to_le_bytes();
        }
        output.get(..Self::word_count(version)?)
    }

    pub fn decode(encoded: &[[u8; 8]]) -> Option<Self> {
        let (prefix, extra) = encoded.split_first_chunk::<GOAL_CREATE_V1_WORDS>()?;
        let [
            version,
            mut policy @ ..,
            read_directory,
            rename_directory,
            first_file,
            timeout_ms,
        ] = prefix.map(u64::from_le_bytes);
        if encoded.len() != Self::word_count(version)? {
            return None;
        }
        if version < 7 && policy[1] & CreatePolicy::EXTERNAL_REVIEWER as u64 != 0 {
            return None;
        }
        let has_limit = policy[1] & Self::REPLACEMENT_LIMIT != 0;
        let has_reviewer_digest = policy[1] & Self::V11_REVIEWER_DIGEST != 0;
        let has_v12_agent = policy[1] & Self::V12_AGENT_DIGEST != 0;
        let has_v13_model_limit = policy[1] & Self::V13_MODEL_TOKEN_LIMIT != 0;
        if (version < 10 && has_limit)
            || (version < 11 && has_reviewer_digest)
            || (version < 12 && has_v12_agent)
            || (version < 13 && has_v13_model_limit)
        {
            return None;
        }
        policy[1] &= !(Self::REPLACEMENT_LIMIT
            | Self::V11_REVIEWER_DIGEST
            | Self::V12_AGENT_DIGEST
            | Self::V13_MODEL_TOKEN_LIMIT);
        let required_text = if version >= 8 {
            let (length, words) = encoded
                .get(GOAL_CREATE_V7_WORDS..GOAL_CREATE_V8_WORDS)?
                .split_first()?;
            let length = usize::try_from(u64::from_le_bytes(*length)).ok()?;
            let (literal, padding) = words.as_flattened().split_at_checked(length)?;
            if padding.iter().any(|&byte| byte != 0) {
                return None;
            }
            if version >= 9 && literal.is_empty() {
                None
            } else {
                Some(RenameText::new(literal)?)
            }
        } else {
            None
        };
        let replacement_word = encoded
            .get(GOAL_CREATE_V8_WORDS)
            .copied()
            .map(u64::from_le_bytes);
        let replacement_limit = match (version, has_limit, replacement_word) {
            (9, _, Some(limit)) | (10..=14, true, Some(limit)) => {
                Some(usize::try_from(limit).ok()?)
            }
            (10..=14, false, Some(0)) | (1..=8, false, None) => None,
            _ => return None,
        };
        let [
            second_file,
            second_tool,
            tx_limit,
            cpu_limit,
            helper_cpu_limit,
            rx_limit,
        ] = core::array::from_fn(|index| extra.get(index).copied().map(u64::from_le_bytes));
        let cpu_limit_ms = cpu_limit.unwrap_or(0);
        let helper_cpu_limit_ms = helper_cpu_limit.unwrap_or(0);
        if timeout_ms.max(cpu_limit_ms).max(helper_cpu_limit_ms) > Self::MAX_DURATION_MS {
            return None;
        }
        let handle = |word: u64| (word != NO_RAMFS_HANDLE as u64).then_some(word as usize);
        let mut policy = CreatePolicy::from_registers(
            policy.map(|word| word as usize),
            second_tool.filter(|&tool| tool != 0).map(ToolId),
            tx_limit.map(|limit| limit as usize),
            (cpu_limit_ms != 0).then_some(usize::try_from(cpu_limit_ms).ok()?),
            (helper_cpu_limit_ms != 0).then_some(usize::try_from(helper_cpu_limit_ms).ok()?),
            rx_limit.map(|limit| limit as usize),
        )?;
        let preserve_files = [handle(first_file), second_file.and_then(handle)];
        if preserve_files.iter().flatten().count() > policy.rename_limit {
            return None;
        }
        let reviewer_bytes = encoded
            .get(GOAL_CREATE_V9_WORDS..GOAL_CREATE_V10_WORDS)
            .map(<[[u8; 8]]>::as_flattened);
        let reviewer_digest = match (reviewer_bytes, version == 10 || has_reviewer_digest) {
            (Some(bytes), true) if policy.required_reviewer == Some(Program::External) => {
                Some(bytes.try_into().ok()?)
            }
            (_, true) => return None,
            (Some(bytes), false) if bytes.iter().any(|&byte| byte != 0) => return None,
            (_, false) => None,
        };
        if version >= 11 {
            let bytes = encoded[GOAL_CREATE_V10_WORDS..GOAL_CREATE_V11_WORDS].as_flattened();
            if version == 11 || has_v12_agent {
                policy.agent_digest = Some(bytes.try_into().ok()?);
            } else if bytes.iter().any(|&byte| byte != 0) {
                return None;
            }
        }
        if version >= 12 {
            let limit = u64::from_le_bytes(encoded[GOAL_CREATE_V11_WORDS]);
            if version == 12 || has_v13_model_limit {
                if !policy.allow_native_model_plan {
                    return None;
                }
                policy.model_token_limit = Some(usize::try_from(limit).ok()?);
            } else if limit != 0 {
                return None;
            }
        }
        if version >= 13 {
            let limit = usize::try_from(u64::from_le_bytes(encoded[GOAL_CREATE_V12_WORDS])).ok()?;
            if version == 13 && limit == 0 {
                return None;
            }
            policy.writable_page_limit = (limit != 0).then_some(limit);
        }
        if version >= 14 {
            let limit = usize::try_from(u64::from_le_bytes(encoded[GOAL_CREATE_V13_WORDS])).ok()?;
            policy.helper_writable_page_limit = Some((limit != 0).then_some(limit)?);
        }
        Some(Self {
            policy,
            files: FileOptions {
                read_directory: handle(read_directory),
                rename: RenameOptions {
                    directory: handle(rename_directory),
                    preserve_files,
                    required_text,
                    replacement_limit,
                    reviewer_digest,
                },
            },
            timeout_ms: (timeout_ms != 0).then_some(timeout_ms as usize),
        })
    }
}

#[cfg(test)]
mod goal_create_tests {
    use super::*;

    #[test]
    fn writable_page_layout_preserves_an_optional_model_ceiling() {
        let policy =
            CreatePolicy::from_registers([1, 0, 0, 0, 0, 0], None, None, None, None, None).unwrap();
        let mut request = GoalCreateRequest {
            policy,
            files: FileOptions::default(),
            timeout_ms: None,
        };
        let mut output = [[0; 8]; GOAL_CREATE_V14_WORDS];
        assert_eq!(
            request.encode(&mut output).unwrap().len(),
            GOAL_CREATE_V7_WORDS
        );
        request.policy.allow_native_model_plan = true;
        request.policy.model_token_limit = Some(0);
        let old = request.encode(&mut output).unwrap();
        assert_eq!(old.len(), GOAL_CREATE_V12_WORDS);
        assert_eq!(
            GoalCreateRequest::decode(old)
                .unwrap()
                .policy
                .model_token_limit,
            Some(0)
        );

        request.policy.writable_page_limit = Some(23);
        for tokens in [None, Some(0), Some(1024)] {
            request.policy.model_token_limit = tokens;
            let encoded = request.encode(&mut output).unwrap();
            assert_eq!(encoded.len(), GOAL_CREATE_V13_WORDS);
            let decoded = GoalCreateRequest::decode(encoded).unwrap();
            assert_eq!(decoded.policy.model_token_limit, tokens);
            assert_eq!(decoded.policy.writable_page_limit, Some(23));
        }
        output[GOAL_CREATE_V12_WORDS] = [0; 8];
        assert!(GoalCreateRequest::decode(&output[..GOAL_CREATE_V13_WORDS]).is_none());

        request.policy.allow_native_model_plan = false;
        request.policy.model_token_limit = None;
        request.policy.egress = EgressPolicy::Confidential;
        for limit in [None, Some(23)] {
            request.policy.writable_page_limit = limit;
            let encoded = request.encode(&mut output).unwrap();
            let decoded = GoalCreateRequest::decode(encoded).unwrap();
            assert!(decoded.policy.egress == EgressPolicy::Confidential);
            assert_eq!(decoded.policy.writable_page_limit, limit);
            assert_eq!(decoded.policy.model_token_limit, None);
        }
    }

    #[test]
    fn helper_page_ceiling_keeps_the_older_budget_fields() {
        let mut output = [[0; 8]; GOAL_CREATE_V14_WORDS];
        let policy =
            CreatePolicy::from_registers([1, 0, 0, 0, 0, 0], None, None, None, None, None).unwrap();
        let mut request = GoalCreateRequest {
            policy,
            files: FileOptions::default(),
            timeout_ms: None,
        };
        request.policy.allow_native_model_plan = true;
        request.policy.model_token_limit = Some(0);
        request.policy.helper_writable_page_limit = Some(12);
        request.files.rename.replacement_limit = Some(0);
        for limit in [None, Some(40)] {
            request.policy.writable_page_limit = limit;
            let encoded = request.encode(&mut output).unwrap();
            assert_eq!(encoded.len(), GOAL_CREATE_V14_WORDS);
            let decoded = GoalCreateRequest::decode(encoded).unwrap();
            assert_eq!(decoded.policy.writable_page_limit, limit);
            assert_eq!(decoded.policy.helper_writable_page_limit, Some(12));
            assert_eq!(decoded.policy.model_token_limit, Some(0));
            assert_eq!(decoded.files.rename.replacement_limit, Some(0));
        }
        output[GOAL_CREATE_V13_WORDS] = [0; 8];
        assert!(GoalCreateRequest::decode(&output).is_none());
        request.policy.helper_writable_page_limit = Some(0);
        assert!(request.encode(&mut output).is_none());
    }
}

/// Which helpers may receive a read-only copy of a goal agent's file handle.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum FileRecipient {
    Any,
    Program(Program),
}

const READY: usize = 0;
const RUNNING: usize = 1;
const COMPLETED: usize = 2;
const FAILED_EXIT: usize = 3;
const FAILED_FAULT: usize = 4;
const CANCELLED: usize = 5;
// Agent status uses 6 for suspended agents.
const FAILED_EXIT_PROTECTED: usize = 7;
const FAILED_FAULT_PROTECTED: usize = 8;

/// Detail word for a cancelled goal. Zero covers member-only cancellation and older reports.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum GoalCancelReason {
    Unspecified = 0,
    Requested = 1,
    Deadline = 2,
    CpuBudget = 3,
}

impl GoalCancelReason {
    const fn from_register(value: usize) -> Option<Self> {
        Some(match value {
            0 => Self::Unspecified,
            1 => Self::Requested,
            2 => Self::Deadline,
            3 => Self::CpuBudget,
            _ => return None,
        })
    }
}

/// A non-consuming goal snapshot. The child handle identifies the member reporting the state.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum GoalStatus {
    Ready,
    Running {
        child: usize,
    },
    Completed {
        child: usize,
    },
    /// A nonzero exit status or fault. `None` means the numeric detail is protected.
    Failed {
        child: usize,
        kind: CompletionKind,
        value: Option<usize>,
    },
    Cancelled {
        child: Option<usize>,
        reason: GoalCancelReason,
    },
}

impl GoalStatus {
    /// The RV64 status result in a0 (state), a1 (child) and a2 (exit, fault or cancel detail).
    pub const fn registers(self) -> (usize, usize, usize) {
        match self {
            Self::Ready => (READY, NO_CHILD_HANDLE, 0),
            Self::Running { child } => (RUNNING, child, 0),
            Self::Completed { child } => (COMPLETED, child, 0),
            Self::Failed {
                child,
                kind: CompletionKind::Exited,
                value,
            } => match value {
                Some(value) => (FAILED_EXIT, child, value),
                None => (FAILED_EXIT_PROTECTED, child, 0),
            },
            Self::Failed {
                child,
                kind: CompletionKind::Faulted,
                value,
            } => match value {
                Some(value) => (FAILED_FAULT, child, value),
                None => (FAILED_FAULT_PROTECTED, child, 0),
            },
            Self::Cancelled { child, reason } => {
                let child = match child {
                    Some(child) => child,
                    None => NO_CHILD_HANDLE,
                };
                (CANCELLED, child, reason as usize)
            }
            Self::Failed {
                child,
                kind: CompletionKind::Cancelled,
                ..
            } => (CANCELLED, child, 0),
        }
    }

    pub const fn from_registers(tag: usize, child: usize, value: usize) -> Option<Self> {
        Some(match tag {
            READY => Self::Ready,
            RUNNING => Self::Running { child },
            COMPLETED => Self::Completed { child },
            FAILED_EXIT | FAILED_EXIT_PROTECTED => Self::Failed {
                child,
                kind: CompletionKind::Exited,
                value: if tag == FAILED_EXIT {
                    Some(value)
                } else {
                    None
                },
            },
            FAILED_FAULT | FAILED_FAULT_PROTECTED => Self::Failed {
                child,
                kind: CompletionKind::Faulted,
                value: if tag == FAILED_FAULT {
                    Some(value)
                } else {
                    None
                },
            },
            CANCELLED => {
                let Some(reason) = GoalCancelReason::from_register(value) else {
                    return None;
                };
                Self::Cancelled {
                    child: if child == NO_CHILD_HANDLE {
                        None
                    } else {
                        Some(child)
                    },
                    reason,
                }
            }
            _ => return None,
        })
    }
}

/// Selects the event the shell's dedicated monitor waits for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum GoalMonitorKind {
    Finish,
    Publication,
    ReadDenial,
    ReadBudgetDenial,
    GoalReadBudgetDenial,
    HelperReadBudgetDenial,
    ReplyBudgetDenial,
    EgressDenial(Option<EgressOperation>),
    FileStageDenial,
    HttpsDenial(Option<HttpsRequest>),
}

impl GoalMonitorKind {
    const EGRESS_TRIGGER: usize = 7;
    const FILE_STAGE_TRIGGER: usize = 16;
    const HTTPS_DENIAL_TRIGGER: usize = 17;
    // Selector 16 is already assigned, so resource egress follows the HTTPS range.
    const MCP_READ_EGRESS_TRIGGER: usize = 23;
    const MODEL_PLAN_HTTPS_TRIGGER: usize = 24;
    const MODEL_PLAN_EGRESS_TRIGGER: usize = 25;
    const CHECKPOINT_SAVE_EGRESS_TRIGGER: usize = 26;

    pub const fn register(self) -> usize {
        match self {
            Self::Finish => 0,
            Self::Publication => 1,
            Self::ReadDenial => 2,
            Self::ReadBudgetDenial => 3,
            Self::GoalReadBudgetDenial => 4,
            Self::HelperReadBudgetDenial => 5,
            Self::ReplyBudgetDenial => 6,
            Self::EgressDenial(None) => Self::EGRESS_TRIGGER,
            Self::EgressDenial(Some(EgressOperation::McpRead)) => Self::MCP_READ_EGRESS_TRIGGER,
            Self::EgressDenial(Some(EgressOperation::NativeModelPlan)) => {
                Self::MODEL_PLAN_EGRESS_TRIGGER
            }
            Self::EgressDenial(Some(EgressOperation::CheckpointSave)) => {
                Self::CHECKPOINT_SAVE_EGRESS_TRIGGER
            }
            Self::EgressDenial(Some(operation)) => Self::EGRESS_TRIGGER + operation as usize,
            Self::FileStageDenial => Self::FILE_STAGE_TRIGGER,
            Self::HttpsDenial(None) => Self::HTTPS_DENIAL_TRIGGER,
            Self::HttpsDenial(Some(HttpsRequest::ModelPlan)) => Self::MODEL_PLAN_HTTPS_TRIGGER,
            Self::HttpsDenial(Some(operation)) => {
                Self::HTTPS_DENIAL_TRIGGER + 1 + operation as usize
            }
        }
    }

    pub const fn from_register(value: usize) -> Option<Self> {
        match value {
            0 => Some(Self::Finish),
            1 => Some(Self::Publication),
            2 => Some(Self::ReadDenial),
            3 => Some(Self::ReadBudgetDenial),
            4 => Some(Self::GoalReadBudgetDenial),
            5 => Some(Self::HelperReadBudgetDenial),
            6 => Some(Self::ReplyBudgetDenial),
            Self::EGRESS_TRIGGER => Some(Self::EgressDenial(None)),
            Self::FILE_STAGE_TRIGGER => Some(Self::FileStageDenial),
            Self::HTTPS_DENIAL_TRIGGER => Some(Self::HttpsDenial(None)),
            Self::MCP_READ_EGRESS_TRIGGER => {
                Some(Self::EgressDenial(Some(EgressOperation::McpRead)))
            }
            Self::MODEL_PLAN_HTTPS_TRIGGER => {
                Some(Self::HttpsDenial(Some(HttpsRequest::ModelPlan)))
            }
            Self::MODEL_PLAN_EGRESS_TRIGGER => {
                Some(Self::EgressDenial(Some(EgressOperation::NativeModelPlan)))
            }
            Self::CHECKPOINT_SAVE_EGRESS_TRIGGER => {
                Some(Self::EgressDenial(Some(EgressOperation::CheckpointSave)))
            }
            value if value > Self::HTTPS_DENIAL_TRIGGER => {
                match HttpsRequest::from_raw(value - Self::HTTPS_DENIAL_TRIGGER - 1) {
                    Some(operation) => Some(Self::HttpsDenial(Some(operation))),
                    None => None,
                }
            }
            _ => match EgressOperation::from_code((value - Self::EGRESS_TRIGGER) as u64) {
                Some(operation) => Some(Self::EgressDenial(Some(operation))),
                None => None,
            },
        }
    }

    pub const fn is_denial_watch(self) -> bool {
        self.is_read_denial_watch()
            || matches!(
                self,
                Self::ReplyBudgetDenial
                    | Self::EgressDenial(_)
                    | Self::FileStageDenial
                    | Self::HttpsDenial(_)
            )
    }

    pub const fn is_read_denial_watch(self) -> bool {
        matches!(self, Self::ReadDenial) || self.is_read_budget_watch()
    }

    pub const fn is_read_budget_watch(self) -> bool {
        matches!(
            self,
            Self::ReadBudgetDenial | Self::GoalReadBudgetDenial | Self::HelperReadBudgetDenial
        )
    }

    pub const fn permits_file_revocation(self) -> bool {
        self.is_read_budget_watch() || matches!(self, Self::FileStageDenial | Self::HttpsDenial(_))
    }

    pub const fn matches_denial(self, reason: DenialReason) -> bool {
        matches!(
            (self, reason),
            (Self::ReadDenial, DenialReason::OutsideScope)
                | (Self::ReadBudgetDenial, DenialReason::Budget(_))
                | (
                    Self::GoalReadBudgetDenial,
                    DenialReason::Budget(ReadLimitScope::Goal)
                )
                | (
                    Self::HelperReadBudgetDenial,
                    DenialReason::Budget(ReadLimitScope::Helper)
                )
                | (Self::ReplyBudgetDenial, DenialReason::ReplyBudget)
        )
    }

    pub const fn matches_read_denial(self, reason: DenialReason) -> bool {
        self.is_read_denial_watch() && self.matches_denial(reason)
    }

    pub const fn matches_event(self, event: DenialEvent) -> bool {
        match event.detail {
            DenialDetail::ByteRequest { reason, .. } => self.matches_denial(reason),
            DenialDetail::Egress(record) => match self {
                Self::EgressDenial(None) => true,
                Self::EgressDenial(Some(operation)) => operation as u64 == record.operation as u64,
                _ => false,
            },
            DenialDetail::FileStage { .. } => matches!(self, Self::FileStageDenial),
            DenialDetail::Https(record) => match self {
                Self::HttpsDenial(None) => true,
                Self::HttpsDenial(Some(operation)) => operation as u8 == record.operation as u8,
                _ => false,
            },
        }
    }
}

pub const MAX_DENIAL_THRESHOLD: usize = 16;

/// Call 71 arm options. Bit 0 allows a replacement and the upper bits hold milliseconds.
#[derive(Clone, Copy, Default)]
pub struct GoalMonitorOptions {
    pub restart_once: bool,
    pub timeout_ms: Option<usize>,
}

impl GoalMonitorOptions {
    pub fn register(self) -> Option<usize> {
        let timeout = match self.timeout_ms {
            Some(0) => return None,
            Some(ms) => ms.checked_mul(2)?,
            None => 0,
        };
        Some(timeout | usize::from(self.restart_once))
    }

    pub fn from_register(value: usize) -> Self {
        let timeout_ms = value >> 1;
        Self {
            restart_once: value & 1 != 0,
            timeout_ms: (timeout_ms != 0).then_some(timeout_ms),
        }
    }
}

/// Action delegated to an armed denial watch by the goal owner.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DenialAction {
    Notify = 0,
    RevokeFile = 1,
    PreviewRevokeFile = 2,
}

impl DenialAction {
    pub const fn from_register(value: usize) -> Option<Self> {
        match value {
            0 => Some(Self::Notify),
            1 => Some(Self::RevokeFile),
            2 => Some(Self::PreviewRevokeFile),
            _ => None,
        }
    }
}

pub type EncodedDenialWatchRequest = [u8; 3];

/// Fixed-size rule for one denial alert and its authorized action.
#[derive(Clone, Copy)]
pub struct DenialWatchRequest {
    pub selector: GoalMonitorKind,
    pub threshold: u8,
    pub action: DenialAction,
}

impl DenialWatchRequest {
    pub fn new(selector: GoalMonitorKind, threshold: usize, action: DenialAction) -> Option<Self> {
        if !selector.is_denial_watch()
            || !(1..=MAX_DENIAL_THRESHOLD).contains(&threshold)
            || (action != DenialAction::Notify && !selector.permits_file_revocation())
        {
            return None;
        }
        Some(Self {
            selector,
            threshold: threshold as u8,
            action,
        })
    }

    pub fn encode(self) -> EncodedDenialWatchRequest {
        [
            self.selector.register() as u8,
            self.threshold,
            self.action as u8,
        ]
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let &[selector, threshold, action] = bytes else {
            return None;
        };
        Self::new(
            GoalMonitorKind::from_register(usize::from(selector))?,
            usize::from(threshold),
            DenialAction::from_register(usize::from(action))?,
        )
    }

    pub fn triggered_by(self, event: DenialEvent, denials: u32) -> bool {
        self.selector.matches_event(event) && denials >= u32::from(self.threshold)
    }
}

/// Call 71 operations for a denial watch.
pub const DISARM_DENIAL_WATCH: usize = 1;
pub const TAKE_DENIAL_WATCH_SUPPRESSED: usize = 2;
pub const WAIT_DENIAL_WATCH_UPDATE: usize = 3;

/// Call 71 operation 2 results. The preview fields are zero for other watch actions.
pub struct DenialOutcome {
    pub suppressed: usize,
    pub would_revoke_descriptors: usize,
    pub would_discard_rename: bool,
}

/// Call 71 operation for a replacement finish monitor on a terminal goal.
pub const RESTART_FINISH_MONITOR: usize = 4;

/// Call 71 operation for the one replacement of a faulted denial watch.
pub const RESTART_DENIAL_WATCH: usize = 5;

/// Call 71 operation for the owner's read-only watch status.
pub const DENIAL_WATCH_STATUS: usize = 6;

/// Call 71 operation for the owner's monitor wake and delivery counters.
pub const DENIAL_WATCH_METRICS: usize = 7;

#[derive(Clone, Copy, Default)]
pub struct DenialWatchMetrics {
    pub wakeups: u8,
    pub samples: u8,
}

impl DenialWatchMetrics {
    pub fn from_registers(wakeups: usize, samples: usize) -> Option<Self> {
        (samples <= wakeups && wakeups <= 2).then_some(Self {
            wakeups: wakeups as u8,
            samples: samples as u8,
        })
    }
}

#[derive(Clone, Copy)]
#[repr(usize)]
pub enum DenialWatchPhase {
    Armed = 0,
    RetryPending = 1,
    AlertQueued = 2,
    Expired = 3,
}

/// Snapshot of a denial watch for its owner.
pub struct DenialWatchStatus {
    pub goal: usize,
    pub denials: u32,
    pub rule: DenialWatchRequest,
    pub phase: DenialWatchPhase,
}

impl DenialWatchStatus {
    pub fn registers(self) -> (usize, usize, usize, usize) {
        let [selector, threshold, action] = self.rule.encode();
        let rule = u32::from_le_bytes([selector, threshold, action, 0]);
        (
            self.goal,
            self.denials as usize,
            rule as usize,
            self.phase as usize,
        )
    }

    pub fn from_registers(goal: usize, denials: usize, rule: usize, phase: usize) -> Option<Self> {
        let [selector, threshold, action, 0] = u32::try_from(rule).ok()?.to_le_bytes() else {
            return None;
        };
        let phase = match phase {
            0 => DenialWatchPhase::Armed,
            1 => DenialWatchPhase::RetryPending,
            2 => DenialWatchPhase::AlertQueued,
            3 => DenialWatchPhase::Expired,
            _ => return None,
        };
        Some(Self {
            goal,
            denials: denials.try_into().ok()?,
            rule: DenialWatchRequest::decode(&[selector, threshold, action])?,
            phase,
        })
    }
}

pub use {
    DENIAL_WATCH_STATUS as READ_WATCH_STATUS, DISARM_DENIAL_WATCH as DISARM_READ_WATCH,
    DenialAction as ReadDenialAction, DenialOutcome as ReadDenialOutcome,
    DenialWatchPhase as ReadDenialWatchPhase, DenialWatchRequest as ReadDenialWatchRequest,
    DenialWatchStatus as ReadDenialWatchStatus,
    EncodedDenialWatchRequest as EncodedReadDenialWatchRequest,
    MAX_DENIAL_THRESHOLD as MAX_READ_DENIAL_THRESHOLD, RESTART_DENIAL_WATCH as RESTART_READ_WATCH,
    TAKE_DENIAL_WATCH_SUPPRESSED as TAKE_READ_WATCH_SUPPRESSED,
    WAIT_DENIAL_WATCH_UPDATE as WAIT_READ_WATCH_UPDATE,
};

/// Call 35's four status words followed by call 43's four reply-budget words.
pub type EncodedGoalObservation = [[u8; 8]; 8];

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct GoalObservation {
    pub status: GoalStatus,
    pub deadline: GoalDeadline,
    pub budget: ReplyBudget,
}

impl GoalObservation {
    pub fn encode(self) -> EncodedGoalObservation {
        let (state, child, detail) = self.status.registers();
        let (flags, available, reserved, spent) = self.budget.registers();
        [
            state,
            child,
            detail,
            self.deadline.register(),
            flags,
            available,
            reserved,
            spent,
        ]
        .map(|word| (word as u64).to_le_bytes())
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (words, []) = bytes.as_chunks::<8>() else {
            return None;
        };
        let words: &EncodedGoalObservation = words.try_into().ok()?;
        let [
            state,
            child,
            detail,
            deadline,
            flags,
            available,
            reserved,
            spent,
        ] = words.map(|word| u64::from_le_bytes(word) as usize);
        Some(Self {
            status: GoalStatus::from_registers(state, child, detail)?,
            deadline: GoalDeadline::from_register(deadline),
            budget: ReplyBudget::from_registers(flags, available, reserved, spent)?,
        })
    }
}

#[repr(usize)]
pub enum CloseResult {
    Closed = 0,
    Busy = 1,
}

#[repr(usize)]
pub enum CancelResult {
    Cancelled = 0,
    AlreadyFinished = 1,
}

/// Call 37 returns this in a2 when goal or checkpoint cancellation fails.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum CheckpointCancelError {
    Unavailable = 0,
    GoalOpen = 1,
    WritesUnavailable = 2,
    Unconfirmed = 3,
}

impl CheckpointCancelError {
    pub const fn from_raw(value: usize) -> Self {
        match value {
            1 => Self::GoalOpen,
            2 => Self::WritesUnavailable,
            3 => Self::Unconfirmed,
            _ => Self::Unavailable,
        }
    }
}

/// Execution can already be finished while a private change awaits publication.
pub struct CancelOutcome {
    pub execution: CancelResult,
    pub rename_discarded: bool,
    pub replacement_discarded: bool,
    pub creation_discarded: bool,
    pub deletion_discarded: bool,
}

impl CancelOutcome {
    pub const fn from_registers(execution: usize, rename_discarded: usize) -> Option<Self> {
        let execution = match execution {
            0 => CancelResult::Cancelled,
            1 => CancelResult::AlreadyFinished,
            _ => return None,
        };
        let rename_discarded = match rename_discarded {
            0 => false,
            1 => true,
            _ => return None,
        };
        Some(Self {
            execution,
            rename_discarded,
            replacement_discarded: false,
            creation_discarded: false,
            deletion_discarded: false,
        })
    }
}
