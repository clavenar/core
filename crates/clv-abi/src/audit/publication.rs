use core::num::NonZeroUsize;

use super::{decode_caller, encode_caller};
use crate::agent::SHA256_BYTES;
use crate::budget::ReplyBudget;
use crate::goal::{
    CommitResult, FILE_REPLACEMENT_MAX_BYTES, MAX_GOAL_RENAMES, RENAME_DIFF_MAX_BYTES,
};
use crate::{LaunchParent, PATH_MAX_BYTES};

/// Decision, base and observed revisions, source and basename lengths, then the frozen diff.
pub type EncodedPublicationRecord = [[u8; 8]; 5 + RENAME_DIFF_MAX_BYTES.div_ceil(8)];
/// A publication record followed by the shell or original agent launch that staged it.
pub type EncodedPublicationRecordWithStager =
    [[u8; 8]; size_of::<EncodedPublicationRecord>() / 8 + 1];
/// A row with the original stager followed by the digest of the complete batch.
pub type EncodedPublicationRecordWithDigest =
    [[u8; 8]; (size_of::<EncodedPublicationRecordWithStager>() + SHA256_BYTES) / 8];

/// Set this bit with the call 73 view selector to request the extended row.
pub const PUBLICATION_AUDIT_WITH_STAGER: usize = 1 << 2;
/// Requests the original stager and batch digest in call 73's view selector.
pub const PUBLICATION_AUDIT_WITH_DIGEST: usize = 1 << 3;

/// Selects the `goal_publication_decisions_with_reviewer` history in `a4`.
#[derive(Clone, Copy)]
#[repr(usize)]
pub enum PublicationAuditView {
    Decisions = 0,
    WithExpiry = 1,
    Explicit = 2,
    WithCancellation = 3,
}

impl PublicationAuditView {
    pub const fn from_register(value: usize) -> Option<Self> {
        Some(match value {
            0 => Self::Decisions,
            1 => Self::WithExpiry,
            2 => Self::Explicit,
            3 => Self::WithCancellation,
            _ => return None,
        })
    }
}

/// The reviewer responsible for a publication decision.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PublicationReviewer {
    Owner,
    Supervisor(NonZeroUsize),
}

impl PublicationReviewer {
    /// The publication audit reports zero for rows without a review. The all-ones value denotes
    /// the owner and is reserved from launch handles by the kernel's handle allocator.
    pub const fn register(self) -> usize {
        match self {
            Self::Owner => usize::MAX,
            Self::Supervisor(launch) => launch.get(),
        }
    }

    pub fn from_register(value: usize) -> Option<Self> {
        if value == usize::MAX {
            return Some(Self::Owner);
        }
        Some(Self::Supervisor(NonZeroUsize::new(value)?))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PublicationOutcome {
    Commit(CommitResult),
    Unavailable,
    Discarded,
    DiscardedByCancel,
    DiscardedByRevoke,
    DiscardedByExpiry,
    ReviewerRejected,
}

impl PublicationOutcome {
    fn code(self) -> u64 {
        match self {
            Self::Commit(result) => result as u64,
            Self::Unavailable => 4,
            Self::Discarded => 5,
            Self::DiscardedByCancel => 6,
            Self::DiscardedByRevoke => 7,
            Self::DiscardedByExpiry => 8,
            Self::ReviewerRejected => 12,
        }
    }

    fn from_code(code: u64) -> Option<Self> {
        Some(match code {
            4 => Self::Unavailable,
            5 => Self::Discarded,
            6 => Self::DiscardedByCancel,
            7 => Self::DiscardedByRevoke,
            8 => Self::DiscardedByExpiry,
            12 => Self::ReviewerRejected,
            _ => Self::Commit(CommitResult::from_register(code.try_into().ok()?)?),
        })
    }
}

pub type EncodedPublicationObservation = [[u8; 8]; 8];

/// Snapshot taken when a whole file transaction is published or discarded.
#[derive(Clone, Copy)]
pub struct PublicationObservation {
    pub goal: usize,
    pub outcome: PublicationOutcome,
    pub reviewer: Option<PublicationReviewer>,
    pub renames: usize,
    pub replacements: usize,
    pub creations: usize,
    pub deletions: usize,
    pub budget: ReplyBudget,
}

impl PublicationObservation {
    pub fn encode(self) -> EncodedPublicationObservation {
        let (flags, available, reserved, spent) = self.budget.registers();
        [
            self.goal as u64,
            self.outcome.code(),
            self.reviewer.map_or(0, PublicationReviewer::register) as u64,
            self.renames as u64
                | (self.replacements as u64) << 32
                | (self.creations as u64) << 48
                | (self.deletions as u64) << 56,
            flags as u64,
            available as u64,
            reserved as u64,
            spent as u64,
        ]
        .map(u64::to_le_bytes)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (words, []) = bytes.as_chunks::<8>() else {
            return None;
        };
        let words: &EncodedPublicationObservation = words.try_into().ok()?;
        let [
            goal,
            outcome,
            reviewer,
            counts,
            flags,
            available,
            reserved,
            spent,
        ] = words.map(u64::from_le_bytes);
        let outcome = PublicationOutcome::from_code(outcome)?;
        let renames = u64::from(counts as u32);
        let replacements = (counts >> 32) & u64::from(u16::MAX);
        let creations = (counts >> 48) & u64::from(u8::MAX);
        let deletions = counts >> 56;
        if goal == 0
            || !(1..=MAX_GOAL_RENAMES as u64)
                .contains(&(renames + replacements + creations + deletions))
            || !matches!(
                outcome,
                PublicationOutcome::Commit(CommitResult::Committed)
                    | PublicationOutcome::Discarded
                    | PublicationOutcome::DiscardedByCancel
                    | PublicationOutcome::DiscardedByRevoke
                    | PublicationOutcome::DiscardedByExpiry
            )
        {
            return None;
        }
        Some(Self {
            goal: goal as usize,
            outcome,
            reviewer: PublicationReviewer::from_register(reviewer as usize),
            renames: renames as usize,
            replacements: replacements as usize,
            creations: creations as usize,
            deletions: deletions as usize,
            budget: ReplyBudget::from_registers(
                flags as usize,
                available as usize,
                reserved as usize,
                spent as usize,
            )?,
        })
    }
}

pub enum PublishedFileChange<'a> {
    Rename(&'a [u8]),
    Replace { length: usize },
    Create { length: usize },
    Delete,
}

const REPLACEMENT_FLAG: u64 = 1 << 63;
const CREATION_FLAG: u64 = 1 << 62;
const DELETION_FLAG: u64 = REPLACEMENT_FLAG | CREATION_FLAG;

pub struct PublicationRecord<'a> {
    pub outcome: PublicationOutcome,
    pub base_revision: u64,
    /// RamFS revision immediately after the decision, including the new version on success.
    pub revision: u64,
    pub source: &'a [u8],
    pub change: PublishedFileChange<'a>,
}

impl<'a> PublicationRecord<'a> {
    pub fn encode_with_stager(
        &self,
        stager: LaunchParent,
    ) -> Option<EncodedPublicationRecordWithStager> {
        let mut output: EncodedPublicationRecordWithStager = [[0; 8]; _];
        let [record @ .., caller] = &mut output;
        *record = self.encode()?;
        *caller = encode_caller(stager);
        Some(output)
    }

    pub fn decode_with_stager(
        [record @ .., caller]: &'a EncodedPublicationRecordWithStager,
    ) -> Option<(Self, LaunchParent)> {
        Some((Self::decode(record)?, decode_caller(*caller)?))
    }

    pub fn decode_with_digest(
        record: &'a EncodedPublicationRecordWithDigest,
    ) -> Option<(Self, LaunchParent, &'a [u8; SHA256_BYTES])> {
        let (record, digest) = record.split_last_chunk::<{ SHA256_BYTES / 8 }>()?;
        let (entry, stager) = Self::decode_with_stager(record.try_into().ok()?)?;
        Some((entry, stager, digest.as_flattened().try_into().ok()?))
    }

    fn valid(&self) -> bool {
        self.source.starts_with(b"/")
            && match self.change {
                PublishedFileChange::Rename(name) => (1..=PATH_MAX_BYTES).contains(&name.len()),
                PublishedFileChange::Replace { length }
                | PublishedFileChange::Create { length } => length <= FILE_REPLACEMENT_MAX_BYTES,
                PublishedFileChange::Delete => true,
            }
            && self.revision >= self.base_revision
            && (self.outcome != PublicationOutcome::Commit(CommitResult::Committed)
                || self.base_revision.checked_add(1) == Some(self.revision))
    }

    pub fn encode(&self) -> Option<EncodedPublicationRecord> {
        if !self.valid() {
            return None;
        }
        let mut record: EncodedPublicationRecord = [[0; 8]; _];
        let [code, base, revision, source_len, name_len, names @ ..] = &mut record;
        let (source, rest) = names
            .as_flattened_mut()
            .split_at_mut_checked(self.source.len())?;
        let tag = match self.change {
            PublishedFileChange::Rename(name) => {
                rest.get_mut(..name.len())?.copy_from_slice(name);
                name.len() as u64
            }
            PublishedFileChange::Replace { length } => REPLACEMENT_FLAG | length as u64,
            PublishedFileChange::Create { length } => CREATION_FLAG | length as u64,
            PublishedFileChange::Delete => DELETION_FLAG,
        };
        source.copy_from_slice(self.source);
        *code = self.outcome.code().to_le_bytes();
        *base = self.base_revision.to_le_bytes();
        *revision = self.revision.to_le_bytes();
        *source_len = (source.len() as u64).to_le_bytes();
        *name_len = tag.to_le_bytes();
        Some(record)
    }

    pub fn decode(record: &'a EncodedPublicationRecord) -> Option<Self> {
        let [code, base, revision, source_len, name_len, names @ ..] = record;
        let source_len = usize::try_from(u64::from_le_bytes(*source_len)).ok()?;
        let tagged_len = u64::from_le_bytes(*name_len);
        let change_tag = tagged_len & DELETION_FLAG;
        let length = usize::try_from(tagged_len ^ change_tag).ok()?;
        let (source, rest) = names.as_flattened().split_at_checked(source_len)?;
        let change = match change_tag {
            0 => PublishedFileChange::Rename(rest.get(..length)?),
            REPLACEMENT_FLAG => PublishedFileChange::Replace { length },
            CREATION_FLAG => PublishedFileChange::Create { length },
            DELETION_FLAG if length == 0 => PublishedFileChange::Delete,
            _ => return None,
        };
        let row = Self {
            outcome: PublicationOutcome::from_code(u64::from_le_bytes(*code))?,
            base_revision: u64::from_le_bytes(*base),
            revision: u64::from_le_bytes(*revision),
            source,
            change,
        };
        row.valid().then_some(row)
    }
}
