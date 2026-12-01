use super::{decode_caller, encode_caller};
use crate::goal::{FILE_REPLACEMENT_MAX_BYTES, RENAME_DIFF_MAX_BYTES};
use crate::{LaunchParent, PATH_MAX_BYTES};

/// Caller, decision, copied name length, then the zero-padded basename.
pub type EncodedRenameRecord = [[u8; 8]; 3 + PATH_MAX_BYTES.div_ceil(8)];
const NO_NAME: u64 = u64::MAX;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RenameDenial {
    NoRenameGrant = 1,
    InvalidBasename = 2,
    DestinationExists = 3,
    AlreadyStaged = 4,
    InvalidSource = 5,
    GoalInactive = 6,
    InvalidBuffer = 7,
    OutsideRenameScope = 8,
    BaseChanged = 9,
    SourceAlreadyStaged = 10,
    DestinationAlreadyStaged = 11,
    GuestOnly = 12,
    DestinationNotGranted = 13,
    DestinationRequired = 14,
    PlanRequired = 15,
    HostToolRequired = 16,
    NoReplacementGrant = 17,
    ReplacementTooLarge = 18,
    BatchAborted = 19,
    ReplacementBudgetExceeded = 20,
    NoFileSlots = 21,
    NoCreationGrant = 22,
    DeletionReviewRequired = 23,
    DeletionJournalUnsupported = 24,
    NoDeletionGrant = 25,
    NativeToolRequired = 26,
    DefinitionEffectDenied = 27,
}

impl RenameDenial {
    pub(super) fn from_code(code: u64) -> Option<Self> {
        Some(match code {
            1 => Self::NoRenameGrant,
            2 => Self::InvalidBasename,
            3 => Self::DestinationExists,
            4 => Self::AlreadyStaged,
            5 => Self::InvalidSource,
            6 => Self::GoalInactive,
            7 => Self::InvalidBuffer,
            8 => Self::OutsideRenameScope,
            9 => Self::BaseChanged,
            10 => Self::SourceAlreadyStaged,
            11 => Self::DestinationAlreadyStaged,
            12 => Self::GuestOnly,
            13 => Self::DestinationNotGranted,
            14 => Self::DestinationRequired,
            15 => Self::PlanRequired,
            16 => Self::HostToolRequired,
            17 => Self::NoReplacementGrant,
            18 => Self::ReplacementTooLarge,
            19 => Self::BatchAborted,
            20 => Self::ReplacementBudgetExceeded,
            21 => Self::NoFileSlots,
            22 => Self::NoCreationGrant,
            23 => Self::DeletionReviewRequired,
            24 => Self::DeletionJournalUnsupported,
            25 => Self::NoDeletionGrant,
            26 => Self::NativeToolRequired,
            27 => Self::DefinitionEffectDenied,
            _ => return None,
        })
    }
}

/// Selects replacement staging decisions in call 65.
pub const GOAL_AUDIT_REPLACEMENTS: usize = 1;
/// Selects all rejected file staging calls in call 65.
pub const GOAL_AUDIT_FILE_STAGE_DENIALS: usize = 2;
/// Selects deletion staging decisions in call 65.
pub const GOAL_AUDIT_DELETIONS: usize = 3;

/// Caller, decision, base revision, path length and the zero-padded absolute source path.
pub type EncodedDeletionRecord = [[u8; 8]; 4 + RENAME_DIFF_MAX_BYTES.div_ceil(8)];

pub struct StagedDeletion<'a> {
    pub base_revision: u64,
    pub source: &'a [u8],
}

pub struct DeletionRecord<'a> {
    pub caller: LaunchParent,
    pub outcome: Result<StagedDeletion<'a>, RenameDenial>,
}

impl<'a> DeletionRecord<'a> {
    pub fn encode(self) -> Option<EncodedDeletionRecord> {
        let mut bytes: EncodedDeletionRecord = [[0; 8]; _];
        let [caller, code, base, length, path @ ..] = &mut bytes;
        *caller = encode_caller(self.caller);
        match self.outcome {
            Ok(StagedDeletion {
                base_revision,
                source,
            }) => {
                if !source.starts_with(b"/") {
                    return None;
                }
                path.as_flattened_mut()
                    .get_mut(..source.len())?
                    .copy_from_slice(source);
                *base = base_revision.to_le_bytes();
                *length = (source.len() as u64).to_le_bytes();
            }
            Err(reason) => *code = (reason as u64).to_le_bytes(),
        }
        Some(bytes)
    }

    pub fn decode(
        [caller, code, base, length, path @ ..]: &'a EncodedDeletionRecord,
    ) -> Option<Self> {
        let base_revision = u64::from_le_bytes(*base);
        let length = usize::try_from(u64::from_le_bytes(*length)).ok()?;
        let outcome = match u64::from_le_bytes(*code) {
            0 => {
                let source = path.as_flattened().get(..length)?;
                if !source.starts_with(b"/") {
                    return None;
                }
                Ok(StagedDeletion {
                    base_revision,
                    source,
                })
            }
            code if length == 0 && base_revision == 0 => Err(RenameDenial::from_code(code)?),
            _ => return None,
        };
        Some(Self {
            caller: decode_caller(*caller)?,
            outcome,
        })
    }
}

/// Caller, decision and byte count. This record never holds replacement contents.
pub type EncodedReplacementRecord = [[u8; 8]; 3];

pub struct ReplacementRecord {
    pub caller: LaunchParent,
    pub bytes: Option<usize>,
    pub outcome: Result<(), RenameDenial>,
}

impl ReplacementRecord {
    pub fn encode(self) -> EncodedReplacementRecord {
        [
            encode_caller(self.caller),
            self.outcome
                .err()
                .map_or(0, |reason| reason as u64)
                .to_le_bytes(),
            self.bytes
                .map_or(u64::MAX, |bytes| bytes as u64)
                .to_le_bytes(),
        ]
    }

    pub fn decode([caller, code, bytes]: &EncodedReplacementRecord) -> Option<Self> {
        let outcome = match u64::from_le_bytes(*code) {
            0 => Ok(()),
            code => Err(RenameDenial::from_code(code)?),
        };
        let bytes = match u64::from_le_bytes(*bytes) {
            u64::MAX => None,
            bytes => Some(usize::try_from(bytes).ok()?),
        };
        match outcome {
            Ok(()) if !bytes.is_some_and(|bytes| bytes <= FILE_REPLACEMENT_MAX_BYTES) => {
                return None;
            }
            Err(RenameDenial::GuestOnly) if bytes.is_some() => return None,
            _ => {}
        }
        Some(Self {
            caller: decode_caller(*caller)?,
            bytes,
            outcome,
        })
    }
}

pub struct RenameRecord<'a> {
    pub caller: LaunchParent,
    /// Absent when policy, length or an invalid buffer prevents copying the name.
    pub basename: Option<&'a [u8]>,
    pub outcome: Result<(), RenameDenial>,
}

impl<'a> RenameRecord<'a> {
    pub fn encode(&self) -> EncodedRenameRecord {
        let mut record = EncodedRenameRecord::default();
        let [caller, decision, length, storage @ ..] = &mut record;
        *caller = encode_caller(self.caller);
        let code = self.outcome.err().map_or(0, |reason| reason as u64);
        *decision = code.to_le_bytes();
        let copied = match self.basename {
            Some(name) if name.len() <= PATH_MAX_BYTES => {
                storage.as_flattened_mut()[..name.len()].copy_from_slice(name);
                name.len() as u64
            }
            _ => NO_NAME,
        };
        *length = copied.to_le_bytes();
        record
    }

    pub fn decode(record: &'a EncodedRenameRecord) -> Option<Self> {
        let [caller, code, length, storage @ ..] = record;
        let outcome = match u64::from_le_bytes(*code) {
            0 => Ok(()),
            code => Err(RenameDenial::from_code(code)?),
        };
        let basename = match (outcome, u64::from_le_bytes(*length)) {
            (
                Err(
                    RenameDenial::InvalidBasename
                    | RenameDenial::InvalidBuffer
                    | RenameDenial::GuestOnly
                    | RenameDenial::NoRenameGrant
                    | RenameDenial::DestinationRequired,
                ),
                NO_NAME,
            ) => None,
            (
                Err(
                    RenameDenial::InvalidBuffer
                    | RenameDenial::GuestOnly
                    | RenameDenial::DestinationRequired,
                ),
                _,
            )
            | (Ok(()), 0) => {
                return None;
            }
            (_, len) if len <= PATH_MAX_BYTES as u64 => {
                Some(&storage.as_flattened()[..len as usize])
            }
            _ => return None,
        };
        Some(Self {
            caller: decode_caller(*caller)?,
            basename,
            outcome,
        })
    }
}
