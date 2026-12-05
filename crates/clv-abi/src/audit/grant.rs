/// Selects file grant decisions in a3 of SYS_GOAL_AUDIT.
pub const GOAL_AUDIT_FILE_GRANTS: usize = 5;

pub type EncodedFileGrantDecision = [[u8; 8]; 2];

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum FileGrantAction {
    Read = 0,
    Delegate = 1,
    Rename = 2,
    RenameAndDelegate = 3,
    Replace = 4,
    ProposeReplacement = 5,
    Delete = 6,
    Directory = 7,
    ReadPair = 8,
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum FileGrantDenial {
    GoalNotReady = 1,
    OutsidePolicy = 2,
    NoSlot = 3,
    InvalidSource = 4,
    ProtectedSource = 5,
    InvalidDestination = 6,
    DuplicateSource = 7,
}

/// A shell-issued file grant decision without any source, destination or data.
pub struct FileGrantDecision {
    pub action: FileGrantAction,
    pub outcome: Result<(), FileGrantDenial>,
}

impl FileGrantDecision {
    pub fn encode(self) -> EncodedFileGrantDecision {
        [
            (self.action as u64).to_le_bytes(),
            self.outcome
                .err()
                .map_or(0, |denial| denial as u64)
                .to_le_bytes(),
        ]
    }

    pub fn decode(words: &EncodedFileGrantDecision) -> Option<Self> {
        let [action, outcome] = words.map(u64::from_le_bytes);
        let action = match action {
            0 => FileGrantAction::Read,
            1 => FileGrantAction::Delegate,
            2 => FileGrantAction::Rename,
            3 => FileGrantAction::RenameAndDelegate,
            4 => FileGrantAction::Replace,
            5 => FileGrantAction::ProposeReplacement,
            6 => FileGrantAction::Delete,
            7 => FileGrantAction::Directory,
            8 => FileGrantAction::ReadPair,
            _ => return None,
        };
        let outcome = match outcome {
            0 => Ok(()),
            1 => Err(FileGrantDenial::GoalNotReady),
            2 => Err(FileGrantDenial::OutsidePolicy),
            3 => Err(FileGrantDenial::NoSlot),
            4 => Err(FileGrantDenial::InvalidSource),
            5 => Err(FileGrantDenial::ProtectedSource),
            6 => Err(FileGrantDenial::InvalidDestination),
            7 => Err(FileGrantDenial::DuplicateSource),
            _ => return None,
        };
        Some(Self { action, outcome })
    }
}
