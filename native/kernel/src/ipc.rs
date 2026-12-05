pub(crate) mod pipe;

use clv_abi::agent::{
    DELEGATION_HEADER_BYTES, DELEGATION_REQUEST_MAX_BYTES, EncodedResumeReceipt,
    LAUNCH_REQUEST_MAX_BYTES, RENAME_PAIR_MAX_BYTES,
};
use clv_abi::audit::{EncodedDenialAlert, EncodedPublicationObservation};
use clv_abi::goal::{
    EncodedDenialWatchRequest, EncodedGoalObservation, EncodedRenameReviewReceipt,
};
use clv_abi::model::PLAN_BYTES;
use clv_abi::wasm::{
    EvaluationReply, MAX_METERED_BYTES, MAX_REQUEST_BYTES, MIN_METERED_BYTES, MIN_REQUEST_BYTES,
};
use clv_abi::{
    FILE_REPLY_ERROR, FILE_REPLY_OK, MESSAGE_MAX_BYTES, PATH_MAX_BYTES, ReplyKind, RequestKind,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum MessageKind {
    Request(RequestKind),
    Reply(ReplyKind),
}

impl MessageKind {
    pub(crate) fn tag(self) -> usize {
        match self {
            Self::Request(kind) => kind as usize,
            Self::Reply(kind) => kind as usize,
        }
    }

    fn accepts_length(self, length: usize) -> bool {
        match self {
            Self::Request(
                RequestKind::Echo
                | RequestKind::ReadFile
                | RequestKind::Wasm
                | RequestKind::WasmFile,
            )
            | Self::Reply(ReplyKind::Echo) => (1..=MESSAGE_MAX_BYTES).contains(&length),
            Self::Request(
                RequestKind::Argument
                | RequestKind::FileToolStdio
                | RequestKind::FileToolMcp
                | RequestKind::ProposeReplacement,
            )
            | Self::Reply(ReplyKind::FileData | ReplyKind::Matches) => length <= MESSAGE_MAX_BYTES,
            Self::Request(RequestKind::DelegateWithFile) => {
                (DELEGATION_HEADER_BYTES..=DELEGATION_REQUEST_MAX_BYTES).contains(&length)
            }
            Self::Request(RequestKind::PlanIntent | RequestKind::StageGrantedFilePair) => {
                length == 1
            }
            Self::Request(RequestKind::PlanDefinition) => length == 2,
            Self::Request(RequestKind::WasmWithArgs | RequestKind::WasmFileWithArgs) => {
                (MIN_REQUEST_BYTES..=MAX_REQUEST_BYTES).contains(&length)
            }
            Self::Request(RequestKind::WasmMetered | RequestKind::WasmFileMetered) => {
                (MIN_METERED_BYTES..=MAX_METERED_BYTES).contains(&length)
            }
            Self::Request(RequestKind::StageRename) => length <= PATH_MAX_BYTES,
            Self::Request(RequestKind::StageRenamePair) => {
                (3..=RENAME_PAIR_MAX_BYTES).contains(&length)
            }
            Self::Request(
                RequestKind::ObserveGoal
                | RequestKind::ObservePublication
                | RequestKind::ResumeAgent
                | RequestKind::ReviewRename
                | RequestKind::StageReplacement
                | RequestKind::StageCreation
                | RequestKind::StageDeletion
                | RequestKind::HttpsProbe
                | RequestKind::McpInit
                | RequestKind::McpList
                | RequestKind::McpCall
                | RequestKind::McpRead
                | RequestKind::NativeModelPlan,
            ) => length == 0,
            Self::Request(RequestKind::WatchDenials) => {
                length == size_of::<EncodedDenialWatchRequest>()
            }
            Self::Reply(ReplyKind::DenialAlert) => length == size_of::<EncodedDenialAlert>(),
            Self::Reply(ReplyKind::GoalObservation) => {
                length == size_of::<EncodedGoalObservation>()
            }
            Self::Reply(ReplyKind::AgentResumed) => length == size_of::<EncodedResumeReceipt>(),
            Self::Reply(ReplyKind::PublicationObserved) => {
                length == size_of::<EncodedPublicationObservation>()
            }
            Self::Reply(ReplyKind::RenameReviewed) => {
                length == size_of::<EncodedRenameReviewReceipt>()
            }
            Self::Reply(ReplyKind::NativeModelPlan) => length == PLAN_BYTES,
            Self::Reply(
                kind @ (ReplyKind::WasmValue
                | ReplyKind::WasmOutput
                | ReplyKind::WasiExited
                | ReplyKind::WasiImportDigest
                | ReplyKind::WasmRejected
                | ReplyKind::WasmTrapped
                | ReplyKind::WasmFuelExhausted
                | ReplyKind::WasmDigestMismatch
                | ReplyKind::WasmInputFailed),
            ) => EvaluationReply::new(kind, length, false).is_some(),
            Self::Reply(
                ReplyKind::HostPlanFailed
                | ReplyKind::HostToolFailed
                | ReplyKind::HttpsFailed
                | ReplyKind::McpInitFailed
                | ReplyKind::McpListFailed
                | ReplyKind::McpCallFailed
                | ReplyKind::McpReadFailed
                | ReplyKind::NativeModelPlanFailed,
            ) => length == 1,
            Self::Reply(
                ReplyKind::Denied
                | ReplyKind::ReadFailed
                | ReplyKind::ResultTooLarge
                | ReplyKind::DelegationFailed,
            ) => length == 0,
        }
    }

    fn legacy_prefix(self) -> &'static [u8] {
        match self {
            Self::Reply(ReplyKind::FileData) => &[FILE_REPLY_OK],
            Self::Reply(ReplyKind::Denied | ReplyKind::ReadFailed) => &[FILE_REPLY_ERROR],
            _ => &[],
        }
    }
}

pub(crate) struct Message {
    pub(crate) kind: MessageKind,
    pub(crate) sender: usize,
    // Also accommodates the legacy status prefix on a full-sized file reply.
    bytes: [u8; LAUNCH_REQUEST_MAX_BYTES],
    wire_length: usize,
}

impl Message {
    pub(crate) fn new(
        sender: usize,
        kind: MessageKind,
        length: usize,
        copy: impl FnOnce(&mut [u8]) -> bool,
    ) -> Option<Self> {
        if !kind.accepts_length(length) {
            return None;
        }
        let prefix = kind.legacy_prefix();
        let mut bytes = [0; LAUNCH_REQUEST_MAX_BYTES];
        let wire_length = prefix.len() + length;
        bytes[..prefix.len()].copy_from_slice(prefix);
        if !copy(&mut bytes[prefix.len()..wire_length]) {
            return None;
        }
        Some(Self {
            kind,
            sender,
            bytes,
            wire_length,
        })
    }

    pub(crate) fn decode_legacy_file_reply(&mut self) {
        match &self.bytes[..self.wire_length] {
            [FILE_REPLY_OK, ..] => self.kind = MessageKind::Reply(ReplyKind::FileData),
            [FILE_REPLY_ERROR] => self.kind = MessageKind::Reply(ReplyKind::ReadFailed),
            _ => {}
        }
    }

    pub(crate) fn bytes(&self, legacy: bool) -> &[u8] {
        if legacy && matches!(self.kind, MessageKind::Reply(_)) {
            &self.bytes[..self.wire_length.min(MESSAGE_MAX_BYTES)]
        } else {
            &self.bytes[self.kind.legacy_prefix().len()..self.wire_length]
        }
    }
}
