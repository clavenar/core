use clv_abi::agent::{NativeCheckpointFailure, NativeCheckpointStatus, SHA256_BYTES};
use clv_abi::net::{HttpsPeer, HttpsRequest, HttpsStatus, valid_mcp_result_text};
use clv_abi::{MESSAGE_MAX_BYTES, ReplyKind};

use super::super::https::peer_fingerprint;
use super::{CheckpointExecutable, EXECUTABLE_BYTES, Goal};

const NATIVE_PENDING: u8 = 9;
const NATIVE_COMPLETED: u8 = 10;
const NATIVE_EXTERNAL_PENDING: u8 = 11;
const NATIVE_EXTERNAL_COMPLETED: u8 = 12;
const NATIVE_CANCELLED: u8 = 13;
const NATIVE_EXTERNAL_CANCELLED: u8 = 14;
const NATIVE_TOOL_FAILED: u8 = 15;
const NATIVE_EXTERNAL_TOOL_FAILED: u8 = 16;
const NATIVE_REPLY_LIMIT: u8 = 17;
const NATIVE_EXTERNAL_REPLY_LIMIT: u8 = 18;
const NATIVE_RPC_ERROR: u8 = 19;
const NATIVE_EXTERNAL_RPC_ERROR: u8 = 20;
const RESOURCE_READ_TAG: u8 = 0x20;
const HEADER_BYTES: usize = 2 + SHA256_BYTES;
const TRAFFIC_BYTES: usize = 2 * size_of::<u64>();
const RECORD_BYTES: usize = HEADER_BYTES + EXECUTABLE_BYTES + TRAFFIC_BYTES + MESSAGE_MAX_BYTES;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::scheduler) struct NativeCheckpoint {
    peer: HttpsPeer,
    fingerprint: [u8; SHA256_BYTES],
    pub(super) operation: HttpsRequest,
    pub(super) executable: Option<CheckpointExecutable>,
}

#[derive(Clone, Copy)]
pub(super) enum NativeOutcome {
    Pending,
    Completed(NativeReceipt),
    Cancelled,
}

#[derive(Clone, Copy)]
pub(in crate::scheduler::goal) struct NativeReceipt {
    status: HttpsStatus,
    bytes: [u8; MESSAGE_MAX_BYTES],
    length: u8,
    traffic: [u64; 2],
}

impl NativeReceipt {
    pub(in crate::scheduler::goal) fn capture(
        status: HttpsStatus,
        text: &[u8],
        tx: usize,
        rx: usize,
    ) -> Option<Self> {
        match status {
            HttpsStatus::Complete if valid_mcp_result_text(text) => {}
            HttpsStatus::McpToolFailed
            | HttpsStatus::McpRpcError
            | HttpsStatus::CheckpointReplyLimit
                if text.is_empty() => {}
            _ => return None,
        }
        let mut bytes = [0; MESSAGE_MAX_BYTES];
        bytes.get_mut(..text.len())?.copy_from_slice(text);
        Some(Self {
            status,
            bytes,
            length: text.len() as u8,
            traffic: [tx as u64, rx as u64],
        })
    }

    fn text(&self) -> &[u8] {
        &self.bytes[..usize::from(self.length)]
    }

    pub(super) fn status(&self) -> HttpsStatus {
        self.status
    }

    pub(super) fn reply(&self, operation: HttpsRequest) -> (ReplyKind, &[u8]) {
        let failed = if operation == HttpsRequest::McpRead {
            ReplyKind::McpReadFailed
        } else {
            ReplyKind::McpCallFailed
        };
        match self.status {
            HttpsStatus::McpToolFailed => (failed, &[HttpsStatus::McpToolFailed as u8]),
            HttpsStatus::CheckpointReplyLimit => {
                (failed, &[HttpsStatus::CheckpointReplyLimit as u8])
            }
            HttpsStatus::McpRpcError => (failed, &[HttpsStatus::McpRpcError as u8]),
            HttpsStatus::Complete => (ReplyKind::Matches, self.text()),
            _ => unreachable!("a saved native receipt has a validated status"),
        }
    }

    fn decode(bytes: &[u8], status: HttpsStatus) -> Option<Self> {
        let (traffic, text) = bytes.split_first_chunk::<TRAFFIC_BYTES>()?;
        let [tx, rx] = traffic.as_chunks::<8>().0 else {
            return None;
        };
        Self::capture(
            status,
            text,
            u64::from_le_bytes(*tx) as usize,
            u64::from_le_bytes(*rx) as usize,
        )
    }
}

impl NativeCheckpoint {
    pub(super) fn prepare(
        goal: &Goal,
        operation: HttpsRequest,
        reply_bytes: Option<usize>,
        executable: Option<CheckpointExecutable>,
    ) -> Option<Self> {
        let reply_limit = goal.options.reply_limit?;
        if goal.options.child_limit != 1
            || goal.https_grants != operation.grant_bit()
            || goal.file_grants.iter().any(Option::is_some)
            || !(1..=reply_limit).contains(&reply_bytes.unwrap_or(reply_limit))
        {
            return None;
        }
        Some(Self {
            peer: goal.https_peer,
            fingerprint: *peer_fingerprint(goal.https_peer)?,
            operation,
            executable,
        })
    }

    pub(super) fn peer_matches(&self) -> bool {
        peer_fingerprint(self.peer) == Some(&self.fingerprint)
    }

    pub(super) fn status(
        &self,
        outcome: &NativeOutcome,
        generation: u64,
    ) -> NativeCheckpointStatus {
        let failure = match outcome {
            NativeOutcome::Completed(receipt) => match receipt.status() {
                HttpsStatus::McpToolFailed => Some(NativeCheckpointFailure::ToolFailed),
                HttpsStatus::McpRpcError => Some(NativeCheckpointFailure::RpcError),
                HttpsStatus::CheckpointReplyLimit => Some(NativeCheckpointFailure::ReplyLimit),
                _ => None,
            },
            _ => None,
        };
        NativeCheckpointStatus {
            peer: self.peer,
            fingerprint: self.fingerprint,
            peer_policy_matches: self.peer_matches(),
            resource_read: self.operation == HttpsRequest::McpRead,
            failure,
            traffic: match outcome {
                NativeOutcome::Completed(receipt) => Some(receipt.traffic),
                _ => None,
            },
            generation,
        }
    }

    pub(super) fn encode(self, outcome: &NativeOutcome) -> ([u8; RECORD_BYTES], usize) {
        let mut bytes = [0; RECORD_BYTES];
        let tags = match outcome {
            NativeOutcome::Pending => [NATIVE_PENDING, NATIVE_EXTERNAL_PENDING],
            NativeOutcome::Completed(receipt) if receipt.status == HttpsStatus::McpToolFailed => {
                [NATIVE_TOOL_FAILED, NATIVE_EXTERNAL_TOOL_FAILED]
            }
            NativeOutcome::Completed(receipt) if receipt.status == HttpsStatus::McpRpcError => {
                [NATIVE_RPC_ERROR, NATIVE_EXTERNAL_RPC_ERROR]
            }
            NativeOutcome::Completed(receipt)
                if receipt.status == HttpsStatus::CheckpointReplyLimit =>
            {
                [NATIVE_REPLY_LIMIT, NATIVE_EXTERNAL_REPLY_LIMIT]
            }
            NativeOutcome::Completed(_) => [NATIVE_COMPLETED, NATIVE_EXTERNAL_COMPLETED],
            NativeOutcome::Cancelled => [NATIVE_CANCELLED, NATIVE_EXTERNAL_CANCELLED],
        };
        let mut tag = tags[usize::from(self.executable.is_some())];
        if self.operation == HttpsRequest::McpRead {
            tag |= RESOURCE_READ_TAG;
        }
        bytes[..2].copy_from_slice(&[tag, self.peer as u8]);
        bytes[2..HEADER_BYTES].copy_from_slice(&self.fingerprint);
        let mut length = HEADER_BYTES;
        if let Some(executable) = self.executable {
            bytes[length..length + EXECUTABLE_BYTES].copy_from_slice(&executable.encode());
            length += EXECUTABLE_BYTES;
        }
        if let NativeOutcome::Completed(receipt) = outcome {
            let (traffic, text) = bytes[length..].split_at_mut(TRAFFIC_BYTES);
            traffic.copy_from_slice(receipt.traffic.map(u64::to_le_bytes).as_flattened());
            text[..receipt.text().len()].copy_from_slice(receipt.text());
            length += TRAFFIC_BYTES + receipt.text().len();
        }
        (bytes, length)
    }

    pub(super) fn decode(bytes: &[u8]) -> Option<(Self, NativeOutcome)> {
        let [tag, peer, fields @ ..] = bytes else {
            return None;
        };
        let (fingerprint, rest) = fields.split_first_chunk::<SHA256_BYTES>()?;
        let operation = if *tag & RESOURCE_READ_TAG == 0 {
            HttpsRequest::McpCall
        } else {
            HttpsRequest::McpRead
        };
        let tag = *tag & !RESOURCE_READ_TAG;
        let (executable, rest) = if matches!(
            tag,
            NATIVE_EXTERNAL_PENDING
                | NATIVE_EXTERNAL_COMPLETED
                | NATIVE_EXTERNAL_CANCELLED
                | NATIVE_EXTERNAL_TOOL_FAILED
                | NATIVE_EXTERNAL_REPLY_LIMIT
                | NATIVE_EXTERNAL_RPC_ERROR
        ) {
            let (encoded, rest) = rest.split_first_chunk::<EXECUTABLE_BYTES>()?;
            (Some(CheckpointExecutable::decode(encoded)?), rest)
        } else {
            (None, rest)
        };
        let outcome = match tag {
            NATIVE_PENDING | NATIVE_EXTERNAL_PENDING if rest.is_empty() => NativeOutcome::Pending,
            NATIVE_COMPLETED | NATIVE_EXTERNAL_COMPLETED => {
                NativeOutcome::Completed(NativeReceipt::decode(rest, HttpsStatus::Complete)?)
            }
            NATIVE_TOOL_FAILED | NATIVE_EXTERNAL_TOOL_FAILED
                if operation == HttpsRequest::McpCall =>
            {
                NativeOutcome::Completed(NativeReceipt::decode(rest, HttpsStatus::McpToolFailed)?)
            }
            NATIVE_RPC_ERROR | NATIVE_EXTERNAL_RPC_ERROR => {
                NativeOutcome::Completed(NativeReceipt::decode(rest, HttpsStatus::McpRpcError)?)
            }
            NATIVE_REPLY_LIMIT | NATIVE_EXTERNAL_REPLY_LIMIT => NativeOutcome::Completed(
                NativeReceipt::decode(rest, HttpsStatus::CheckpointReplyLimit)?,
            ),
            NATIVE_CANCELLED | NATIVE_EXTERNAL_CANCELLED if rest.is_empty() => {
                NativeOutcome::Cancelled
            }
            _ => return None,
        };
        Some((
            Self {
                peer: HttpsPeer::from_selector((*peer).into())?,
                fingerprint: *fingerprint,
                operation,
                executable,
            },
            outcome,
        ))
    }
}
