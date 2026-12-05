use core::num::NonZeroU64;

use clv_abi::agent::{NativeCheckpointFailure, NativeCheckpointStatus, SHA256_BYTES};
use clv_abi::budget::MODEL_TOKEN_RESERVATION;
use clv_abi::goal::EgressPolicy;
use clv_abi::model::{ModelPlan, ModelUsage, PLAN_BYTES};
use clv_abi::net::{HttpsPeer, HttpsRequest, HttpsStatus, valid_mcp_result_text};
use clv_abi::{MESSAGE_MAX_BYTES, ReplyKind};

use super::super::https::checkpoint_fingerprint;
use super::{CheckpointExecutable, EXECUTABLE_BYTES, Goal, PAGE_LIMIT_BYTES};
use crate::drivers::uart;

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
const MODEL_PLAN_TAG: u8 = 0x40;
const MODEL_CEILING_TAG: u8 = 0x80;
const OPERATION_TAG_MASK: u8 = RESOURCE_READ_TAG | MODEL_PLAN_TAG;
const INTERNAL_PEER_FLAG: u8 = 0x80;
const PAGE_LIMIT_PEER_FLAG: u8 = 0x40;
const HEADER_BYTES: usize = 2 + SHA256_BYTES;
const TRAFFIC_BYTES: usize = 2 * size_of::<u64>();
const RECORD_BYTES: usize =
    HEADER_BYTES + EXECUTABLE_BYTES + PAGE_LIMIT_BYTES + TRAFFIC_BYTES + MESSAGE_MAX_BYTES;
// The model token ceiling and typed decision fit together in the body capacity.
const _: () = assert!(size_of::<u64>() + PLAN_BYTES <= MESSAGE_MAX_BYTES);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::scheduler) struct NativeCheckpoint {
    peer: HttpsPeer,
    internal: bool,
    fingerprint: [u8; SHA256_BYTES],
    pub(super) operation: HttpsRequest,
    pub(super) executable: Option<CheckpointExecutable>,
    pub(super) model_token_ceiling: Option<NonZeroU64>,
    writable_page_limit: Option<usize>,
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
        operation: HttpsRequest,
        status: HttpsStatus,
        body: &[u8],
        tx: usize,
        rx: usize,
    ) -> Option<Self> {
        let valid = match (operation, status) {
            (HttpsRequest::ModelPlan, HttpsStatus::Complete) => ModelPlan::decode(body).is_some(),
            (HttpsRequest::McpCall | HttpsRequest::McpRead, HttpsStatus::Complete) => {
                valid_mcp_result_text(body)
            }
            (HttpsRequest::ModelPlan, HttpsStatus::CheckpointReplyLimit) => {
                body.is_empty() || ModelUsage::decode(body).is_some()
            }
            (HttpsRequest::McpCall, HttpsStatus::McpToolFailed)
            | (HttpsRequest::McpCall | HttpsRequest::McpRead, HttpsStatus::McpRpcError)
            | (_, HttpsStatus::CheckpointReplyLimit) => body.is_empty(),
            _ => false,
        };
        if !valid {
            return None;
        }
        let mut bytes = [0; MESSAGE_MAX_BYTES];
        bytes.get_mut(..body.len())?.copy_from_slice(body);
        Some(Self {
            status,
            bytes,
            length: body.len() as u8,
            traffic: [tx as u64, rx as u64],
        })
    }

    fn body(&self) -> &[u8] {
        &self.bytes[..usize::from(self.length)]
    }

    pub(super) fn status(&self) -> HttpsStatus {
        self.status
    }

    pub(super) fn model_usage(&self) -> Option<ModelUsage> {
        match self.status {
            HttpsStatus::Complete => ModelPlan::decode(self.body()).map(ModelPlan::usage),
            HttpsStatus::CheckpointReplyLimit => ModelUsage::decode(self.body()),
            _ => None,
        }
    }

    pub(super) fn reply(&self, operation: HttpsRequest) -> (ReplyKind, &[u8]) {
        let (complete, failed) = match operation {
            HttpsRequest::ModelPlan => {
                (ReplyKind::NativeModelPlan, ReplyKind::NativeModelPlanFailed)
            }
            HttpsRequest::McpRead => (ReplyKind::Matches, ReplyKind::McpReadFailed),
            _ => (ReplyKind::Matches, ReplyKind::McpCallFailed),
        };
        match self.status {
            HttpsStatus::McpToolFailed => (failed, &[HttpsStatus::McpToolFailed as u8]),
            HttpsStatus::CheckpointReplyLimit => {
                (failed, &[HttpsStatus::CheckpointReplyLimit as u8])
            }
            HttpsStatus::McpRpcError => (failed, &[HttpsStatus::McpRpcError as u8]),
            HttpsStatus::Complete => (complete, self.body()),
            _ => unreachable!("a saved native receipt has a validated status"),
        }
    }

    fn decode(bytes: &[u8], operation: HttpsRequest, status: HttpsStatus) -> Option<Self> {
        let (traffic, body) = bytes.split_first_chunk::<TRAFFIC_BYTES>()?;
        let [tx, rx] = traffic.as_chunks::<8>().0 else {
            return None;
        };
        Self::capture(
            operation,
            status,
            body,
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
            || goal.egress == EgressPolicy::Internal && operation != HttpsRequest::ModelPlan
            || goal.https_grants != operation.grant_bit()
            || goal.file_grants.iter().any(Option::is_some)
            || !(1..=reply_limit).contains(&reply_bytes.unwrap_or(reply_limit))
        {
            return None;
        }
        Some(Self {
            peer: goal.https_peer,
            internal: goal.egress == EgressPolicy::Internal,
            fingerprint: *checkpoint_fingerprint(goal.https_peer, operation)?,
            operation,
            executable,
            model_token_ceiling: if operation == HttpsRequest::ModelPlan {
                goal.model_token_limit
                    .and_then(|limit| NonZeroU64::new(limit as u64))
            } else {
                None
            },
            writable_page_limit: goal.writable_page_limit,
        })
    }

    pub(super) fn peer_matches(&self) -> bool {
        checkpoint_fingerprint(self.peer, self.operation) == Some(&self.fingerprint)
    }

    pub(super) fn egress(&self) -> Option<EgressPolicy> {
        self.internal.then_some(EgressPolicy::Internal)
    }

    pub(super) fn report(&self, detail: &[u8]) {
        uart::write(if self.operation == HttpsRequest::ModelPlan {
            b"agent native model checkpoint "
        } else {
            b"agent native MCP checkpoint "
        });
        uart::write(detail);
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
            operation: self.operation,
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
        let operation = match self.operation {
            HttpsRequest::McpRead => RESOURCE_READ_TAG,
            HttpsRequest::ModelPlan => MODEL_PLAN_TAG,
            _ => 0,
        };
        let mut tag = tags[usize::from(self.executable.is_some())] | operation;
        if self.model_token_ceiling.is_some() {
            tag |= MODEL_CEILING_TAG;
        }
        let mut peer = self.peer as u8 | if self.internal { INTERNAL_PEER_FLAG } else { 0 };
        if self.writable_page_limit.is_some() {
            peer |= PAGE_LIMIT_PEER_FLAG;
        }
        bytes[..2].copy_from_slice(&[tag, peer]);
        bytes[2..HEADER_BYTES].copy_from_slice(&self.fingerprint);
        let mut length = HEADER_BYTES;
        if let Some(executable) = self.executable {
            bytes[length..length + EXECUTABLE_BYTES].copy_from_slice(&executable.encode());
            length += EXECUTABLE_BYTES;
        }
        if let Some(ceiling) = self.model_token_ceiling {
            bytes[length..length + size_of::<u64>()].copy_from_slice(&ceiling.get().to_le_bytes());
            length += size_of::<u64>();
        }
        if let Some(limit) = self.writable_page_limit {
            bytes[length..length + PAGE_LIMIT_BYTES].copy_from_slice(&(limit as u64).to_le_bytes());
            length += PAGE_LIMIT_BYTES;
        }
        if let NativeOutcome::Completed(receipt) = outcome {
            let (traffic, body) = bytes[length..].split_at_mut(TRAFFIC_BYTES);
            traffic.copy_from_slice(receipt.traffic.map(u64::to_le_bytes).as_flattened());
            body[..receipt.body().len()].copy_from_slice(receipt.body());
            length += TRAFFIC_BYTES + receipt.body().len();
        }
        (bytes, length)
    }

    pub(super) fn decode(bytes: &[u8]) -> Option<(Self, NativeOutcome)> {
        let [tag, peer, fields @ ..] = bytes else {
            return None;
        };
        let (fingerprint, rest) = fields.split_first_chunk::<SHA256_BYTES>()?;
        let operation = match tag & OPERATION_TAG_MASK {
            0 => HttpsRequest::McpCall,
            RESOURCE_READ_TAG => HttpsRequest::McpRead,
            MODEL_PLAN_TAG => HttpsRequest::ModelPlan,
            _ => return None,
        };
        let internal = peer & INTERNAL_PEER_FLAG != 0;
        if internal && operation != HttpsRequest::ModelPlan {
            return None;
        }
        let has_ceiling = tag & MODEL_CEILING_TAG != 0;
        let tag = tag & !(OPERATION_TAG_MASK | MODEL_CEILING_TAG);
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
        let (model_token_ceiling, rest) = if has_ceiling {
            let (encoded, rest) = rest.split_first_chunk::<{ size_of::<u64>() }>()?;
            let ceiling = NonZeroU64::new(u64::from_le_bytes(*encoded))?;
            if operation != HttpsRequest::ModelPlan
                || ceiling.get() < MODEL_TOKEN_RESERVATION as u64
            {
                return None;
            }
            (Some(ceiling), rest)
        } else {
            (None, rest)
        };
        let (writable_page_limit, rest) = if peer & PAGE_LIMIT_PEER_FLAG != 0 {
            let (encoded, rest) = rest.split_first_chunk::<PAGE_LIMIT_BYTES>()?;
            let limit = usize::try_from(u64::from_le_bytes(*encoded)).ok()?;
            if limit == 0 {
                return None;
            }
            (Some(limit), rest)
        } else {
            (None, rest)
        };
        let completed =
            |status| NativeReceipt::decode(rest, operation, status).map(NativeOutcome::Completed);
        let outcome = match tag {
            NATIVE_PENDING | NATIVE_EXTERNAL_PENDING if rest.is_empty() => NativeOutcome::Pending,
            NATIVE_COMPLETED | NATIVE_EXTERNAL_COMPLETED => completed(HttpsStatus::Complete)?,
            NATIVE_TOOL_FAILED | NATIVE_EXTERNAL_TOOL_FAILED => {
                completed(HttpsStatus::McpToolFailed)?
            }
            NATIVE_RPC_ERROR | NATIVE_EXTERNAL_RPC_ERROR => completed(HttpsStatus::McpRpcError)?,
            NATIVE_REPLY_LIMIT | NATIVE_EXTERNAL_REPLY_LIMIT => {
                completed(HttpsStatus::CheckpointReplyLimit)?
            }
            NATIVE_CANCELLED | NATIVE_EXTERNAL_CANCELLED if rest.is_empty() => {
                NativeOutcome::Cancelled
            }
            _ => return None,
        };
        Some((
            Self {
                peer: HttpsPeer::from_selector(
                    (peer & !(INTERNAL_PEER_FLAG | PAGE_LIMIT_PEER_FLAG)).into(),
                )?,
                internal,
                fingerprint: *fingerprint,
                operation,
                executable,
                model_token_ceiling,
                writable_page_limit,
            },
            outcome,
        ))
    }
}
