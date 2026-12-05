//! Versioned requests and replies on the local control socket.

use crate::audit::Packet;
use crate::backend::BackendInfo;
use crate::cgroup::ResourceUsage;
use crate::checkpoint::CheckpointView;
use crate::definitions::{DefinitionInfo, DefinitionPin};
use crate::events::{EventLog, EventQuery};
use crate::goals::{EgressPolicy, GoalId, GoalSummary};
use crate::ledger::{ModelBudget, Reservation};
use crate::publication::{ArchiveChange, Publication};
use crate::reflex::{Metrics, Rule, Watch};
use crate::sandbox::{InputReceipt, NativeTreeSource};
use crate::tool_ledger::{ToolBudget, ToolReceipt};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, BufRead, Read, Write};

pub const VERSION: u16 = 1;
// An 8 KiB input uses 16 KiB of hexadecimal text before the JSON envelope.
pub const MAX_REQUEST: usize = 24 * 1024;
const MAX_RESPONSE: usize = 32 * 1024;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub version: u16,
    pub request: Operation,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Operation {
    Features {},
    Definitions {},
    PublicationStage {
        id: GoalId,
        target: String,
        tool_request_id: Option<String>,
    },
    PublicationApprove {
        id: GoalId,
        review_sha256: String,
    },
    PublicationDiff {
        id: GoalId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        base_archive_hex: Option<String>,
    },
    PublicationCommit {
        id: GoalId,
        review_sha256: String,
    },
    PublicationDiscard {
        id: GoalId,
    },
    PublicationStatus {
        id: GoalId,
    },
    ToolReserve {
        id: GoalId,
        request_id: String,
        plan_id: String,
    },
    ToolDispatch {
        id: GoalId,
        request_id: String,
    },
    ToolCancel {
        id: GoalId,
        request_id: String,
    },
    ToolBudget {
        id: GoalId,
    },
    ToolStatus {
        id: GoalId,
        request_id: String,
    },
    ModelReserve {
        id: GoalId,
        request_id: String,
        tokens: u32,
    },
    ModelCancel {
        id: GoalId,
        request_id: String,
    },
    ModelBudget {
        id: GoalId,
    },
    ModelDispatch {
        id: GoalId,
        request_id: String,
    },
    ModelStatus {
        id: GoalId,
        request_id: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        show_protected: bool,
    },
    GoalCreate(CreateGoal),
    GoalForget {
        id: GoalId,
        audit_sha256: Option<String>,
    },
    GoalList {},
    GoalStatus {
        id: GoalId,
    },
    GoalRevokeInput {
        id: GoalId,
        grant_id: Option<String>,
    },
    GoalInputStatus {
        id: GoalId,
    },
    GoalGrantToolInput {
        id: GoalId,
        request_id: String,
    },
    GoalGrantPublicationInput {
        id: GoalId,
        source_goal: GoalId,
        review_sha256: String,
        archive_manifest_sha256: Option<String>,
    },
    GoalGrantInput {
        id: GoalId,
        data_hex: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        native_tree: Option<NativeTreeSource>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reissue_grant: Option<String>,
    },
    GoalResume {
        id: GoalId,
        generation: u32,
        checkpoint_sha256: Option<String>,
        claim_id: Option<String>,
    },
    CheckpointClaim {
        id: GoalId,
        generation: u32,
        checkpoint_sha256: String,
    },
    CheckpointRelease {
        id: GoalId,
        generation: u32,
        claim_id: String,
    },
    GoalAudit {
        id: GoalId,
    },
    CheckpointInspect {
        id: GoalId,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        show_protected: bool,
    },
    GoalPause {
        id: GoalId,
    },
    GoalStart {
        id: GoalId,
    },
    GoalResult {
        id: GoalId,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        show_protected: bool,
    },
    ReflexArm {
        id: GoalId,
        rule: Rule,
    },
    ReflexCollect {
        id: GoalId,
        generation: u32,
    },
    ReflexDisarm {
        id: GoalId,
        generation: u32,
    },
    ReflexMetrics {
        id: GoalId,
    },
    ReflexStatus {
        id: GoalId,
    },
    GoalEvents {
        id: GoalId,
        #[serde(default)]
        query: EventQuery,
    },
    GoalUsage {
        id: GoalId,
    },
    GoalCancel {
        id: GoalId,
    },
    GoalClose {
        id: GoalId,
    },
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub version: u16,
    pub result: Reply,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CreateGoal {
    pub name: String,
    pub timeout_ms: Option<u32>,
    pub cpu_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_bytes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_cpu_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_memory_mib: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_deadline_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_limit: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<GoalId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_input: Option<String>,
    pub definition: Option<DefinitionPin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inference_requests: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_cost_usd_micros: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_calls: Option<u8>,
    #[serde(default, skip_serializing_if = "EgressPolicy::is_grant_controlled")]
    pub egress: EgressPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_sha256: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Reply {
    Features {
        backend: String,
        #[serde(default)]
        worker_slots: u16,
        #[serde(default)]
        active_workers: usize,
        #[serde(default)]
        persistent_goals: bool,
        #[serde(default)]
        publication: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sandbox: Option<BackendInfo>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        additional_sandboxes: Vec<BackendInfo>,
    },
    Definitions {
        agents: Vec<DefinitionInfo>,
    },
    ModelBudget {
        id: GoalId,
        budget: ModelBudget,
    },
    PublicationDiff {
        receipt: Publication,
        created_hex: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        archive_diff: Option<Vec<ArchiveChange>>,
    },
    Publication {
        receipt: Publication,
    },
    ToolBudget {
        id: GoalId,
        budget: ToolBudget,
    },
    ToolOperation {
        id: GoalId,
        operation: ToolReceipt,
    },
    ModelOperation {
        id: GoalId,
        operation: Reservation,
    },
    Goal {
        goal: GoalSummary,
    },
    GoalResult {
        id: GoalId,
        stdout_hex: String,
    },
    ReflexMetrics {
        id: GoalId,
        metrics: Metrics,
    },
    GoalAudit {
        packet: Packet,
    },
    Checkpoint {
        checkpoint: CheckpointView,
    },
    ReflexWatch {
        id: GoalId,
        watch: Watch,
    },
    GoalEvents {
        id: GoalId,
        log: EventLog,
    },
    GoalUsage {
        id: GoalId,
        complete: bool,
        usage: ResourceUsage,
    },
    GoalInput {
        id: GoalId,
        input: InputReceipt,
    },
    GoalForgotten {
        id: GoalId,
    },
    GoalList {
        goals: Vec<GoalSummary>,
    },
    Error {
        code: ErrorCode,
        message: String,
    },
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ErrorCode {
    InvalidRequest,
    UnsupportedVersion,
    InvalidState,
    Forbidden,
    Conflict,
    NotFound,
    Limit,
    Unavailable,
}

impl Reply {
    pub fn error(code: ErrorCode, message: impl Into<String>) -> Self {
        Self::Error {
            code,
            message: message.into(),
        }
    }
}

impl From<Reply> for Response {
    fn from(result: Reply) -> Self {
        Self {
            version: VERSION,
            result,
        }
    }
}

const ID_BYTES: usize = 16;

pub fn random_id() -> io::Result<String> {
    let mut bytes = [0u8; ID_BYTES];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(encode_hex(&bytes))
}

pub fn encode_hex(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(encoded, "{byte:02x}").expect("writing to a String");
    }
    encoded
}

pub fn valid_id(encoded: &str) -> bool {
    valid_hex(encoded, 2 * ID_BYTES)
}

pub fn valid_sha256(encoded: &str) -> bool {
    valid_hex(encoded, 64)
}

fn valid_hex(encoded: &str, digits: usize) -> bool {
    encoded.len() == digits
        && encoded
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn decode_hex(encoded: &str, limit: usize) -> Option<Vec<u8>> {
    fn digit(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            _ => None,
        }
    }
    if encoded.len() > limit * 2 || !encoded.len().is_multiple_of(2) {
        return None;
    }
    let (pairs, _) = encoded.as_bytes().as_chunks::<2>();
    pairs
        .iter()
        .map(|[a, b]| Some((digit(*a)? << 4) | digit(*b)?))
        .collect()
}

pub enum ParseError {
    Malformed,
    UnsupportedVersion,
}

pub fn decode_request(frame: &[u8]) -> Result<Operation, ParseError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Envelope<'a> {
        version: u16,
        #[serde(borrow)]
        request: &'a serde_json::value::RawValue,
    }

    let wire: Envelope<'_> = serde_json::from_slice(frame).map_err(|_| ParseError::Malformed)?;
    if wire.version != VERSION {
        return Err(ParseError::UnsupportedVersion);
    }
    serde_json::from_str(wire.request.get()).map_err(|_| ParseError::Malformed)
}

pub fn read_response(input: &mut impl BufRead) -> io::Result<Response> {
    read_frame(input, MAX_RESPONSE)
}

pub fn write_request(output: impl Write, request: &Request) -> io::Result<()> {
    write_frame(output, request, MAX_REQUEST)
}

pub fn write_response(output: impl Write, response: &Response) -> io::Result<()> {
    write_frame(output, response, MAX_RESPONSE)
}

fn read_frame<T: serde::de::DeserializeOwned>(
    input: &mut impl BufRead,
    limit: usize,
) -> io::Result<T> {
    let mut line = Vec::new();
    input.take(limit as u64).read_until(b'\n', &mut line)?;
    if line.pop() != Some(b'\n') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected one bounded JSON line",
        ));
    }
    Ok(serde_json::from_slice(&line)?)
}

fn write_frame<T: Serialize>(mut output: impl Write, value: &T, limit: usize) -> io::Result<()> {
    let frame = serde_json::to_vec(value)?;
    if frame.len() >= limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "JSON line exceeds the limit",
        ));
    }
    output.write_all(&frame)?;
    output.write_all(b"\n")
}
