use crate::goal::{EgressPolicy, GoalStatus};
use crate::model::{ModelPlan, PLAN_BYTES};
use crate::net::{HttpsPeer, HttpsRequest, HttpsStatus};
use crate::tool::ToolId;
use crate::{MESSAGE_MAX_BYTES, PATH_MAX_BYTES, Program, ReplyKind, RequestKind};

const SUSPENDED: usize = 6;
pub const RUN_SUSPENDED: usize = 1;
pub const RUN_REPLY_LIMIT: usize = 2;
/// Selects a one-byte PlanIntent in place of the default FileDelegation payload.
pub const RUN_PLAN_INTENT: usize = 4;
/// Selects the two-byte definition ID in a PlanDefinition request.
pub const RUN_PLAN_DEFINITION: usize = 8;
/// Selects a destination basename for the agent to propose on its granted file.
pub const RUN_STAGE_RENAME: usize = 16;
/// Selects two destination basenames in rename grant order.
pub const RUN_STAGE_RENAME_PAIR: usize = 32;
/// Checkpoint a pinned search or an approved native HTTPS operation.
/// For HTTPS, an optional little-endian u64 is the terminal generation to replace.
pub const RUN_CHECKPOINT: usize = 64;
/// Selects an empty request to fetch the approved HTTPS fixture.
pub const RUN_HTTPS_PROBE: usize = 128;
/// Selects an empty request to initialize the native MCP fixture.
pub const RUN_MCP_INIT: usize = 256;
/// Selects an empty request to discover the native MCP search tool.
pub const RUN_MCP_LIST: usize = 512;
/// Selects an empty request to invoke the native MCP search tool.
pub const RUN_MCP_CALL: usize = 1024;
/// Selects an empty request to stage the replacement authorized by the file grant.
pub const RUN_STAGE_REPLACEMENT: usize = 2048;
/// Selects replacement bytes for the agent to propose under a size-limited grant.
pub const RUN_PROPOSE_REPLACEMENT: usize = 4096;
/// Selects two operations that use the exact contents of file grants.
pub const RUN_STAGE_GRANTED_FILE_PAIR: usize = 8192;
/// Selects an empty request to stage the new file authorized by a creation grant.
pub const RUN_STAGE_CREATION: usize = 16384;
/// Selects an empty request to stage the exact file deletion held by the agent.
pub const RUN_STAGE_DELETION: usize = 32768;
/// Selects a path to read under the agent's directory grant.
pub const RUN_READ_FILE: usize = 65536;
/// Run a module supplied as raw WebAssembly bytes in the request.
pub const RUN_WASM: usize = 1 << 17;
/// Run a module from a relative path under a startup directory grant.
pub const RUN_WASM_FILE: usize = 1 << 18;
pub const RUN_WASM_WITH_ARGS: usize = 1 << 19;
pub const RUN_WASM_FILE_WITH_ARGS: usize = 1 << 20;
pub const RUN_WASM_METERED: usize = 1 << 21;
pub const RUN_WASM_FILE_METERED: usize = 1 << 22;
/// Selects an empty request for the peer's approved MCP resource.
pub const RUN_MCP_READ: usize = 1 << 23;
/// Selects an empty request for the peer's approved model plan.
pub const RUN_NATIVE_MODEL_PLAN: usize = 1 << 24;
/// Selects an owner read of the completed checkpoint in reply receive.
pub const RECV_CHECKPOINT: usize = 1;
/// Allows the boot shell to receive a protected reply.
pub const RECV_SHOW_PROTECTED: usize = 2;
/// The protected reply remains available for an authorized receive.
pub const RECV_PROTECTED: usize = usize::MAX - 1;
/// A zero agent handle on a delegation call selects the calling task's live agent.
pub const CURRENT_AGENT: usize = 0;
/// Selects local checkpoint status in a1 of SYS_AGENT_STATUS with a0 set to zero.
pub const AGENT_STATUS_CHECKPOINT: usize = 1;
/// Copies the saved executable digest and identifies the checkpoint's program.
pub const AGENT_STATUS_CHECKPOINT_EXECUTABLE: usize = 2;
/// Copies the native checkpoint's peer fingerprint and saved network accounting.
pub const AGENT_STATUS_CHECKPOINT_NATIVE: usize = 3;
/// Reads the storage condition of the attached checkpoint journal.
pub const AGENT_STATUS_CHECKPOINT_HEALTH: usize = 4;
/// Reads the last unconfirmed checkpoint append and its failure cause.
pub const AGENT_STATUS_CHECKPOINT_FAILURE: usize = 5;
/// Reads the reported token usage of a terminal native model checkpoint.
pub const AGENT_STATUS_CHECKPOINT_MODEL_USAGE: usize = 6;
/// Reads the owner-supplied token ceiling of a native model checkpoint.
pub const AGENT_STATUS_CHECKPOINT_MODEL_CEILING: usize = 7;

pub const NATIVE_CHECKPOINT_METADATA_BYTES: usize = SHA256_BYTES + 2 * size_of::<u64>();
/// Wait for a host checkpoint receipt in SYS_AGENT_RESUME (a1). Zero polls once.
pub const RESUME_WAIT_FOR_RECEIPT: usize = 1;

pub const DELEGATION_HEADER_BYTES: usize = 16;
pub const DELEGATION_REQUEST_MAX_BYTES: usize = DELEGATION_HEADER_BYTES + MESSAGE_MAX_BYTES;
pub const RENAME_PAIR_MAX_BYTES: usize = 1 + 2 * PATH_MAX_BYTES;
/// The largest launch request carries a metered Wasm file and its stdin path.
pub const LAUNCH_REQUEST_MAX_BYTES: usize = crate::wasm::MAX_METERED_BYTES;
const _: () = assert!(LAUNCH_REQUEST_MAX_BYTES >= RENAME_PAIR_MAX_BYTES);

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum GrantedFileChange {
    Rename = 0,
    Replace = 1,
    Delete = 2,
}

const EXTENDED_FILE_PAIR: u8 = 0x80;

pub fn encode_granted_file_pair(changes: [GrantedFileChange; 2]) -> [u8; 1] {
    let [first, second] = changes.map(|change| change as u8);
    if changes.contains(&GrantedFileChange::Delete) {
        [EXTENDED_FILE_PAIR | first | (second << 2)]
    } else {
        [first | (second << 1)]
    }
}

pub fn decode_granted_file_pair(bytes: &[u8]) -> Option<[GrantedFileChange; 2]> {
    let &[mask] = bytes else { return None };
    let [first, second] = match mask {
        0..=3 => [mask & 1, mask >> 1],
        _ if mask & 0xf0 == EXTENDED_FILE_PAIR => [mask & 3, (mask >> 2) & 3],
        _ => return None,
    };
    let decode = |operation| match operation {
        0 => Some(GrantedFileChange::Rename),
        1 => Some(GrantedFileChange::Replace),
        2 => Some(GrantedFileChange::Delete),
        _ => None,
    };
    let changes = [decode(first)?, decode(second)?];
    (encode_granted_file_pair(changes) == [mask]).then_some(changes)
}

pub fn encode_rename_pair<'a>(
    names: [&[u8]; 2],
    buffer: &'a mut [u8; LAUNCH_REQUEST_MAX_BYTES],
) -> Option<&'a [u8]> {
    if names
        .iter()
        .any(|name| !(1..=PATH_MAX_BYTES).contains(&name.len()))
    {
        return None;
    }
    let [first, second] = names;
    let split = 1 + first.len();
    let end = split + second.len();
    buffer[0] = first.len() as u8;
    buffer[1..split].copy_from_slice(first);
    buffer[split..end].copy_from_slice(second);
    Some(&buffer[..end])
}

pub fn decode_rename_pair(bytes: &[u8]) -> Option<[&[u8]; 2]> {
    let (&length, names) = bytes.split_first()?;
    let (first, second) = names.split_at_checked(usize::from(length))?;
    let names = [first, second];
    names
        .iter()
        .all(|name| (1..=PATH_MAX_BYTES).contains(&name.len()))
        .then_some(names)
}

/// One-byte intent delivered to a user-space planner.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PlanIntent {
    FindGreeting = 1,
    OrganizeFile = 2,
}

impl PlanIntent {
    pub const fn name(self) -> &'static str {
        match self {
            Self::FindGreeting => "find-greeting",
            Self::OrganizeFile => "organize-file",
        }
    }

    pub const fn program(self) -> Program {
        match self {
            Self::FindGreeting | Self::OrganizeFile => Program::Hello,
        }
    }

    pub const fn from_raw(id: usize) -> Option<Self> {
        match id {
            id if id == Self::FindGreeting as usize => Some(Self::FindGreeting),
            id if id == Self::OrganizeFile as usize => Some(Self::OrganizeFile),
            _ => None,
        }
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let [id] = bytes else { return None };
        Self::from_raw(usize::from(*id))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DefinitionId {
    pub intent: PlanIntent,
    pub revision: u8,
}

pub const FIND_GREETING_V1: DefinitionId = DefinitionId {
    intent: PlanIntent::FindGreeting,
    revision: 1,
};

pub const FIND_GREETING_V2: DefinitionId = DefinitionId {
    intent: PlanIntent::FindGreeting,
    revision: 2,
};

pub const FIND_GREETING_V3: DefinitionId = DefinitionId {
    intent: PlanIntent::FindGreeting,
    revision: 3,
};

pub const FIND_GREETING_V4: DefinitionId = DefinitionId {
    intent: PlanIntent::FindGreeting,
    revision: 4,
};

pub const FIND_GREETING_V5: DefinitionId = DefinitionId {
    intent: PlanIntent::FindGreeting,
    revision: 5,
};

pub const FIND_GREETING_V6: DefinitionId = DefinitionId {
    intent: PlanIntent::FindGreeting,
    revision: 6,
};

pub const FIND_GREETING_V7: DefinitionId = DefinitionId {
    intent: PlanIntent::FindGreeting,
    revision: 7,
};

pub const FIND_GREETING_V8: DefinitionId = DefinitionId {
    intent: PlanIntent::FindGreeting,
    revision: 8,
};

pub const FIND_GREETING_V9: DefinitionId = DefinitionId {
    intent: PlanIntent::FindGreeting,
    revision: 9,
};

pub const ORGANIZE_FILE_V1: DefinitionId = DefinitionId {
    intent: PlanIntent::OrganizeFile,
    revision: 1,
};

pub const ORGANIZE_FILE_V2: DefinitionId = DefinitionId {
    intent: PlanIntent::OrganizeFile,
    revision: 2,
};

pub const ORGANIZE_FILE_V3: DefinitionId = DefinitionId {
    intent: PlanIntent::OrganizeFile,
    revision: 3,
};

pub const ORGANIZE_FILE_V4: DefinitionId = DefinitionId {
    intent: PlanIntent::OrganizeFile,
    revision: 4,
};

pub const ORGANIZE_FILE_V5: DefinitionId = DefinitionId {
    intent: PlanIntent::OrganizeFile,
    revision: 5,
};

impl DefinitionId {
    pub const fn encode(self) -> [u8; 2] {
        [self.intent as u8, self.revision]
    }

    /// The original one-byte intent names revision 1 for the lifetime of its ABI.
    pub fn from_request(kind: RequestKind, bytes: &[u8]) -> Option<Self> {
        match (kind, bytes) {
            (RequestKind::PlanIntent, [id]) if *id == FIND_GREETING_V1.intent as u8 => {
                Some(FIND_GREETING_V1)
            }
            (RequestKind::PlanDefinition, [id, revision]) => Some(Self {
                intent: PlanIntent::from_raw(usize::from(*id))?,
                revision: *revision,
            }),
            _ => None,
        }
    }
}

pub const SHA256_BYTES: usize = 32;
/// Intent, revision and SHA-256. An all-zero record identifies an unpinned agent.
pub type EncodedDefinitionPin = [u8; 2 + SHA256_BYTES];
pub const NO_DEFINITION: EncodedDefinitionPin = [0; 2 + SHA256_BYTES];

pub struct DefinitionPin<'a> {
    pub id: DefinitionId,
    pub sha256: &'a [u8; SHA256_BYTES],
}

impl<'a> DefinitionPin<'a> {
    pub fn encode(&self) -> EncodedDefinitionPin {
        let mut bytes = [0; 2 + SHA256_BYTES];
        bytes[..2].copy_from_slice(&self.id.encode());
        bytes[2..].copy_from_slice(self.sha256);
        bytes
    }

    pub fn decode(bytes: &'a EncodedDefinitionPin) -> Option<Self> {
        let (id, hash) = bytes.split_first_chunk::<2>()?;
        Some(Self {
            id: DefinitionId::from_request(RequestKind::PlanDefinition, id)?,
            sha256: hash.try_into().ok()?,
        })
    }
}

/// User-space instruction carried by a DelegateWithFile request. The two
/// little-endian RV64 words precede the helper's literal argument.
#[derive(Clone, Copy)]
pub struct FileDelegation<'a> {
    pub program: Program,
    pub reply_bytes: usize,
    pub argument: &'a [u8],
}

impl<'a> FileDelegation<'a> {
    pub fn encode<'b>(
        &self,
        buffer: &'b mut [u8; DELEGATION_REQUEST_MAX_BYTES],
    ) -> Option<&'b [u8]> {
        encode_file_action(self.program as u64, self.reply_bytes, self.argument, buffer)
    }

    pub fn decode(bytes: &'a [u8]) -> Option<Self> {
        let (selector, reply_bytes, argument) = decode_file_action(bytes)?;
        Some(Self {
            program: Program::from_raw(selector.try_into().ok()?)?,
            reply_bytes,
            argument,
        })
    }
}

/// A definition step names a tool revision independently of its backing executable.
pub struct FileToolInvocation<'a> {
    pub tool: ToolId,
    pub reply_bytes: usize,
    pub argument: &'a [u8],
}

impl<'a> FileToolInvocation<'a> {
    pub fn encode<'b>(
        &self,
        buffer: &'b mut [u8; DELEGATION_REQUEST_MAX_BYTES],
    ) -> Option<&'b [u8]> {
        encode_file_action(self.tool.0, self.reply_bytes, self.argument, buffer)
    }

    pub fn decode(bytes: &'a [u8]) -> Option<Self> {
        let (selector, reply_bytes, argument) = decode_file_action(bytes)?;
        Some(Self {
            tool: ToolId(selector),
            reply_bytes,
            argument,
        })
    }
}

fn encode_file_action<'a>(
    selector: u64,
    reply_bytes: usize,
    argument: &[u8],
    buffer: &'a mut [u8; DELEGATION_REQUEST_MAX_BYTES],
) -> Option<&'a [u8]> {
    let (header, literal) = buffer.split_at_mut(DELEGATION_HEADER_BYTES);
    literal.get_mut(..argument.len())?.copy_from_slice(argument);
    header[..8].copy_from_slice(&selector.to_le_bytes());
    header[8..].copy_from_slice(&(reply_bytes as u64).to_le_bytes());
    Some(&buffer[..DELEGATION_HEADER_BYTES + argument.len()])
}

fn decode_file_action(bytes: &[u8]) -> Option<(u64, usize, &[u8])> {
    let (selector, rest) = bytes.split_first_chunk::<8>()?;
    let (reply_bytes, argument) = rest.split_first_chunk::<8>()?;
    if argument.len() > MESSAGE_MAX_BYTES {
        return None;
    }
    Some((
        u64::from_le_bytes(*selector),
        u64::from_le_bytes(*reply_bytes).try_into().ok()?,
        argument,
    ))
}

/// The two handles returned by a successful agent run.
pub struct AgentLaunch {
    pub agent: usize,
    pub child: usize,
}

/// Agent run calls return this in a1 when a0 indicates failure.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum AgentLaunchError {
    Unavailable = 0,
    EgressDenied = 1,
    ProgramDigestMismatch = 2,
    NativeEgressDenied = 3,
    CheckpointGenerationMismatch = 4,
    CheckpointAuthenticationRequired = 5,
    OfflineHostCheckpoint = 6,
    OfflineNativeCheckpoint = 7,
    ModelTokenBudgetExhausted = 8,
    SecretCheckpoint = 9,
    InternalCheckpoint = 10,
}

impl AgentLaunchError {
    pub const fn from_raw(value: usize) -> Self {
        match value {
            1 => Self::EgressDenied,
            2 => Self::ProgramDigestMismatch,
            3 => Self::NativeEgressDenied,
            4 => Self::CheckpointGenerationMismatch,
            5 => Self::CheckpointAuthenticationRequired,
            6 => Self::OfflineHostCheckpoint,
            7 => Self::OfflineNativeCheckpoint,
            8 => Self::ModelTokenBudgetExhausted,
            9 => Self::SecretCheckpoint,
            10 => Self::InternalCheckpoint,
            _ => Self::Unavailable,
        }
    }
}

/// The saved result and final byte charges of a completed checkpoint.
pub struct CheckpointReply<'a> {
    pub kind: ReplyKind,
    pub bytes: &'a [u8],
    pub read_spent: usize,
    pub reply_spent: usize,
    pub host_calls: Option<usize>,
}

impl<'a> CheckpointReply<'a> {
    pub fn metadata(&self) -> usize {
        self.kind as usize | (self.host_calls.map_or(0, |calls| calls + 1) << 8)
    }

    pub fn from_registers(
        bytes: &'a [u8],
        read_spent: usize,
        reply_spent: usize,
        metadata: usize,
    ) -> Option<Self> {
        let kind = ReplyKind::from_raw(metadata & 0xff)?;
        match kind {
            ReplyKind::Matches | ReplyKind::HostToolFailed if metadata >> 8 <= 2 => {}
            ReplyKind::McpCallFailed | ReplyKind::McpReadFailed
                if metadata >> 8 == 0
                    && read_spent == 0
                    && reply_spent == 1
                    && (kind == ReplyKind::McpCallFailed
                        && bytes == [HttpsStatus::McpToolFailed as u8]
                        || bytes == [HttpsStatus::McpRpcError as u8]
                        || bytes == [HttpsStatus::CheckpointReplyLimit as u8]) => {}
            ReplyKind::NativeModelPlan
                if metadata >> 8 == 0
                    && read_spent == 0
                    && reply_spent == PLAN_BYTES
                    && ModelPlan::decode(bytes).is_some() => {}
            ReplyKind::NativeModelPlanFailed
                if metadata >> 8 == 0
                    && read_spent == 0
                    && reply_spent == 1
                    && bytes == [HttpsStatus::CheckpointReplyLimit as u8] => {}
            _ => return None,
        }
        Some(Self {
            kind,
            bytes,
            read_spent,
            reply_spent,
            host_calls: (metadata >> 8).checked_sub(1),
        })
    }
}

/// Call 41 returns this in a3 when a0 indicates an unsuccessful resume.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum CheckpointResumeError {
    Unavailable = 0,
    Waiting = 1,
    OutcomeUnknown = 2,
    ProgramDigestMismatch = 3,
    NativeOutcomeUnknown = 4,
    JournalWritesUnavailable = 5,
}

impl CheckpointResumeError {
    pub const fn from_raw(value: usize) -> Self {
        match value {
            1 => Self::Waiting,
            2 => Self::OutcomeUnknown,
            3 => Self::ProgramDigestMismatch,
            4 => Self::NativeOutcomeUnknown,
            5 => Self::JournalWritesUnavailable,
            _ => Self::Unavailable,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum CheckpointState {
    Paused = 0,
    Completed = 1,
    Cancelled = 2,
    Consumed = 3,
    HostPending = 4,
    HostCompleted = 5,
    HostCancelled = 6,
    NativePending = 7,
    NativeCompleted = 8,
    NativeFailed = 10,
    NativeCancelled = 9,
}

/// Metadata for a validated checkpoint journal record.
#[derive(Clone, Copy)]
pub struct CheckpointStatus {
    pub state: CheckpointState,
    /// The egress policy stored by local paused and completed records.
    pub egress: Option<EgressPolicy>,
    pub writable: bool,
    /// Generation of the journal record backing this status.
    pub generation: u64,
}

#[derive(Clone, Copy)]
pub struct CheckpointExecutableStatus {
    pub program: Program,
    pub digest: [u8; SHA256_BYTES],
    pub boot_image_matches: bool,
    pub generation: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum NativeCheckpointFailure {
    ToolFailed = 1,
    ReplyLimit = 2,
    RpcError = 3,
}

impl NativeCheckpointFailure {
    pub const fn name(self) -> &'static [u8] {
        match self {
            Self::ToolFailed => b"mcp-tool-failed",
            Self::ReplyLimit => b"checkpoint-reply-limit",
            Self::RpcError => b"mcp-rpc-error",
        }
    }
}

#[derive(Clone, Copy)]
pub struct NativeCheckpointStatus {
    pub peer: HttpsPeer,
    pub fingerprint: [u8; SHA256_BYTES],
    pub peer_policy_matches: bool,
    pub operation: HttpsRequest,
    /// Transmitted and received Ethernet bytes in a terminal exchange.
    pub traffic: Option<[u64; 2]>,
    pub failure: Option<NativeCheckpointFailure>,
    pub generation: u64,
}

impl NativeCheckpointStatus {
    pub fn encode(self) -> [u8; NATIVE_CHECKPOINT_METADATA_BYTES] {
        let mut bytes = [0; NATIVE_CHECKPOINT_METADATA_BYTES];
        let (fingerprint, traffic) = bytes.split_at_mut(SHA256_BYTES);
        fingerprint.copy_from_slice(&self.fingerprint);
        let traffic_bytes = self.traffic.unwrap_or([0; 2]).map(u64::to_le_bytes);
        traffic.copy_from_slice(traffic_bytes.as_flattened());
        bytes
    }

    pub fn flags(self) -> usize {
        let operation = match self.operation {
            HttpsRequest::McpRead => 0x10,
            HttpsRequest::ModelPlan => 0x20,
            _ => 0,
        };
        usize::from(self.peer_policy_matches)
            | (usize::from(self.traffic.is_some()) << 1)
            | (self.failure.map_or(0, |failure| failure as usize) << 2)
            | operation
    }

    pub fn decode(
        bytes: &[u8; NATIVE_CHECKPOINT_METADATA_BYTES],
        peer: usize,
        flags: usize,
        generation: usize,
    ) -> Option<Self> {
        let (fingerprint, traffic) = bytes.split_at(SHA256_BYTES);
        let ([tx, rx], []) = traffic.as_chunks::<8>() else {
            return None;
        };
        let traffic = [*tx, *rx].map(u64::from_le_bytes);
        let operation = match flags >> 4 {
            0 => HttpsRequest::McpCall,
            1 => HttpsRequest::McpRead,
            2 => HttpsRequest::ModelPlan,
            _ => return None,
        };
        let has_traffic = flags & 2 != 0;
        let failure = match (flags >> 2 & 3, has_traffic, operation) {
            (0, _, _) => None,
            (1, true, HttpsRequest::McpCall) => Some(NativeCheckpointFailure::ToolFailed),
            (2, true, _) => Some(NativeCheckpointFailure::ReplyLimit),
            (3, true, HttpsRequest::McpCall | HttpsRequest::McpRead) => {
                Some(NativeCheckpointFailure::RpcError)
            }
            _ => return None,
        };
        if generation == 0 || (!has_traffic && traffic != [0; 2]) {
            return None;
        }
        Some(Self {
            peer: HttpsPeer::from_selector(peer as u64)?,
            fingerprint: fingerprint.try_into().ok()?,
            peer_policy_matches: flags & 1 != 0,
            operation,
            failure,
            traffic: has_traffic.then_some(traffic),
            generation: generation as u64,
        })
    }
}

impl CheckpointStatus {
    pub const fn registers(self) -> (usize, usize, usize, usize) {
        let policy = match self.egress {
            Some(EgressPolicy::Scoped) => 0,
            Some(EgressPolicy::GuestOnly) => 1,
            None => 2,
            Some(EgressPolicy::Offline) => 3,
            Some(EgressPolicy::Confidential) => 4,
            Some(EgressPolicy::Secret) => 5,
            Some(EgressPolicy::Internal) => 6,
        };
        (
            self.state as usize,
            policy,
            self.writable as usize,
            self.generation as usize,
        )
    }

    pub const fn from_registers(
        state: usize,
        policy: usize,
        writable: usize,
        generation: usize,
    ) -> Option<Self> {
        if generation == 0 {
            return None;
        }
        let state = match state {
            0 => CheckpointState::Paused,
            1 => CheckpointState::Completed,
            2 => CheckpointState::Cancelled,
            3 => CheckpointState::Consumed,
            4 => CheckpointState::HostPending,
            5 => CheckpointState::HostCompleted,
            6 => CheckpointState::HostCancelled,
            7 => CheckpointState::NativePending,
            8 => CheckpointState::NativeCompleted,
            10 => CheckpointState::NativeFailed,
            9 => CheckpointState::NativeCancelled,
            _ => return None,
        };
        let egress = match policy {
            0 => Some(EgressPolicy::Scoped),
            1 => Some(EgressPolicy::GuestOnly),
            2 => None,
            3 => Some(EgressPolicy::Offline),
            4 => Some(EgressPolicy::Confidential),
            5 => Some(EgressPolicy::Secret),
            6 => Some(EgressPolicy::Internal),
            _ => return None,
        };
        let writable = match writable {
            0 => false,
            1 => true,
            _ => return None,
        };
        Some(Self {
            state,
            egress,
            writable,
            generation: generation as u64,
        })
    }
}

pub type EncodedResumeReceipt = [[u8; 8]; 4];

/// Boot-unique handles recorded when a supervisor makes a suspended child runnable.
pub struct ResumeReceipt {
    pub supervisor: usize,
    pub goal: usize,
    pub agent: usize,
    pub child: usize,
}

impl ResumeReceipt {
    pub fn encode(self) -> EncodedResumeReceipt {
        [self.supervisor, self.goal, self.agent, self.child].map(|word| (word as u64).to_le_bytes())
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (words, []) = bytes.as_chunks::<8>() else {
            return None;
        };
        let words: &EncodedResumeReceipt = words.try_into().ok()?;
        let [supervisor, goal, agent, child] = words.map(|word| u64::from_le_bytes(word) as usize);
        Some(Self {
            supervisor,
            goal,
            agent,
            child,
        })
    }
}

/// The owning goal and the state of the agent's original child launch.
pub struct AgentStatus {
    pub goal: usize,
    /// A live agent's goal stays running while the child is suspended.
    pub status: GoalStatus,
    /// True while the scheduler holds the original child at its saved frame.
    pub suspended: bool,
}

impl AgentStatus {
    /// RV64 state, child and detail in a0–a2. The owning goal is returned in a3.
    pub const fn registers(&self) -> (usize, usize, usize) {
        match self.status {
            GoalStatus::Running { child } if self.suspended => (SUSPENDED, child, 0),
            status => status.registers(),
        }
    }

    pub fn from_registers(state: usize, child: usize, value: usize, goal: usize) -> Option<Self> {
        let suspended = state == SUSPENDED;
        let status = if suspended {
            GoalStatus::Running { child }
        } else {
            GoalStatus::from_registers(state, child, value)?
        };
        Some(Self {
            goal,
            status,
            suspended,
        })
    }
}

#[repr(usize)]
pub enum ControlResult {
    Applied = 0,
    AlreadyFinished = 1,
}
