#![no_std]

//! Syscall numbers and register values for the Clavenar boot user ABI.
//!
//! Each nonempty buffer fits in one user mapping. Inputs use readable memory
//! and outputs use writable memory.

pub mod agent;
pub mod audit;
pub mod bridge;
pub mod budget;
pub mod goal;
pub mod model;
pub mod net;
mod program;
pub mod tool;
pub mod wasm;
pub use program::{PROGRAMS, Program};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AbiVersion {
    pub major: usize,
    pub minor: usize,
    pub patch: usize,
}

pub const ABI_VERSION: AbiVersion = AbiVersion {
    major: version_number(env!("CARGO_PKG_VERSION_MAJOR")),
    minor: version_number(env!("CARGO_PKG_VERSION_MINOR")),
    patch: version_number(env!("CARGO_PKG_VERSION_PATCH")),
};

const fn version_number(text: &str) -> usize {
    match usize::from_str_radix(text, 10) {
        Ok(number) => number,
        Err(_) => panic!("invalid Cargo package version"),
    }
}

pub const SYS_PROBE: usize = 0;
pub const SYS_EXIT: usize = 1;
pub const SYS_WRITE_CONSOLE: usize = 2;
pub const SYS_TIMER_FIRED: usize = 3;
pub const SYS_READ_CONSOLE: usize = 4;
pub const SYS_OPEN: usize = 5;
pub const SYS_READ: usize = 6;
pub const SYS_READDIR: usize = 7;
pub const SYS_CLOSE: usize = 8;
pub const SYS_WRITE: usize = 9;
pub const SYS_UNLINK: usize = 10;
pub const SYS_MKDIR: usize = 11;
pub const SYS_CHDIR: usize = 12;
pub const SYS_GETCWD: usize = 13;
pub const SYS_RMDIR: usize = 14;
pub const SYS_SPAWN: usize = 15;
pub const SYS_WAIT: usize = 16;
pub const SYS_OPEN_AT: usize = 17;
pub const SYS_SPAWN_AT: usize = 18;
pub const SYS_MESSAGE_SEND: usize = 19;
pub const SYS_MESSAGE_RECV: usize = 20;
pub const SYS_SPAWN_WITH_MESSAGE: usize = 21;
pub const SYS_SPAWN_AT_WITH_MESSAGE: usize = 22;
pub const SYS_SPAWN_WITH_FILE: usize = 23;
pub const SYS_SPAWN_REQUEST: usize = 24;
pub const SYS_REQUEST_RECV: usize = 25;
pub const SYS_REPLY_SEND: usize = 26;
pub const SYS_REPLY_RECV: usize = 27;
pub const SYS_SPAWN_WITH_FILE_PIPE: usize = 28;
pub const SYS_PIPE_READ: usize = 29;
pub const SYS_PIPE_WRITE: usize = 30;
pub const SYS_PIPE_CLOSE: usize = 31;
pub const SYS_EVENT_WAIT: usize = 32;
pub const SYS_GOAL_CREATE: usize = 33;
pub const SYS_GOAL_RUN: usize = 34;
pub const SYS_GOAL_STATUS: usize = 35;
pub const SYS_GOAL_CLOSE: usize = 36;
pub const SYS_GOAL_CANCEL: usize = 37;
pub const SYS_AGENT_RUN: usize = 38;
pub const SYS_AGENT_STATUS: usize = 39;
pub const SYS_AGENT_SUSPEND: usize = 40;
pub const SYS_AGENT_RESUME: usize = 41;
pub const SYS_AGENT_RUN_SUSPENDED: usize = 42;
pub const SYS_GOAL_BUDGET: usize = 43;
pub const SYS_GOAL_RUN_WITH_REPLY_BUDGET: usize = 44;
pub const SYS_AGENT_RUN_WITH_REPLY_BUDGET: usize = 45;
pub const SYS_GOAL_GRANT_FILE: usize = 46;
pub const SYS_AGENT_DELEGATE: usize = 47;
pub const SYS_GOAL_GRANT_DELEGABLE_FILE: usize = 48;
pub const SYS_AGENT_DELEGATE_WITH_FILE: usize = 49;
/// All audit views accept the boot shell's open or most recently closed goal handle.
pub const SYS_GOAL_AUDIT: usize = 50;
/// Returns the retained-row count, overwritten count and denial total in `a0`–`a2`.
/// Accepts the boot shell's most recently closed goal handle.
pub const SYS_GOAL_REPLY_AUDIT: usize = 51;
pub const SYS_GOAL_GRANT_FILE_TO: usize = 52;
pub const SYS_SPAWN_WITH_FILE_ARG: usize = 53;
pub const SYS_AGENT_DELEGATE_WITH_FILE_ARG: usize = 54;
/// Takes the read view in `a3` and denial selector in `a4`. Returns the selected total in `a3`.
/// Accepts the boot shell's most recently closed goal handle.
pub const SYS_GOAL_READ_AUDIT: usize = 55;
pub const SYS_AGENT_RUN_WITH_REQUEST: usize = 56;
pub const SYS_GOAL_REVOKE_FILE: usize = 57;
pub const SYS_GOAL_GRANT_FILE_TO_WITH_ARG: usize = 58;
pub const SYS_AGENT_STATUS_WITH_DEFINITION: usize = 59;
pub const SYS_AGENT_INVOKE_FILE_TOOL: usize = 60;
pub const SYS_GOAL_STAGE_RENAME: usize = 61;
pub const SYS_GOAL_COMMIT: usize = 62;
pub const SYS_GOAL_GRANT_FILE_FOR_RENAME: usize = 63;
pub const SYS_AGENT_STAGE_RENAME: usize = 64;
/// Reads rename staging decisions for the open or most recently closed goal.
pub const SYS_GOAL_RENAME_AUDIT: usize = 65;
pub const SYS_GOAL_DISCARD: usize = 66;
pub const SYS_GOAL_LAUNCH_OBSERVER: usize = 67;
pub const SYS_GOAL_OBSERVE: usize = 68;
pub const SYS_AGENT_LAUNCH_SUPERVISOR: usize = 69;
pub const SYS_AGENT_RESUME_GRANTED: usize = 70;
pub const SYS_GOAL_MONITOR: usize = 71;
pub const SYS_GOAL_LAUNCH_RENAME_REVIEWER: usize = 72;
/// Reads publication decisions for the open or most recently closed goal.
pub const SYS_GOAL_PUBLICATION_DECISIONS_WITH_REVIEWER: usize = 73;
pub const SYS_GOAL_RENAME_DIFF: usize = 74;
pub const SYS_GOAL_REVIEW_BATCH_GRANTED: usize = 75;
pub const SYS_HOST_BRIDGE: usize = 76;
pub const SYS_NET_FRAME: usize = 77;

/// Call 4 waits for a UART byte when `a0` has this value.
pub const READ_CONSOLE_WAIT: usize = 1;

/// Call 15 starts the child with stdin and stdout pipes when `a1` has this value.
pub const SPAWN_STDIO: usize = 1;
/// Installs two read-only RamFS handles supplied in `a2` and `a3`.
pub const SPAWN_READ_PAIR: usize = 2;
/// Installs one to four read-only RamFS handles from `a2` through `a5`.
/// Fill unused trailing registers with `NO_RAMFS_HANDLE`.
pub const SPAWN_READ_HANDLES: usize = 3;
/// Installs the same read handle list and attaches stdin and stdout pipes.
pub const SPAWN_READ_HANDLES_STDIO: usize = 4;
pub const SPAWN_READ_HANDLE_LIMIT: usize = 4;

/// A child can address its own stdin or stdout without a startup pipe handle.
pub const PIPE_SELF: usize = 0;

/// Stream selected by `pipe_close` in `a1`.
#[derive(Clone, Copy)]
#[repr(usize)]
pub enum PipeStream {
    Stdout = 0,
    Stdin = 1,
}

impl PipeStream {
    pub const fn from_register(value: usize) -> Option<Self> {
        match value {
            0 => Some(Self::Stdout),
            1 => Some(Self::Stdin),
            _ => None,
        }
    }
}

/// No RamFS handle has this value. Handle 0 is valid.
pub const NO_RAMFS_HANDLE: usize = usize::MAX;
pub const NO_DIRECTORY_GRANT: usize = NO_RAMFS_HANDLE;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum RequestKind {
    Echo = 1,
    ReadFile = 2,
    Argument = 3,
    DelegateWithFile = 4,
    PlanIntent = 5,
    PlanDefinition = 6,
    StageRename = 7,
    /// Empty assignment to report a goal snapshot using the calling launch's grant.
    ObserveGoal = 8,
    /// Empty assignment to resume the agent bound to this launch.
    ResumeAgent = 9,
    /// Empty assignment to review the rename bound to this launch.
    ReviewRename = 10,
    StageRenamePair = 11,
    /// The approved literal for a registered tool launched with stdio pipes.
    FileToolStdio = 12,
    /// The approved literal for a registered tool launched as a local MCP server.
    FileToolMcp = 13,
    /// Empty assignment to report the disposition of the bound rename transaction.
    ObservePublication = 14,
    /// The rule for the bound denial watch.
    WatchDenials = 15,
    HttpsProbe = 16,
    McpInit = 17,
    McpList = 18,
    McpCall = 19,
    StageReplacement = 20,
    ProposeReplacement = 21,
    StageGrantedFilePair = 22,
    StageCreation = 23,
    StageDeletion = 24,
    Wasm = 25,
    WasmFile = 26,
    WasmWithArgs = 27,
    WasmFileWithArgs = 28,
    WasmMetered = 29,
    WasmFileMetered = 30,
    McpRead = 31,
    NativeModelPlan = 32,
}

impl RequestKind {
    #[allow(non_upper_case_globals)]
    pub const WatchReadDenials: Self = Self::WatchDenials;

    pub const fn from_raw(value: usize) -> Option<Self> {
        match value {
            value if value == Self::Echo as usize => Some(Self::Echo),
            value if value == Self::ReadFile as usize => Some(Self::ReadFile),
            value if value == Self::Argument as usize => Some(Self::Argument),
            value if value == Self::DelegateWithFile as usize => Some(Self::DelegateWithFile),
            value if value == Self::PlanIntent as usize => Some(Self::PlanIntent),
            value if value == Self::PlanDefinition as usize => Some(Self::PlanDefinition),
            value if value == Self::StageRename as usize => Some(Self::StageRename),
            value if value == Self::ObserveGoal as usize => Some(Self::ObserveGoal),
            value if value == Self::ResumeAgent as usize => Some(Self::ResumeAgent),
            value if value == Self::ReviewRename as usize => Some(Self::ReviewRename),
            value if value == Self::StageRenamePair as usize => Some(Self::StageRenamePair),
            value if value == Self::FileToolStdio as usize => Some(Self::FileToolStdio),
            value if value == Self::FileToolMcp as usize => Some(Self::FileToolMcp),
            value if value == Self::ObservePublication as usize => Some(Self::ObservePublication),
            value if value == Self::WatchDenials as usize => Some(Self::WatchDenials),
            value if value == Self::HttpsProbe as usize => Some(Self::HttpsProbe),
            value if value == Self::McpInit as usize => Some(Self::McpInit),
            value if value == Self::McpList as usize => Some(Self::McpList),
            value if value == Self::McpCall as usize => Some(Self::McpCall),
            value if value == Self::McpRead as usize => Some(Self::McpRead),
            value if value == Self::NativeModelPlan as usize => Some(Self::NativeModelPlan),
            value if value == Self::StageReplacement as usize => Some(Self::StageReplacement),
            value if value == Self::ProposeReplacement as usize => Some(Self::ProposeReplacement),
            value if value == Self::StageGrantedFilePair as usize => {
                Some(Self::StageGrantedFilePair)
            }
            value if value == Self::StageCreation as usize => Some(Self::StageCreation),
            value if value == Self::StageDeletion as usize => Some(Self::StageDeletion),
            value if value == Self::Wasm as usize => Some(Self::Wasm),
            value if value == Self::WasmFile as usize => Some(Self::WasmFile),
            value if value == Self::WasmWithArgs as usize => Some(Self::WasmWithArgs),
            value if value == Self::WasmFileWithArgs as usize => Some(Self::WasmFileWithArgs),
            value if value == Self::WasmMetered as usize => Some(Self::WasmMetered),
            value if value == Self::WasmFileMetered as usize => Some(Self::WasmFileMetered),
            _ => None,
        }
    }
}

/// Zero is reserved for an empty reply mailbox.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum ReplyKind {
    Echo = 1,
    FileData = 2,
    Denied = 3,
    ReadFailed = 4,
    Matches = 5,
    ResultTooLarge = 6,
    DelegationFailed = 7,
    /// Only `goal_observe` can queue this kernel-generated report.
    GoalObservation = 8,
    /// Only `agent_resume_granted` can queue this kernel-generated receipt.
    AgentResumed = 9,
    /// Only `goal_review_granted` can queue this receipt for the goal owner.
    RenameReviewed = 10,
    /// One byte explaining why the guest could not obtain an approved host plan.
    HostPlanFailed = 11,
    /// One byte explaining why the guest could not obtain a host tool result.
    HostToolFailed = 12,
    /// Only `goal_observe` can queue this kernel-generated publication snapshot.
    PublicationObserved = 13,
    /// An authenticated alert carrying the watch's original denial event.
    DenialAlert = 14,
    /// One byte explaining why the agent could not fetch the approved HTTPS fixture.
    HttpsFailed = 15,
    /// One byte explaining why the agent could not initialize native MCP.
    McpInitFailed = 16,
    McpListFailed = 17,
    McpCallFailed = 18,
    /// A signed 32-bit WebAssembly result in little-endian order.
    WasmValue = 19,
    WasmRejected = 20,
    WasmTrapped = 21,
    WasmFuelExhausted = 22,
    WasmOutput = 23,
    WasmDigestMismatch = 24,
    WasmInputFailed = 25,
    WasiExited = 26,
    /// SHA-256 of the sorted JSON list of declared WASI imports.
    WasiImportDigest = 27,
    McpReadFailed = 28,
    NativeModelPlan = 29,
    NativeModelPlanFailed = 30,
}

impl ReplyKind {
    #[allow(non_upper_case_globals)]
    pub const ReadDenialAlert: Self = Self::DenialAlert;

    pub const fn from_raw(value: usize) -> Option<Self> {
        match value {
            value if value == Self::Echo as usize => Some(Self::Echo),
            value if value == Self::FileData as usize => Some(Self::FileData),
            value if value == Self::Denied as usize => Some(Self::Denied),
            value if value == Self::ReadFailed as usize => Some(Self::ReadFailed),
            value if value == Self::Matches as usize => Some(Self::Matches),
            value if value == Self::ResultTooLarge as usize => Some(Self::ResultTooLarge),
            value if value == Self::DelegationFailed as usize => Some(Self::DelegationFailed),
            value if value == Self::GoalObservation as usize => Some(Self::GoalObservation),
            value if value == Self::AgentResumed as usize => Some(Self::AgentResumed),
            value if value == Self::RenameReviewed as usize => Some(Self::RenameReviewed),
            value if value == Self::HostPlanFailed as usize => Some(Self::HostPlanFailed),
            value if value == Self::HostToolFailed as usize => Some(Self::HostToolFailed),
            value if value == Self::PublicationObserved as usize => Some(Self::PublicationObserved),
            value if value == Self::DenialAlert as usize => Some(Self::DenialAlert),
            value if value == Self::HttpsFailed as usize => Some(Self::HttpsFailed),
            value if value == Self::McpInitFailed as usize => Some(Self::McpInitFailed),
            value if value == Self::McpListFailed as usize => Some(Self::McpListFailed),
            value if value == Self::McpCallFailed as usize => Some(Self::McpCallFailed),
            value if value == Self::McpReadFailed as usize => Some(Self::McpReadFailed),
            value if value == Self::NativeModelPlan as usize => Some(Self::NativeModelPlan),
            value if value == Self::NativeModelPlanFailed as usize => {
                Some(Self::NativeModelPlanFailed)
            }
            value if value == Self::WasmValue as usize => Some(Self::WasmValue),
            value if value == Self::WasmRejected as usize => Some(Self::WasmRejected),
            value if value == Self::WasmTrapped as usize => Some(Self::WasmTrapped),
            value if value == Self::WasmFuelExhausted as usize => Some(Self::WasmFuelExhausted),
            value if value == Self::WasmOutput as usize => Some(Self::WasmOutput),
            value if value == Self::WasmDigestMismatch as usize => Some(Self::WasmDigestMismatch),
            value if value == Self::WasmInputFailed as usize => Some(Self::WasmInputFailed),
            value if value == Self::WasiExited as usize => Some(Self::WasiExited),
            value if value == Self::WasiImportDigest as usize => Some(Self::WasiImportDigest),
            _ => None,
        }
    }
}

/// A child receives its RamFS grant handle in `a1` and its kind in `a2`.
/// A launch without a grant sets `a2` to 0.
/// A file grant with a pipe also supplies the write endpoint in `a3`.
/// A pair supplies its second handle in `a3`.
/// A read handle list supplies the first ID in `a1` and the count in `a3`.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum GrantKind {
    Directory = 1,
    File = 2,
    RenamePair = 3,
    FileChangePair = 4,
    ReadPair = 5,
    ReadHandles = 6,
}

/// Maximum length of a single `SYS_WRITE_CONSOLE` call.
pub const CONSOLE_WRITE_MAX_BYTES: usize = 256;
pub const PATH_MAX_BYTES: usize = 64;
pub const MESSAGE_MAX_BYTES: usize = 64;
pub const PIPE_CAPACITY: usize = 32;
pub const FILE_REPLY_OK: u8 = 0;
pub const FILE_REPLY_ERROR: u8 = 1;

/// Maximum mapped span of a standard native user ELF.
pub const USER_IMAGE_MAX_BYTES: usize = 112 * 1024;

pub const PROGRAM_HELLO: usize = Program::Hello as usize;
pub const PROGRAM_ECHO: usize = Program::Echo as usize;

/// A child passes zero in `a2` to receive its request. An empty event wait returns it in `a0`.
pub const NO_CHILD_HANDLE: usize = 0;
pub const WAIT_EXITED: usize = 0;
pub const WAIT_FAULTED: usize = 1;
pub const WAIT_CANCELLED: usize = 2;
/// Allows the boot shell to collect a guest-only completion's numeric detail.
pub const WAIT_SHOW_PROTECTED: usize = 1;

/// Completion tags shared by `wait` and `event_wait`.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum CompletionKind {
    Exited = WAIT_EXITED,
    Faulted = WAIT_FAULTED,
    Cancelled = WAIT_CANCELLED,
}

impl CompletionKind {
    pub const fn from_raw(value: usize) -> Option<Self> {
        match value {
            WAIT_EXITED => Some(Self::Exited),
            WAIT_FAULTED => Some(Self::Faulted),
            WAIT_CANCELLED => Some(Self::Cancelled),
            _ => None,
        }
    }
}

/// The detail word for a cancelled child.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum ChildCancelReason {
    Unspecified = 0,
    HelperCpuBudget = 1,
    Requested = 2,
    Deadline = 3,
    CpuBudget = 4,
}

impl ChildCancelReason {
    const fn from_raw(value: usize) -> Option<Self> {
        match value {
            0 => Some(Self::Unspecified),
            1 => Some(Self::HelperCpuBudget),
            2 => Some(Self::Requested),
            3 => Some(Self::Deadline),
            4 => Some(Self::CpuBudget),
            _ => None,
        }
    }
}

/// The result collected by `wait`.
#[derive(Clone, Copy)]
pub enum TaskCompletion {
    Exited(usize),
    Faulted(usize),
    Cancelled(ChildCancelReason),
}

impl TaskCompletion {
    pub const CANCELLED: Self = Self::Cancelled(ChildCancelReason::Unspecified);

    pub const fn kind_and_value(self) -> (CompletionKind, usize) {
        match self {
            Self::Exited(status) => (CompletionKind::Exited, status),
            Self::Faulted(cause) => (CompletionKind::Faulted, cause),
            Self::Cancelled(reason) => (CompletionKind::Cancelled, reason as usize),
        }
    }
}

/// The child's completion after applying the launch's disclosure policy.
pub enum WaitCompletion {
    Collected(TaskCompletion),
    /// The completion remains pending. Only its kind is disclosed.
    Protected(CompletionKind),
}

impl WaitCompletion {
    /// The result in a0 (kind), a1 (detail) and a2 (protected flag).
    pub const fn registers(self) -> (usize, usize, usize) {
        match self {
            Self::Collected(completion) => {
                let (kind, value) = completion.kind_and_value();
                (kind as usize, value, 0)
            }
            Self::Protected(kind) => (kind as usize, 0, 1),
        }
    }

    pub fn from_registers(tag: usize, value: usize, protected: usize) -> Option<Self> {
        let kind = CompletionKind::from_raw(tag)?;
        match protected {
            0 => Some(Self::Collected(match kind {
                CompletionKind::Exited => TaskCompletion::Exited(value),
                CompletionKind::Faulted => TaskCompletion::Faulted(value),
                CompletionKind::Cancelled => {
                    TaskCompletion::Cancelled(ChildCancelReason::from_raw(value)?)
                }
            })),
            1 => Some(Self::Protected(kind)),
            _ => None,
        }
    }
}

/// The caller that owns a child's reply and wait result.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LaunchParent {
    Shell,
    /// The agent's original child launch handle, independent of program slot reuse.
    Agent(usize),
}

/// The oldest pending child completion, or an empty queue when no child can progress.
pub enum ChildEvent {
    Empty,
    Completed { handle: usize, kind: CompletionKind },
}

pub const OPEN_READ: usize = 0;
pub const OPEN_WRITE_TRUNCATE: usize = 1;
pub const OPEN_WRITE_GUEST_ONLY: usize = 2;
pub const OPEN_WRITE_CONFIDENTIAL: usize = 3;
pub const OPEN_WRITE_SECRET: usize = 4;
pub const OPEN_WRITE_INTERNAL: usize = 5;
/// The boot shell opts in to a protected file read or directory listing in a3.
pub const READ_SHOW_PROTECTED: usize = 1;
/// Read the entire remaining file after comparing its SHA-256 with the digest at a4.
pub const READ_VERIFY_SHA256: usize = 2;
pub const SYSCALL_ERROR: usize = usize::MAX;
pub const PROBE_VALUE: usize = 42;
/// Request and result marker for the native ABI version query.
pub const PROBE_ABI_VERSION: usize = 0x434c_5641;
/// Request and result marker for checking support for an explicit ABI version.
pub const PROBE_ABI_COMPATIBILITY: usize = 0x434c_5643;
/// The first ABI covered by the SDK compatibility query.
pub const ABI_COMPATIBILITY_BASELINE: AbiVersion = AbiVersion {
    major: 0,
    minor: 0,
    patch: 215,
};
pub const COMPATIBLE_ABI_VERSIONS: &str = include_str!("../compatible-versions.txt");

/// Earlier ABI versions supported by a kernel built with this crate.
pub fn compatible_abi_versions() -> impl Iterator<Item = AbiVersion> {
    COMPATIBLE_ABI_VERSIONS.lines().map(|version| {
        let (major, rest) = version
            .split_once('.')
            .expect("ABI version must have three parts");
        let (minor, patch) = rest
            .split_once('.')
            .expect("ABI version must have three parts");
        AbiVersion {
            major: version_number(major),
            minor: version_number(minor),
            patch: version_number(patch),
        }
    })
}
/// Request and result marker for the native CPU feature query.
pub const PROBE_CPU_FEATURES: usize = 0x434c_5650;

/// CPU features the kernel has enabled for the calling task.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NativeCpuFeatures(usize);

impl NativeCpuFeatures {
    /// The RV64 kernel preserves 64-bit F and D register state.
    pub const RV64_FD: Self = Self(1 << 0);
    /// The AMD64 kernel preserves SSE2 register state.
    pub const AMD64_SSE2: Self = Self(1 << 1);
    /// The RV64 kernel preserves state for the standard vector extension.
    pub const RV64_V: Self = Self(1 << 2);

    pub const fn from_mask(mask: usize) -> Self {
        Self(mask)
    }

    pub const fn mask(self) -> usize {
        self.0
    }

    pub const fn contains(self, features: Self) -> bool {
        self.0 & features.0 == features.0
    }
}

/// Negative results from the file read syscall.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum FileReadError {
    Unavailable = SYSCALL_ERROR,
    Protected = usize::MAX - 1,
    DigestMismatch = usize::MAX - 2,
}
