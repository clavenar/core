use crate::NO_CHILD_HANDLE;
use crate::net::HttpsRequest;

/// Selects the egress denial history in `a3` of `goal_audit`.
pub const GOAL_AUDIT_EGRESS: usize = 1;

/// Authenticated caller, operation and denial reason in little-endian RV64 words.
pub type EncodedEgressRecord = [[u8; 8]; 3];

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum EgressOperation {
    HttpsProbe = 1,
    McpInit = 2,
    McpList = 3,
    McpCall = 4,
    HostPlan = 5,
    HostTool = 6,
    HostCheckpoint = 7,
    ConsoleWrite = 8,
    McpRead = 9,
    NativeModelPlan = 10,
    CheckpointSave = 11,
}

impl EgressOperation {
    // The first row is operation code 1.
    const OPERATIONS: [(Self, &'static [u8]); 11] = [
        (Self::HttpsProbe, b"https-probe"),
        (Self::McpInit, b"mcp-init"),
        (Self::McpList, b"mcp-list"),
        (Self::McpCall, b"mcp-call"),
        (Self::HostPlan, b"host-plan"),
        (Self::HostTool, b"host-tool"),
        (Self::HostCheckpoint, b"host-checkpoint"),
        (Self::ConsoleWrite, b"console-write"),
        (Self::McpRead, b"mcp-read"),
        (Self::NativeModelPlan, b"native-model-plan"),
        (Self::CheckpointSave, b"checkpoint-save"),
    ];

    pub const COUNT: usize = Self::OPERATIONS.len();

    pub const fn from_code(code: u64) -> Option<Self> {
        if code == 0 || code > Self::COUNT as u64 {
            return None;
        }
        Some(Self::OPERATIONS[code as usize - 1].0)
    }

    pub const fn index(self) -> usize {
        self as usize - 1
    }

    pub const fn name(self) -> &'static [u8] {
        Self::OPERATIONS[self.index()].1
    }

    pub fn named(name: &[u8]) -> Option<Self> {
        Self::OPERATIONS
            .iter()
            .find_map(|&(operation, label)| (name == label).then_some(operation))
    }
}

impl From<HttpsRequest> for EgressOperation {
    fn from(request: HttpsRequest) -> Self {
        match request {
            HttpsRequest::Probe => Self::HttpsProbe,
            HttpsRequest::McpInit => Self::McpInit,
            HttpsRequest::McpList => Self::McpList,
            HttpsRequest::McpCall => Self::McpCall,
            HttpsRequest::McpRead => Self::McpRead,
            HttpsRequest::ModelPlan => Self::NativeModelPlan,
        }
    }
}

#[derive(Clone, Copy)]
#[repr(u64)]
pub enum EgressDenial {
    GuestOnly = 1,
    Offline = 2,
    Secret = 3,
    Internal = 4,
}

#[derive(Clone, Copy)]
pub struct EgressRecord {
    /// The caller's launch handle, or `None` for the boot shell.
    pub caller_child: Option<usize>,
    pub operation: EgressOperation,
    pub denial: EgressDenial,
}

impl EgressRecord {
    pub fn encode(self) -> EncodedEgressRecord {
        [
            (self.caller_child.unwrap_or(NO_CHILD_HANDLE) as u64).to_le_bytes(),
            (self.operation as u64).to_le_bytes(),
            (self.denial as u64).to_le_bytes(),
        ]
    }

    pub fn decode(record: &EncodedEgressRecord) -> Option<Self> {
        let [caller, operation, denial] = *record;
        let caller = usize::try_from(u64::from_le_bytes(caller)).ok()?;
        Some(Self {
            caller_child: (caller != NO_CHILD_HANDLE).then_some(caller),
            operation: EgressOperation::from_code(u64::from_le_bytes(operation))?,
            denial: match u64::from_le_bytes(denial) {
                1 => EgressDenial::GuestOnly,
                2 => EgressDenial::Offline,
                3 => EgressDenial::Secret,
                4 => EgressDenial::Internal,
                _ => return None,
            },
        })
    }
}
