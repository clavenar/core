use super::{decode_caller, encode_caller};
use crate::LaunchParent;
use crate::net::HttpsRequest;

/// Selects the egress denial history in `a3` of `goal_audit`.
pub const GOAL_AUDIT_EGRESS: usize = 1;

/// Authenticated caller, operation and denial reason in little-endian RV64 words.
pub type EncodedEgressRecord = [[u8; 8]; 3];

#[derive(Clone, Copy)]
#[repr(u64)]
pub enum EgressOperation {
    HttpsProbe = 1,
    McpInit = 2,
    McpList = 3,
    McpCall = 4,
    HostPlan = 5,
    HostTool = 6,
    HostCheckpoint = 7,
}

impl EgressOperation {
    fn from_code(code: u64) -> Option<Self> {
        Some(match code {
            1 => Self::HttpsProbe,
            2 => Self::McpInit,
            3 => Self::McpList,
            4 => Self::McpCall,
            5 => Self::HostPlan,
            6 => Self::HostTool,
            7 => Self::HostCheckpoint,
            _ => return None,
        })
    }
}

impl From<HttpsRequest> for EgressOperation {
    fn from(request: HttpsRequest) -> Self {
        match request {
            HttpsRequest::Probe => Self::HttpsProbe,
            HttpsRequest::McpInit => Self::McpInit,
            HttpsRequest::McpList => Self::McpList,
            HttpsRequest::McpCall => Self::McpCall,
        }
    }
}

#[derive(Clone, Copy)]
#[repr(u64)]
pub enum EgressDenial {
    GuestOnly = 1,
}

#[derive(Clone, Copy)]
pub struct EgressRecord {
    pub caller: LaunchParent,
    pub operation: EgressOperation,
    pub denial: EgressDenial,
}

impl EgressRecord {
    pub fn encode(self) -> EncodedEgressRecord {
        [
            encode_caller(self.caller),
            (self.operation as u64).to_le_bytes(),
            (self.denial as u64).to_le_bytes(),
        ]
    }

    pub fn decode(record: &EncodedEgressRecord) -> Option<Self> {
        let [caller, operation, denial] = *record;
        Some(Self {
            caller: decode_caller(caller)?,
            operation: EgressOperation::from_code(u64::from_le_bytes(operation))?,
            denial: match u64::from_le_bytes(denial) {
                1 => EgressDenial::GuestOnly,
                _ => return None,
            },
        })
    }
}
