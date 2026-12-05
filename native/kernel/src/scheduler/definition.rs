use clv_abi::RequestKind;
use clv_abi::agent::{
    DefinitionId, EncodedDefinitionPin, FIND_GREETING_V1, FIND_GREETING_V2, FIND_GREETING_V3,
    FIND_GREETING_V4, FIND_GREETING_V5, FIND_GREETING_V6, FIND_GREETING_V7, FIND_GREETING_V8,
    FIND_GREETING_V9, ORGANIZE_FILE_V1, ORGANIZE_FILE_V2, ORGANIZE_FILE_V3, ORGANIZE_FILE_V4,
    ORGANIZE_FILE_V5,
};

use crate::ipc::{Message, MessageKind};

pub(super) const FIND_GREETING_V2_PIN: &EncodedDefinitionPin =
    include_bytes!(concat!(env!("OUT_DIR"), "/find-greeting-v2.pin"));
pub(super) const FIND_GREETING_V7_PIN: &EncodedDefinitionPin =
    include_bytes!(concat!(env!("OUT_DIR"), "/find-greeting-v7.pin"));
pub(super) const ORGANIZE_FILE_V4_ACTION: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/organize-file-v4.action"));
pub(super) const ORGANIZE_FILE_V5_ACTION: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/organize-file-v5.action"));

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct AgentBinding {
    pub(super) handle: usize,
    pub(super) definition: Option<&'static EncodedDefinitionPin>,
}

impl AgentBinding {
    pub(super) fn resolve(
        handle: usize,
        program: usize,
        request: Option<&Message>,
        pinned_external: bool,
    ) -> Option<Self> {
        let mut definition = None;
        if let Some(message) = request
            && let MessageKind::Request(kind) = message.kind
        {
            let id = DefinitionId::from_request(kind, message.bytes(false)).filter(|id| {
                // The owner pins an external agent's boot ELF before it can use these definitions.
                program == id.intent.program() as usize
                    || (pinned_external
                        && kind == RequestKind::PlanDefinition
                        && matches!(
                            *id,
                            FIND_GREETING_V2
                                | FIND_GREETING_V7
                                | ORGANIZE_FILE_V4
                                | ORGANIZE_FILE_V5
                        ))
            });
            definition = match id {
                Some(FIND_GREETING_V1) => Some(include_bytes!(concat!(
                    env!("OUT_DIR"),
                    "/find-greeting-v1.pin"
                ))),
                Some(FIND_GREETING_V2) => Some(FIND_GREETING_V2_PIN),
                Some(FIND_GREETING_V3) => Some(include_bytes!(concat!(
                    env!("OUT_DIR"),
                    "/find-greeting-v3.pin"
                ))),
                Some(FIND_GREETING_V4) => Some(include_bytes!(concat!(
                    env!("OUT_DIR"),
                    "/find-greeting-v4.pin"
                ))),
                Some(FIND_GREETING_V5) => Some(include_bytes!(concat!(
                    env!("OUT_DIR"),
                    "/find-greeting-v5.pin"
                ))),
                Some(FIND_GREETING_V6) => Some(include_bytes!(concat!(
                    env!("OUT_DIR"),
                    "/find-greeting-v6.pin"
                ))),
                Some(FIND_GREETING_V7) => Some(FIND_GREETING_V7_PIN),
                Some(FIND_GREETING_V8) => Some(include_bytes!(concat!(
                    env!("OUT_DIR"),
                    "/find-greeting-v8.pin"
                ))),
                Some(FIND_GREETING_V9) => Some(include_bytes!(concat!(
                    env!("OUT_DIR"),
                    "/find-greeting-v9.pin"
                ))),
                Some(ORGANIZE_FILE_V1) => Some(include_bytes!(concat!(
                    env!("OUT_DIR"),
                    "/organize-file-v1.pin"
                ))),
                Some(ORGANIZE_FILE_V2) => Some(include_bytes!(concat!(
                    env!("OUT_DIR"),
                    "/organize-file-v2.pin"
                ))),
                Some(ORGANIZE_FILE_V3) => Some(include_bytes!(concat!(
                    env!("OUT_DIR"),
                    "/organize-file-v3.pin"
                ))),
                Some(ORGANIZE_FILE_V4) => Some(include_bytes!(concat!(
                    env!("OUT_DIR"),
                    "/organize-file-v4.pin"
                ))),
                Some(ORGANIZE_FILE_V5) => Some(include_bytes!(concat!(
                    env!("OUT_DIR"),
                    "/organize-file-v5.pin"
                ))),
                _ => None,
            };
            if definition.is_none() && kind == RequestKind::PlanDefinition {
                // An explicit revision must resolve before this agent can be admitted.
                return None;
            }
        }
        Some(Self { handle, definition })
    }
}
