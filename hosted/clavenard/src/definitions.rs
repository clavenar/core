//! Versioned agent definitions approved by the local Hosted operator.

use crate::sandbox::read_regular;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io;
use std::path::Path;

pub const OLLAMA_PROMPT_TOKENS: u32 = 2048;
pub const OLLAMA_GENERATION_TOKENS: u32 = 32;

pub const MCP_TOOL_ID: &str = "text.search@1";
pub const MCP_PROTOCOL: &str = "2025-11-25";
const MAX_TOOL_CALLS: u8 = 4;

const MAX_FILE_BYTES: u64 = 8192;
const MAX_DEFINITIONS: usize = 8;
const MAX_NAME: usize = 32;
const MAX_MODEL_TOKENS: u32 = 8192;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DefinitionPin {
    pub name: String,
    pub sha256: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
pub enum Workflow {
    #[serde(rename = "find-greeting@2")]
    FindGreetingV2,
}

impl Workflow {
    pub fn name(self) -> &'static str {
        match self {
            Self::FindGreetingV2 => "find-greeting@2",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PlanAction {
    Search,
    Skip,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ModelResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<PlanAction>,
    pub prompt_tokens: u32,
    pub generation_tokens: u32,
}

impl ModelResult {
    pub fn tokens(&self) -> Option<u32> {
        self.prompt_tokens.checked_add(self.generation_tokens)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Provider {
    Mock {
        action: PlanAction,
        prompt_tokens: u32,
        generation_tokens: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request_cost_usd_micros: Option<u64>,
    },
    OllamaLocal {
        model: String,
        port: u16,
    },
}

impl Provider {
    pub fn mock_result(&self) -> Option<ModelResult> {
        match *self {
            Self::Mock {
                action,
                prompt_tokens,
                generation_tokens,
                ..
            } => Some(ModelResult {
                action: Some(action),
                prompt_tokens,
                generation_tokens,
            }),
            Self::OllamaLocal { .. } => None,
        }
    }

    pub fn required_tokens(&self) -> Option<u32> {
        match self {
            Self::Mock { .. } => self.mock_result()?.tokens(),
            Self::OllamaLocal { model, port }
                if *port > 0 && !model.is_empty() && model.len() <= 128
                    && model.bytes().all(|byte| matches!(byte, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'_' | b':' | b'-')) =>
                Some(OLLAMA_PROMPT_TOKENS + OLLAMA_GENERATION_TOKENS),
            Self::OllamaLocal { .. } => None,
        }
    }

    pub fn request_cost_usd_micros(&self) -> Option<u64> {
        match self {
            Self::Mock {
                request_cost_usd_micros,
                ..
            } => *request_cost_usd_micros,
            Self::OllamaLocal { .. } => None,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ToolProfile {
    pub tool: String,
    pub protocol: String,
    pub port: u16,
    pub calls: u8,
}

impl ToolProfile {
    fn valid(&self) -> bool {
        self.tool == MCP_TOOL_ID
            && self.protocol == MCP_PROTOCOL
            && self.port > 0
            && (1..=MAX_TOOL_CALLS).contains(&self.calls)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DefinitionInfo {
    pub pin: DefinitionPin,
    pub workflow: Workflow,
    pub model_tokens: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<Provider>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp: Option<ToolProfile>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Definition {
    name: String,
    workflow: Workflow,
    model_tokens: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    provider: Option<Provider>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mcp: Option<ToolProfile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: u16,
    agents: Vec<Definition>,
}

#[derive(Default)]
pub struct Definitions {
    entries: BTreeMap<String, DefinitionInfo>,
}

impl Definitions {
    pub fn load(path: &Path) -> io::Result<Self> {
        let document: Document = serde_json::from_slice(&read_regular(path, MAX_FILE_BYTES)?)?;
        if document.version != 1
            || document.agents.is_empty()
            || document.agents.len() > MAX_DEFINITIONS
        {
            return Err(invalid_definitions());
        }
        let mut entries = BTreeMap::new();
        for agent in document.agents {
            if agent.name.is_empty()
                || agent.name.len() > MAX_NAME
                || !agent
                    .name
                    .bytes()
                    .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-'))
                || !(1..=MAX_MODEL_TOKENS).contains(&agent.model_tokens)
                || agent.provider.as_ref().is_some_and(|provider| {
                    provider
                        .required_tokens()
                        .is_none_or(|tokens| !(1..=agent.model_tokens).contains(&tokens))
                })
                || agent
                    .mcp
                    .as_ref()
                    .is_some_and(|profile| !profile.valid() || agent.provider.is_none())
            {
                return Err(invalid_definitions());
            }
            let canonical = serde_json::to_vec(&agent)?;
            let info = DefinitionInfo {
                pin: DefinitionPin {
                    name: agent.name.clone(),
                    sha256: format!("{:x}", Sha256::digest(canonical)),
                },
                workflow: agent.workflow,
                model_tokens: agent.model_tokens,
                provider: agent.provider,
                mcp: agent.mcp,
            };
            if entries.insert(agent.name, info).is_some() {
                return Err(invalid_definitions());
            }
        }
        Ok(Self { entries })
    }

    pub fn list(&self) -> Vec<DefinitionInfo> {
        self.entries.values().cloned().collect()
    }

    pub fn lookup(&self, pin: &DefinitionPin) -> Option<&DefinitionInfo> {
        self.entries
            .get(&pin.name)
            .filter(|entry| &entry.pin == pin)
    }
}

fn invalid_definitions() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid versioned agent definitions",
    )
}
