//! Versioned agent definitions approved by the local Hosted operator.

use crate::sandbox::read_regular;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io;
use std::path::Path;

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

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DefinitionInfo {
    pub pin: DefinitionPin,
    pub workflow: Workflow,
    pub model_tokens: u32,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Definition {
    name: String,
    workflow: Workflow,
    model_tokens: u32,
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
