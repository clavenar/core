//! A measured summary of an owned, closed goal.

use crate::cgroup::ResourceUsage;
use crate::checkpoint::{Checkpoint, ClaimState};
use crate::events::{self, EventLog, EventQuery};
use crate::goals::GoalSummary;
use crate::ledger::{self, EffectState, Reservation};
use crate::publication::{self, Publication};
use crate::reflex::{self, Watch};
use crate::sandbox::InputReceipt;
use crate::tool_ledger::{self, ToolReceipt};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Output {
    pub bytes: usize,
    pub sha256: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ToolAudit {
    pub request_id: String,
    pub plan_id: String,
    pub definition_sha256: String,
    pub state: EffectState,
    pub charged_calls: Option<u8>,
    pub result_sha256: Option<String>,
}

impl From<ToolReceipt> for ToolAudit {
    fn from(receipt: ToolReceipt) -> Self {
        Self {
            request_id: receipt.request_id,
            plan_id: receipt.plan_id,
            definition_sha256: receipt.definition_sha256,
            state: receipt.state,
            charged_calls: receipt.charged_calls,
            result_sha256: receipt
                .result
                .and_then(|result| result.text)
                .map(|text| sha256(text.as_bytes())),
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointAudit {
    pub sha256: String,
    pub generation: u32,
    pub claim: Option<ClaimState>,
}

impl From<Checkpoint> for CheckpointAudit {
    fn from(checkpoint: Checkpoint) -> Self {
        Self {
            sha256: checkpoint.sha256,
            generation: checkpoint
                .manifest
                .goal
                .checkpoint_generation
                .expect("validated checkpoint"),
            claim: checkpoint.claim.map(|claim| claim.state),
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub version: u16,
    pub goal: GoalSummary,
    pub input: Option<InputReceipt>,
    pub output: Option<Output>,
    pub usage: Option<ResourceUsage>,
    pub publication: Option<Publication>,
    pub model_operations: Vec<Reservation>,
    pub tool_operations: Vec<ToolAudit>,
    pub events: EventLog,
    pub watch: Option<Watch>,
    pub checkpoint: Option<CheckpointAudit>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Packet {
    pub sha256: String,
    pub record: Record,
}

pub fn collect(
    database: &Connection,
    goal: GoalSummary,
    input: Option<InputReceipt>,
    output: Option<&[u8]>,
    usage: Option<ResourceUsage>,
    checkpoint: Option<Checkpoint>,
) -> io::Result<Packet> {
    let id = &goal.id;
    let record = Record {
        version: 1,
        input,
        output: output.map(|bytes| Output {
            bytes: bytes.len(),
            sha256: sha256(bytes),
        }),
        usage,
        publication: publication::get(database, id)?,
        model_operations: ledger::list(database, id)?,
        tool_operations: tool_ledger::list(database, id)?
            .into_iter()
            .map(ToolAudit::from)
            .collect(),
        events: events::log(database, id, &EventQuery::default())?,
        watch: reflex::get(database, id)?,
        checkpoint: checkpoint.map(CheckpointAudit::from),
        goal,
    };
    Ok(Packet {
        sha256: digest(&record)?,
        record,
    })
}

fn digest(record: &Record) -> io::Result<String> {
    let mut hash = Sha256::new();
    hash.update(b"clavenar-hosted-audit-v1\0");
    hash.update(serde_json::to_vec(record)?);
    Ok(format!("{:x}", hash.finalize()))
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
