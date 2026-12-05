//! Measured logical checkpoints for paused Hosted goals.

use crate::broker::EffectKind;
use crate::events;
use crate::goals::{EgressPolicy, GoalId, GoalState, GoalSummary};
use crate::ledger::{self, EffectState, Reservation};
use crate::protocol::{random_id, valid_id, valid_sha256};
use crate::sandbox::{InputReceipt, InputState};
use crate::tool_ledger::{self, ToolReceipt};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io;

pub const CREATE_LEDGER: &str = "CREATE TABLE goal_checkpoints (
    goal_id TEXT PRIMARY KEY NOT NULL REFERENCES goals(id) ON DELETE CASCADE,
    checkpoint TEXT NOT NULL
) STRICT;";

const CHECKPOINT_VERSION: u16 = 1;
const INTERNAL_CHECKPOINT_VERSION: u16 = 2;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub version: u16,
    pub goal: GoalSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input: Option<InputReceipt>,
    pub model_operations: Vec<Reservation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_evidence_sha256: Option<String>,
    pub tool_operations: Vec<ToolReceipt>,
    pub event_sequence: i64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClaimState {
    Claimed,
    Consumed,
    Released,
    Cancelled,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Claim {
    pub id: String,
    pub state: ClaimState,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub sha256: String,
    pub manifest: Manifest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim: Option<Claim>,
    // The local ledger keeps the salt private from an exported checkpoint manifest.
    #[serde(skip)]
    model_nonce: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum CheckpointView {
    Manifest(Checkpoint),
    Protected {
        generation: u32,
        #[serde(skip_serializing_if = "Option::is_none")]
        claim: Option<Claim>,
        protected: bool,
    },
}

impl Manifest {
    pub fn required_input(&self) -> Option<&InputReceipt> {
        self.input
            .as_ref()
            .filter(|input| matches!(input.state, InputState::Issued | InputState::Discarded))
    }
}

pub fn capture(
    database: &Connection,
    goal: &GoalSummary,
    input: Option<&InputReceipt>,
    sandbox_sha256: Option<&str>,
) -> io::Result<Checkpoint> {
    let internal = goal.egress == EgressPolicy::Internal;
    let mut model_operations = ledger::list(database, &goal.id)?;
    let model_nonce = internal.then(random_id).transpose()?;
    let model_evidence_sha256 = if let Some(nonce) = model_nonce.as_deref() {
        let expected = model_evidence(nonce, &model_operations)?;
        hide_model_results(&mut model_operations);
        Some(expected)
    } else {
        None
    };
    let manifest = Manifest {
        version: if internal {
            INTERNAL_CHECKPOINT_VERSION
        } else {
            CHECKPOINT_VERSION
        },
        goal: goal.clone(),
        sandbox_sha256: sandbox_sha256.map(str::to_owned),
        input: input.cloned(),
        model_operations,
        model_evidence_sha256,
        tool_operations: tool_ledger::list(database, &goal.id)?,
        event_sequence: events::latest(database, &goal.id)?,
    };
    let checkpoint = Checkpoint {
        sha256: digest(&manifest)?,
        manifest,
        claim: None,
        model_nonce,
    };
    if !checkpoint.valid(&goal.id)? {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the current goal cannot be checkpointed",
        ));
    }
    Ok(checkpoint)
}

impl Checkpoint {
    pub fn view(self, show_protected: bool) -> CheckpointView {
        // An older Internal manifest embeds the raw model result in its digest.
        if !show_protected
            && self.manifest.goal.egress == EgressPolicy::Internal
            && self
                .manifest
                .model_operations
                .iter()
                .any(|effect| effect.result.is_some())
        {
            CheckpointView::Protected {
                generation: self
                    .manifest
                    .goal
                    .checkpoint_generation
                    .expect("validated checkpoint"),
                claim: self.claim,
                protected: true,
            }
        } else {
            CheckpointView::Manifest(self)
        }
    }

    pub fn model_agrees(&self, database: &Connection) -> io::Result<bool> {
        let mut operations = ledger::list(database, &self.manifest.goal.id)?;
        if let Some(nonce) = self.model_nonce.as_deref() {
            let evidence = model_evidence(nonce, &operations)?;
            if self.manifest.model_evidence_sha256.as_deref() != Some(evidence.as_str()) {
                return Ok(false);
            }
            hide_model_results(&mut operations);
        }
        Ok(self.manifest.model_operations == operations)
    }

    fn valid(&self, id: &GoalId) -> io::Result<bool> {
        let manifest = &self.manifest;
        let version_valid = match manifest.version {
            CHECKPOINT_VERSION => {
                self.model_nonce.is_none() && manifest.model_evidence_sha256.is_none()
            }
            INTERNAL_CHECKPOINT_VERSION => {
                manifest.goal.egress == EgressPolicy::Internal
                    && self.model_nonce.as_deref().is_some_and(valid_id)
                    && manifest
                        .model_evidence_sha256
                        .as_deref()
                        .is_some_and(valid_sha256)
                    && manifest
                        .model_operations
                        .iter()
                        .all(|effect| effect.result.is_none())
            }
            _ => false,
        };
        Ok(version_valid
            && &manifest.goal.id == id
            && manifest.goal.state == GoalState::Paused
            && !manifest.goal.egress.requires_volatile_state()
            && (manifest.goal.egress != EgressPolicy::Internal
                || manifest.goal.definition.is_some())
            && manifest
                .goal
                .checkpoint_generation
                .is_some_and(|generation| generation > 0)
            && manifest
                .input
                .as_ref()
                .is_none_or(|input| input.valid_for(id))
            && manifest.event_sequence >= 0
            && (manifest.goal.egress.permits_effect(EffectKind::Model)
                || manifest.model_operations.is_empty())
            && (manifest.goal.egress.permits_effect(EffectKind::Tool)
                || manifest.tool_operations.is_empty())
            && manifest
                .model_operations
                .iter()
                .all(|effect| effect.state != EffectState::Dispatched)
            && manifest
                .tool_operations
                .iter()
                .all(|effect| effect.state != EffectState::Dispatched)
            && self.claim.as_ref().is_none_or(|claim| valid_id(&claim.id))
            && self.sha256 == digest(manifest)?)
    }
}

fn digest(manifest: &Manifest) -> io::Result<String> {
    let mut hash = Sha256::new();
    hash.update(if manifest.version == INTERNAL_CHECKPOINT_VERSION {
        b"clavenar-hosted-checkpoint-v2\0"
    } else {
        b"clavenar-hosted-checkpoint-v1\0"
    });
    hash.update(serde_json::to_vec(manifest)?);
    Ok(format!("{:x}", hash.finalize()))
}

fn model_evidence(nonce: &str, operations: &[Reservation]) -> io::Result<String> {
    let mut hash = Sha256::new();
    hash.update(b"clavenar-hosted-checkpoint-model-v1\0");
    hash.update(nonce.as_bytes());
    hash.update(serde_json::to_vec(operations)?);
    Ok(format!("{:x}", hash.finalize()))
}

fn hide_model_results(operations: &mut [Reservation]) {
    for operation in operations {
        operation.result = None;
    }
}

pub fn claim(
    database: &Connection,
    goal: &GoalId,
    generation: u32,
    digest: &str,
) -> io::Result<Checkpoint> {
    let tx = database.unchecked_transaction().map_err(io::Error::other)?;
    let Some(mut checkpoint) = get(&tx, goal)? else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "checkpoint does not exist",
        ));
    };
    if checkpoint.sha256 != digest
        || checkpoint.manifest.goal.checkpoint_generation != Some(generation)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "checkpoint identity differs",
        ));
    }
    if checkpoint
        .claim
        .as_ref()
        .is_none_or(|claim| claim.state == ClaimState::Released)
    {
        checkpoint.claim = Some(Claim {
            id: crate::protocol::random_id()?,
            state: ClaimState::Claimed,
        });
        save(&tx, &checkpoint)?;
    }
    tx.commit().map_err(io::Error::other)?;
    Ok(checkpoint)
}

pub fn release(
    database: &Connection,
    goal: &GoalId,
    generation: u32,
    id: &str,
) -> io::Result<Checkpoint> {
    let tx = database.unchecked_transaction().map_err(io::Error::other)?;
    let Some(mut checkpoint) = get(&tx, goal)? else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "checkpoint does not exist",
        ));
    };
    let Some(claim) = checkpoint.claim.as_mut().filter(|claim| claim.id == id) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "checkpoint claim differs",
        ));
    };
    if checkpoint.manifest.goal.checkpoint_generation != Some(generation)
        || !matches!(claim.state, ClaimState::Claimed | ClaimState::Released)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "checkpoint claim is no longer available",
        ));
    }
    claim.state = ClaimState::Released;
    save(&tx, &checkpoint)?;
    tx.commit().map_err(io::Error::other)?;
    Ok(checkpoint)
}

pub fn cancel_pending(database: &Connection, goal: &GoalId) -> io::Result<()> {
    if let Some(mut checkpoint) = get(database, goal)?
        && let Some(claim) = checkpoint.claim.as_mut()
        && claim.state == ClaimState::Claimed
    {
        claim.state = ClaimState::Cancelled;
        save(database, &checkpoint)?;
    }
    Ok(())
}

pub fn save(database: &Connection, checkpoint: &Checkpoint) -> io::Result<()> {
    database
        .execute(
            "INSERT INTO goal_checkpoints(goal_id,checkpoint,model_nonce) VALUES (?1,?2,?3)
             ON CONFLICT(goal_id) DO UPDATE SET checkpoint=excluded.checkpoint,model_nonce=excluded.model_nonce",
            params![
                checkpoint.manifest.goal.id.as_str(),
                serde_json::to_string(checkpoint)?,
                checkpoint.model_nonce
            ],
        )
        .map_err(io::Error::other)?;
    Ok(())
}

pub fn get(database: &Connection, goal: &GoalId) -> io::Result<Option<Checkpoint>> {
    let stored: Option<(String, Option<String>)> = database
        .query_row(
            "SELECT checkpoint,model_nonce FROM goal_checkpoints WHERE goal_id=?1",
            [goal.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(io::Error::other)?;
    let Some((text, model_nonce)) = stored else {
        return Ok(None);
    };
    let mut checkpoint: Checkpoint = serde_json::from_str(&text)?;
    checkpoint.model_nonce = model_nonce;
    if !checkpoint.valid(goal)? {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "stored checkpoint digest differs",
        ));
    }
    Ok(Some(checkpoint))
}
