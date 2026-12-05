//! A measured summary of an owned, closed goal.

use crate::broker::EffectKind;
use crate::cgroup::ResourceUsage;
use crate::checkpoint::{Checkpoint, ClaimState};
use crate::definitions::PlanAction;
use crate::events::{self, EventLog, EventQuery};
use crate::goals::{EgressPolicy, GoalId, GoalState, GoalSummary};
use crate::ledger::{self, EffectState, Reservation};
use crate::publication::{self, Publication};
use crate::reflex::{self, Watch};
use crate::sandbox::{InputReceipt, InputState};
use crate::tool_ledger::{self, ToolReceipt};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::io;

const AUDIT_VERSION: u16 = 1;
const INTERNAL_AUDIT_VERSION: u16 = 2;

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub generation: u32,
    pub claim: Option<ClaimState>,
}

impl From<Checkpoint> for CheckpointAudit {
    fn from(checkpoint: Checkpoint) -> Self {
        Self {
            sha256: (checkpoint.manifest.goal.egress != EgressPolicy::Internal)
                .then_some(checkpoint.sha256),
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

#[derive(Serialize)]
pub struct VerifiedAudit<'a> {
    pub goal: &'a GoalId,
    pub audit_sha256: &'a str,
    pub model_operations: usize,
    pub tool_operations: usize,
}

#[derive(Serialize)]
pub struct VerifiedSource<'a> {
    goal: &'a GoalId,
    audit_sha256: &'a str,
    source_goal: &'a GoalId,
    source_audit_sha256: &'a str,
    source_review_sha256: &'a str,
    input_sha256: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    archive_manifest_sha256: Option<&'a str>,
}

impl Packet {
    pub fn verify(&self, expected: Option<&str>) -> io::Result<VerifiedAudit<'_>> {
        let record = &self.record;
        let version_valid = match record.version {
            AUDIT_VERSION => record
                .checkpoint
                .as_ref()
                .is_none_or(|checkpoint| checkpoint.sha256.is_some()),
            INTERNAL_AUDIT_VERSION => {
                record.goal.egress == EgressPolicy::Internal
                    && record
                        .checkpoint
                        .as_ref()
                        .is_none_or(|checkpoint| checkpoint.sha256.is_none())
            }
            _ => false,
        };
        let publication_valid = match &record.publication {
            Some(publication) if !record.goal.egress.protects_result() => {
                publication.validates(&record.goal.id)?
                    && publication.scope.module_sha256 == record.goal.module_sha256
                    && publication
                        .scope
                        .input_publication
                        .as_ref()
                        .is_none_or(|source| {
                            record.input.as_ref().is_some_and(|input| {
                                input.state == InputState::Dispatched
                                    && input.publication.as_ref() == Some(source)
                                    && publication.scope.input_sha256.as_ref()
                                        == Some(&input.sha256)
                            })
                        })
                    && record.output.as_ref().is_some_and(|output| {
                        publication.scope.output_sha256 == output.sha256
                            && usize::from(publication.scope.bytes) == output.bytes
                    })
            }
            Some(_) => false,
            None => true,
        };
        if !version_valid
            || record.goal.state != GoalState::Closed
            || record.goal.egress.requires_volatile_state()
            || record.goal.egress == EgressPolicy::Internal && record.goal.definition.is_none()
            || self.sha256 != digest(record)?
            || expected.is_some_and(|expected| self.sha256 != expected)
            || record
                .input
                .as_ref()
                .is_some_and(|input| !input.valid_for(&record.goal.id))
            || !record.effects_valid()
            || !record.machine_valid()
            || !publication_valid
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the Hosted audit failed verification",
            ));
        }
        Ok(VerifiedAudit {
            goal: &record.goal.id,
            audit_sha256: &self.sha256,
            model_operations: record.model_operations.len(),
            tool_operations: record.tool_operations.len(),
        })
    }
}

impl Packet {
    pub fn verify_source<'a>(
        &'a self,
        expected: &str,
        source: &'a Self,
        expected_source: &str,
    ) -> io::Result<VerifiedSource<'a>> {
        self.verify(Some(expected))?;
        source.verify(Some(expected_source))?;
        let bad_link = || {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "the dispatched input differs from the source audit's published result",
            )
        };
        let input = self
            .record
            .input
            .as_ref()
            .filter(|input| input.state == InputState::Dispatched)
            .ok_or_else(bad_link)?;
        let publication = source
            .record
            .publication
            .as_ref()
            .filter(|receipt| input.matches_publication(receipt))
            .ok_or_else(bad_link)?;
        Ok(VerifiedSource {
            goal: &self.record.goal.id,
            audit_sha256: &self.sha256,
            source_goal: &source.record.goal.id,
            source_audit_sha256: &source.sha256,
            source_review_sha256: &publication.review_sha256,
            input_sha256: &input.sha256,
            archive_manifest_sha256: input
                .publication
                .as_ref()
                .and_then(|origin| origin.archive_manifest_sha256.as_deref()),
        })
    }
}

impl VerifiedSource<'_> {
    pub fn verify_archive(
        &self,
        directory: &std::path::Path,
        upstream: &Packet,
        backup_pin: Option<&str>,
    ) -> io::Result<()> {
        let missing = || {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "the input has no audited archive proof",
            )
        };
        let pin = self.archive_manifest_sha256.ok_or_else(missing)?;
        if self.source_audit_sha256 != upstream.sha256 {
            return Err(missing());
        }
        let receipt = upstream.record.publication.as_ref().ok_or_else(missing)?;
        crate::backup::verify_publication(directory, backup_pin.unwrap_or(pin), pin, receipt)
    }
}

impl Record {
    fn machine_valid(&self) -> bool {
        let Some(machine) = &self.goal.machine else {
            return true;
        };
        let valid_input = if self.goal.egress == EgressPolicy::Confidential {
            machine.classification == Some(EgressPolicy::Confidential)
                && self.input.as_ref().is_some_and(|input| {
                    input.state == InputState::Dispatched
                        && machine.confidential_input_sha256.as_deref()
                            == Some(input.sha256.as_str())
                })
        } else {
            machine.classification.is_none() && self.input.is_none()
        };
        self.goal.outcome == Some(GoalState::Succeeded)
            && self.goal.worker_sha256.is_some()
            && self.goal.module_sha256.is_some()
            && self.goal.sandbox_sha256.is_some()
            && valid_input
            && self.model_operations.is_empty()
            && self.tool_operations.is_empty()
            && self
                .output
                .as_ref()
                .is_some_and(|output| machine.validates(&output.sha256, output.bytes))
    }

    fn effects_valid(&self) -> bool {
        if !self.goal.egress.permits_effect(EffectKind::Model) && !self.model_operations.is_empty()
            || !self.goal.egress.permits_effect(EffectKind::Tool)
                && !self.tool_operations.is_empty()
        {
            return false;
        }
        let pin = self
            .goal
            .definition
            .as_ref()
            .map(|definition| definition.sha256.as_str());
        let mut model_ids = BTreeSet::new();
        let models_valid = self.model_operations.len() <= 8
            && self.model_operations.iter().all(|effect| {
                model_ids.insert(effect.request_id.as_str())
                    && crate::protocol::valid_id(&effect.request_id)
                    && pin == Some(effect.definition_sha256.as_str())
                    && effect.reserved_tokens > 0
                    && match effect.state {
                        EffectState::Completed | EffectState::Failed
                            if self.version == INTERNAL_AUDIT_VERSION =>
                        {
                            effect.result.is_none()
                                && effect
                                    .charged_tokens
                                    .is_some_and(|count| count <= effect.reserved_tokens)
                        }
                        EffectState::Completed | EffectState::Failed => {
                            effect.result.is_some_and(|result| {
                                let counted = result.tokens();
                                result.action.is_some() == (effect.state == EffectState::Completed)
                                    && counted == effect.charged_tokens
                                    && counted.is_some_and(|count| count <= effect.reserved_tokens)
                            })
                        }
                        EffectState::Cancelled => {
                            effect.charged_tokens == Some(0) && effect.result.is_none()
                        }
                        EffectState::Unknown => {
                            effect.charged_tokens.is_none() && effect.result.is_none()
                        }
                        _ => false,
                    }
            });
        let mut tool_ids = BTreeSet::new();
        let mut plan_ids = BTreeSet::new();
        models_valid
            && self.tool_operations.len() <= 8
            && self.tool_operations.iter().all(|effect| {
                tool_ids.insert(effect.request_id.as_str())
                    && plan_ids.insert(effect.plan_id.as_str())
                    && crate::protocol::valid_id(&effect.request_id)
                    && pin == Some(effect.definition_sha256.as_str())
                    && self.model_operations.iter().any(|plan| {
                        plan.request_id == effect.plan_id
                            && plan.state == EffectState::Completed
                            && plan.result.and_then(|result| result.action)
                                == Some(PlanAction::Search)
                    })
                    && match effect.state {
                        EffectState::Completed => {
                            effect.charged_calls == Some(1)
                                && effect.result_sha256.as_deref().is_some_and(|hash| {
                                    hash.len() == 64
                                        && crate::protocol::decode_hex(hash, 32).is_some()
                                })
                        }
                        EffectState::Failed => {
                            matches!(effect.charged_calls, Some(0 | 1))
                                && effect.result_sha256.is_none()
                        }
                        EffectState::Cancelled => {
                            effect.charged_calls == Some(0) && effect.result_sha256.is_none()
                        }
                        EffectState::Unknown => {
                            effect.charged_calls.is_none() && effect.result_sha256.is_none()
                        }
                        _ => false,
                    }
            })
    }
}

pub fn collect(
    database: &Connection,
    mut goal: GoalSummary,
    input: Option<InputReceipt>,
    output: Option<&[u8]>,
    usage: Option<ResourceUsage>,
    checkpoint: Option<Checkpoint>,
) -> io::Result<Packet> {
    goal.hide_protected_completion();
    let id = &goal.id;
    let internal = goal.egress == EgressPolicy::Internal;
    let mut model_operations = ledger::list(database, id)?;
    if internal {
        for operation in &mut model_operations {
            operation.result = None;
        }
    }
    let record = Record {
        version: if internal {
            INTERNAL_AUDIT_VERSION
        } else {
            AUDIT_VERSION
        },
        input,
        output: output.map(|bytes| Output {
            bytes: bytes.len(),
            sha256: sha256(bytes),
        }),
        usage,
        publication: publication::get(database, id)?,
        model_operations,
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
    hash.update(if record.version == INTERNAL_AUDIT_VERSION {
        b"clavenar-hosted-audit-v2\0"
    } else {
        b"clavenar-hosted-audit-v1\0"
    });
    hash.update(serde_json::to_vec(record)?);
    Ok(format!("{:x}", hash.finalize()))
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
