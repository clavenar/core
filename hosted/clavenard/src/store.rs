//! Durable owner-bound goal records in a private local SQLite database.

use crate::audit::{self, Packet};
use crate::broker::{ActiveEffect, EffectKind, ProviderOutcome};
use crate::cgroup::{DomainIdentity, ResourceUsage};
use crate::checkpoint::{self, Checkpoint};
use crate::definitions::ModelResult;
use crate::events::{self, EventCategory, EventLog, EventQuery};
use crate::goals::{
    EgressPolicy, GoalHierarchy, GoalId, GoalState, GoalSummary, MAX_GOALS, measured_charge,
};
use crate::ledger::{self, Dispatch, ModelBudget, ModelLimits, Reservation, ReserveError};
use crate::local::{ensure_private_directory, lock_directory, open_private_file};
use crate::process::OUTPUT_LIMIT;
use crate::protocol::{ErrorCode, valid_sha256};
use crate::publication::{self, Publication, PublicationRoot, PublicationState};
use crate::reflex::{self, ActionState, GrantObservation, Metrics, Rule, Watch, WatchChange};
use crate::sandbox::{InputReceipt, InputState, valid_workspace_bytes};
use crate::tool_ledger::{self, ToolBudget, ToolReceipt, ToolResult};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::Duration;

pub const APPLICATION_ID: u32 = u32::from_be_bytes(*b"CLV1");
// Version 38 retains the owner's Linux workspace quota in the goal summary.
pub const SCHEMA_VERSION: u32 = 38;

pub struct StoredGoal {
    pub summary: GoalSummary,
    pub output: Option<Vec<u8>>,
    pub input: Option<InputReceipt>,
    pub usage: Option<ResourceUsage>,
}

#[derive(Eq, PartialEq)]
pub struct StoredWorkerOutcome {
    pub summary: GoalSummary,
    pub output: Option<Vec<u8>>,
    pub usage: Option<ResourceUsage>,
}

impl StoredWorkerOutcome {
    fn validate(&self, admitted: &GoalSummary) -> io::Result<()> {
        let state = self.summary.state;
        let mut expected = admitted.clone();
        expected.state = state;
        expected.outcome = Some(state);
        expected.exit_code = self.summary.exit_code;
        expected.machine.clone_from(&self.summary.machine);
        let valid_result = match state {
            GoalState::Succeeded => expected.exit_code == Some(0) && self.output.is_some(),
            GoalState::Failed => expected.exit_code != Some(0),
            GoalState::CpuLimit
            | GoalState::MemoryLimit
            | GoalState::TimedOut
            | GoalState::OutputLimit
            | GoalState::Cancelled => expected.exit_code.is_none() && self.output.is_none(),
            _ => false,
        };
        let valid_machine = self.summary.machine.as_ref().is_none_or(|machine| {
            state == GoalState::Succeeded
                && machine.classification
                    == self
                        .summary
                        .egress
                        .protects_result()
                        .then_some(self.summary.egress)
                && self.output.as_ref().is_some_and(|output| {
                    machine.validates(&format!("{:x}", Sha256::digest(output)), output.len())
                })
        });
        if admitted.state != GoalState::Running
            || expected != self.summary
            || !valid_result
            || !valid_machine
            || self
                .output
                .as_ref()
                .is_some_and(|output| output.len() > OUTPUT_LIMIT)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid staged worker outcome",
            ));
        }
        Ok(())
    }
}

pub struct Store {
    connection: Connection,
    directory: File,
    _lock: File,
}

impl Store {
    pub fn open(directory: &Path) -> io::Result<Self> {
        ensure_private_directory(directory)?;
        let lock = lock_directory(directory, "state.lock")?;
        let directory_fd = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(directory)?;
        let path = directory.join("goals.sqlite3");
        open_private_file(&path)?;
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let mut connection = Connection::open_with_flags(path, flags).map_err(io::Error::other)?;
        connection
            .busy_timeout(Duration::from_millis(200))
            .map_err(io::Error::other)?;
        connection
            .execute_batch(
                "PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;",
            )
            .map_err(io::Error::other)?;
        initialize(&mut connection).map_err(io::Error::other)?;
        let tx = connection.transaction().map_err(io::Error::other)?;
        ledger::recover_unconfirmed(&tx).map_err(io::Error::other)?;
        tool_ledger::recover_unconfirmed(&tx).map_err(io::Error::other)?;
        tx.commit().map_err(io::Error::other)?;
        Ok(Self {
            connection,
            directory: directory_fd,
            _lock: lock,
        })
    }

    pub fn recovered_publication(
        &self,
        expected: &str,
        receipt: &Publication,
    ) -> io::Result<Vec<u8>> {
        crate::backup::recovered_publication(&self.directory, expected, receipt)
    }

    pub fn load(&self, owner: libc::uid_t) -> io::Result<Vec<StoredGoal>> {
        let mut statement = self
            .connection
            .prepare(
                "SELECT id, owner, summary, output, usage, input FROM goals ORDER BY id LIMIT ?1",
            )
            .map_err(io::Error::other)?;
        let mut rows = statement
            .query(params![(MAX_GOALS + 1) as i64])
            .map_err(io::Error::other)?;
        let mut goals = Vec::new();
        while let Some(row) = rows.next().map_err(io::Error::other)? {
            let id: String = row.get(0).map_err(io::Error::other)?;
            let stored_owner: u32 = row.get(1).map_err(io::Error::other)?;
            let summary: String = row.get(2).map_err(io::Error::other)?;
            let summary: GoalSummary = serde_json::from_str(&summary)?;
            if summary.egress.requires_volatile_state() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "a Secret goal requires volatile state",
                ));
            }
            if stored_owner != owner
                || id != summary.id.as_str()
                || goals.len() == MAX_GOALS
                || summary.egress == EgressPolicy::Internal && summary.definition.is_none()
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid owner or goal record in Hosted state",
                ));
            }
            if summary.workspace_bytes.is_some_and(|bytes| {
                !valid_workspace_bytes(bytes)
                    || !summary.sandbox_sha256.as_deref().is_some_and(valid_sha256)
                    || matches!(summary.hierarchy, Some(GoalHierarchy::Supervisor { .. }))
                    || summary.machine.is_some()
            }) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid stored Linux workspace quota",
                ));
            }
            if !summary.egress.is_grant_controlled() {
                let (model, tool): (bool, bool) = self
                    .connection
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM model_operations WHERE goal_id=?1),
                                EXISTS(SELECT 1 FROM tool_operations WHERE goal_id=?1)",
                        [&id],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .map_err(io::Error::other)?;
                if model && !summary.egress.permits_effect(EffectKind::Model)
                    || tool && !summary.egress.permits_effect(EffectKind::Tool)
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        if summary.egress == EgressPolicy::Offline {
                            "offline goal contains stored provider effects"
                        } else {
                            "stored provider effects violate the goal's egress policy"
                        },
                    ));
                }
            }
            if summary.model_cost.is_some()
                && (summary.definition.is_none()
                    || !summary.egress.permits_effect(EffectKind::Model))
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid stored model cost policy",
                ));
            }
            if (summary.model_token_ceiling.is_some()
                || summary.inference_request_ceiling.is_some()
                || summary.model_cost.is_some())
                && self
                    .model_budget(
                        &summary.id,
                        ModelLimits {
                            tokens: summary.model_token_ceiling,
                            requests: summary.inference_request_ceiling,
                            cost: summary.model_cost,
                        },
                    )?
                    .exceeds_limits()
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "stored model operations exceed their owner ceilings",
                ));
            }
            if let Some(limit) = summary.tool_call_ceiling {
                let budget = self.tool_budget(&summary.id, Some(limit))?;
                if budget
                    .charged_calls
                    .checked_add(budget.held_calls)
                    .is_none_or(|used| used > u32::from(limit))
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "stored tool operations exceed their owner call ceiling",
                    ));
                }
            }
            let output: Option<Vec<u8>> = row.get(3).map_err(io::Error::other)?;
            let usage_json: Option<String> = row.get(4).map_err(io::Error::other)?;
            let usage = usage_json
                .as_deref()
                .map(serde_json::from_str)
                .transpose()?;
            if output
                .as_ref()
                .is_some_and(|bytes| bytes.len() > OUTPUT_LIMIT)
                || matches!(summary.state, GoalState::Ready | GoalState::Running)
                    && (output.is_some() || usage.is_some())
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid stored worker outcome",
                ));
            }
            let input_json: Option<String> = row.get(5).map_err(io::Error::other)?;
            let input: Option<InputReceipt> = input_json
                .as_deref()
                .map(serde_json::from_str)
                .transpose()?;
            if input
                .as_ref()
                .is_some_and(|receipt| !receipt.valid_for(&summary.id))
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid stored input receipt",
                ));
            }
            if let Some(input) = &input
                && let Some(source) = &input.publication
            {
                let current = publication::get(&self.connection, &source.goal_id)?;
                if current.is_some_and(|receipt| !input.matches_publication(&receipt)) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "stored input differs from its original publication",
                    ));
                }
            }
            goals.push(StoredGoal {
                summary,
                output,
                input,
                usage,
            });
        }
        crate::goals::validate_inventory(&goals)?;
        Ok(goals)
    }

    pub fn worker_domain(&self, id: &GoalId) -> io::Result<Option<DomainIdentity>> {
        let record: Option<String> = self
            .connection
            .query_row(
                "SELECT identity FROM worker_domains WHERE goal_id=?1",
                [id.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(io::Error::other)?;
        record
            .as_deref()
            .map(serde_json::from_str)
            .transpose()
            .map_err(io::Error::other)
    }

    pub fn admit(
        &self,
        owner: libc::uid_t,
        summary: &GoalSummary,
        input: Option<&InputReceipt>,
        domain: Option<&DomainIdentity>,
    ) -> io::Result<()> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(io::Error::other)?;
        update_summary(&tx, owner, summary, input)?;
        if let Some(domain) = domain {
            tx.execute(
                "INSERT INTO worker_domains(goal_id,identity) VALUES (?1,?2)",
                params![summary.id.as_str(), serde_json::to_string(domain)?],
            )
            .map_err(io::Error::other)?;
        }
        tx.commit().map_err(io::Error::other)
    }

    pub fn insert(
        &self,
        owner: libc::uid_t,
        summary: &GoalSummary,
        input: Option<&InputReceipt>,
        supervisor: Option<&GoalSummary>,
    ) -> io::Result<()> {
        let text = serde_json::to_string(summary)?;
        let input = input.map(serde_json::to_string).transpose()?;
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(io::Error::other)?;
        if let Some(supervisor) = supervisor {
            update_supervisor(&tx, owner, supervisor)?;
        }
        let changed = tx
            .execute(
                "INSERT INTO goals(id,owner,summary,input) VALUES (?1,?2,?3,?4)",
                params![summary.id.as_str(), owner, text, input],
            )
            .map_err(io::Error::other)?;
        verify_change(changed)?;
        tx.commit().map_err(io::Error::other)
    }

    pub fn update(
        &self,
        owner: libc::uid_t,
        summary: &GoalSummary,
        input: Option<&InputReceipt>,
    ) -> io::Result<()> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(io::Error::other)?;
        update_summary(&tx, owner, summary, input)?;
        if summary.state != GoalState::Running {
            delete_worker_domain(&tx, &summary.id)?;
        }
        if !matches!(
            summary.state,
            GoalState::Ready | GoalState::Paused | GoalState::Running
        ) {
            ledger::release_pending(&tx, &summary.id).map_err(io::Error::other)?;
            tool_ledger::release_pending(&tx, &summary.id).map_err(io::Error::other)?;
        }
        if matches!(summary.state, GoalState::Paused | GoalState::Closed) {
            reflex::disarm_pending(&tx, &summary.id)?;
        }
        if summary.state == GoalState::Closed {
            publication::discard_pending(&tx, &summary.id)?;
            checkpoint::cancel_pending(&tx, &summary.id)?;
        }
        tx.commit().map_err(io::Error::other)
    }

    pub fn reissue_inputs<'a>(
        &self,
        owner: libc::uid_t,
        receipts: impl IntoIterator<Item = (&'a GoalId, &'a InputReceipt)>,
    ) -> io::Result<()> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(io::Error::other)?;
        for (id, receipt) in receipts {
            let mut discarded = receipt.clone();
            discarded.state = InputState::Discarded;
            let changed = tx
                .execute(
                    "UPDATE goals SET input=?3 WHERE id=?1 AND owner=?2 AND input=?4
                 AND json_extract(summary, '$.state')='ready'",
                    params![
                        id.as_str(),
                        owner,
                        serde_json::to_string(receipt)?,
                        serde_json::to_string(&discarded)?
                    ],
                )
                .map_err(io::Error::other)?;
            verify_change(changed)?;
        }
        tx.commit().map_err(io::Error::other)
    }

    pub fn checkpoint_pause(
        &self,
        owner: libc::uid_t,
        summary: &GoalSummary,
        input: Option<&InputReceipt>,
        sandbox_sha256: Option<&str>,
    ) -> io::Result<()> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(io::Error::other)?;
        let checkpoint = checkpoint::capture(&tx, summary, input, sandbox_sha256)?;
        update_summary(&tx, owner, summary, input)?;
        reflex::disarm_pending(&tx, &summary.id)?;
        checkpoint::save(&tx, &checkpoint)?;
        tx.commit().map_err(io::Error::other)
    }

    pub fn checkpoint(&self, id: &GoalId) -> io::Result<Option<Checkpoint>> {
        checkpoint::get(&self.connection, id)
    }

    pub fn checkpoint_agrees(
        &self,
        checkpoint: &Checkpoint,
        goal: &GoalSummary,
        input: Option<&InputReceipt>,
    ) -> io::Result<bool> {
        let manifest = &checkpoint.manifest;
        let mut planned_input = manifest.input.clone();
        if let Some(planned) = &mut planned_input
            && planned.state == crate::sandbox::InputState::Issued
            && input.is_some_and(|receipt| receipt.state == crate::sandbox::InputState::Discarded)
        {
            planned.state = crate::sandbox::InputState::Discarded;
        }
        Ok(&manifest.goal == goal
            && planned_input.as_ref() == input
            && checkpoint.model_agrees(&self.connection)?
            && manifest.tool_operations == tool_ledger::list(&self.connection, &goal.id)?)
    }

    pub fn claim_checkpoint(
        &self,
        id: &GoalId,
        generation: u32,
        digest: &str,
    ) -> io::Result<Checkpoint> {
        checkpoint::claim(&self.connection, id, generation, digest)
    }

    pub fn release_checkpoint_claim(
        &self,
        id: &GoalId,
        generation: u32,
        claim: &str,
    ) -> io::Result<Checkpoint> {
        checkpoint::release(&self.connection, id, generation, claim)
    }

    pub fn checkpoint_resume(
        &self,
        owner: libc::uid_t,
        summary: &GoalSummary,
        input: Option<&InputReceipt>,
        prior: &Checkpoint,
    ) -> io::Result<()> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(io::Error::other)?;
        let current = checkpoint::get(&tx, &summary.id)?
            .filter(|record| record.sha256 == prior.sha256 && record.claim == prior.claim)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "checkpoint claim changed")
            })?;
        if let Some(claim) = current
            .claim
            .as_ref()
            .filter(|claim| claim.state != checkpoint::ClaimState::Released)
        {
            if claim.state != checkpoint::ClaimState::Claimed {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "checkpoint claim is not available",
                ));
            }
            let mut consumed = current;
            consumed.claim.as_mut().expect("checked active claim").state =
                checkpoint::ClaimState::Consumed;
            checkpoint::save(&tx, &consumed)?;
        }
        update_summary(&tx, owner, summary, input)?;
        tx.commit().map_err(io::Error::other)
    }

    pub fn finish(
        &self,
        owner: libc::uid_t,
        summary: &mut GoalSummary,
        stdout: Option<&[u8]>,
        usage: Option<ResourceUsage>,
        input: Option<&InputReceipt>,
    ) -> io::Result<Option<GoalSummary>> {
        let input = input.map(serde_json::to_string).transpose()?;
        let usage_json = usage.as_ref().map(serde_json::to_string).transpose()?;
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(io::Error::other)?;
        // A failed terminal write leaves both the charge and the credit pending.
        let mut finished = summary.clone();
        let supervisor = settle_child_reservations(&tx, owner, &mut finished, usage)?;
        let text = serde_json::to_string(&finished)?;
        let changed = tx.execute("UPDATE goals SET summary=?3, output=?4, usage=?5, input=?6 WHERE id=?1 AND owner=?2",
            params![summary.id.as_str(), owner, text, stdout, usage_json, input]).map_err(io::Error::other)?;
        verify_change(changed)?;
        delete_worker_domain(&tx, &summary.id)?;
        let settled = tx
            .execute(
                "DELETE FROM pending_worker_outcomes WHERE goal_id=?1",
                [summary.id.as_str()],
            )
            .map_err(io::Error::other)?;
        ledger::release_pending(&tx, &summary.id).map_err(io::Error::other)?;
        tool_ledger::release_pending(&tx, &summary.id).map_err(io::Error::other)?;
        // Consume the staged outcome and record its event in the same commit.
        if settled != 0
            && let Some(category) = EventCategory::for_worker_limit(summary.state)
        {
            let _ = events::append(&tx, &summary.id, category, ErrorCode::Limit, None)?;
        }
        if summary.state == GoalState::Cancelled {
            checkpoint::cancel_pending(&tx, &summary.id)?;
        }
        tx.commit().map_err(io::Error::other)?;
        *summary = finished;
        Ok(supervisor)
    }

    pub fn stage_worker_outcome(
        &self,
        owner: libc::uid_t,
        admitted: &GoalSummary,
        outcome: &StoredWorkerOutcome,
    ) -> io::Result<()> {
        outcome.validate(admitted)?;
        let summary = serde_json::to_string(&outcome.summary)?;
        let usage = outcome
            .usage
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let admitted_summary = serde_json::to_string(admitted)?;
        let changed = self
            .connection
            .execute(
                "INSERT INTO pending_worker_outcomes (goal_id, summary, output, usage)
             SELECT id, ?3, ?4, ?5 FROM goals WHERE id=?1 AND owner=?2 AND summary=?6
             ON CONFLICT(goal_id) DO NOTHING",
                params![
                    admitted.id.as_str(),
                    owner,
                    summary,
                    outcome.output,
                    usage,
                    admitted_summary
                ],
            )
            .map_err(io::Error::other)?;
        if changed == 0 && self.worker_outcome(admitted)?.as_ref() == Some(outcome) {
            return Ok(());
        }
        verify_change(changed)
    }

    pub fn worker_outcome(
        &self,
        admitted: &GoalSummary,
    ) -> io::Result<Option<StoredWorkerOutcome>> {
        let row: Option<(String, Option<Vec<u8>>, Option<String>)> = self
            .connection
            .query_row(
                "SELECT summary, output, usage FROM pending_worker_outcomes WHERE goal_id=?1",
                [admitted.id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(io::Error::other)?;
        let Some((summary, output, usage)) = row else {
            return Ok(None);
        };
        let outcome = StoredWorkerOutcome {
            summary: serde_json::from_str(&summary)?,
            output,
            usage: usage.as_deref().map(serde_json::from_str).transpose()?,
        };
        outcome.validate(admitted)?;
        Ok(Some(outcome))
    }

    pub fn cancel_model(
        &mut self,
        goal: &GoalId,
        request: &str,
    ) -> io::Result<Option<Reservation>> {
        ledger::cancel(&mut self.connection, goal, request).map_err(io::Error::other)
    }

    pub fn reserve_model(
        &mut self,
        goal: &GoalId,
        request_id: String,
        pin: &str,
        tokens: u32,
        limits: ModelLimits,
    ) -> Result<Reservation, ReserveError> {
        ledger::reserve(&mut self.connection, goal, request_id, pin, tokens, limits)
    }

    pub fn model_budget(&self, goal: &GoalId, limits: ModelLimits) -> io::Result<ModelBudget> {
        ledger::budget(&self.connection, goal, limits)
    }

    pub fn dispatch_model(
        &mut self,
        goal: &GoalId,
        request_id: &str,
        pin: &str,
        tokens: u32,
    ) -> Result<Dispatch, ReserveError> {
        ledger::dispatch(&mut self.connection, goal, request_id, pin, tokens)
    }

    pub fn complete_model(
        &mut self,
        goal: &GoalId,
        request_id: &str,
        result: ModelResult,
    ) -> io::Result<Reservation> {
        ledger::complete(&mut self.connection, goal, request_id, result)
    }

    pub fn reserve_tool(
        &mut self,
        goal: &GoalId,
        request: String,
        plan: String,
        pin: &str,
        limit: u8,
    ) -> Result<ToolReceipt, ReserveError> {
        tool_ledger::reserve(&mut self.connection, goal, request, plan, pin, limit)
    }

    pub fn dispatch_tool(
        &mut self,
        goal: &GoalId,
        request: &str,
        pin: &str,
    ) -> Result<Dispatch<ToolReceipt>, ReserveError> {
        tool_ledger::dispatch(&mut self.connection, goal, request, pin)
    }

    pub fn complete_tool(
        &mut self,
        goal: &GoalId,
        request: &str,
        result: ToolResult,
    ) -> io::Result<ToolReceipt> {
        tool_ledger::complete(&mut self.connection, goal, request, result)
    }

    pub fn cancel_tool(&mut self, goal: &GoalId, request: &str) -> io::Result<Option<ToolReceipt>> {
        tool_ledger::cancel(&mut self.connection, goal, request)
    }

    pub fn tool_budget(&self, goal: &GoalId, limit: Option<u8>) -> io::Result<ToolBudget> {
        tool_ledger::budget(&self.connection, goal, limit)
    }

    pub fn tool_operation(&self, goal: &GoalId, request: &str) -> io::Result<Option<ToolReceipt>> {
        tool_ledger::get(&self.connection, goal, request)
    }

    pub fn model_operation(&self, goal: &GoalId, request: &str) -> io::Result<Option<Reservation>> {
        ledger::get(&self.connection, goal, request).map_err(io::Error::other)
    }

    pub fn stage_provider_outcome(
        &self,
        goal: &GoalId,
        request: &str,
        outcome: &ProviderOutcome,
    ) -> io::Result<()> {
        let (sql, encoded) = match outcome {
            ProviderOutcome::Model(result) => (
                "UPDATE model_operations SET pending_result=?3
                 WHERE goal_id=?1 AND request_id=?2 AND state='dispatched' AND pending_result IS NULL",
                serde_json::to_string(result)?,
            ),
            ProviderOutcome::Tool(result) => (
                "UPDATE tool_operations SET pending_result=?3
                 WHERE goal_id=?1 AND request_id=?2 AND state='dispatched' AND pending_result IS NULL",
                serde_json::to_string(result)?,
            ),
            ProviderOutcome::Unknown => return Ok(()),
        };
        self.connection
            .execute(sql, params![goal.as_str(), request, encoded])
            .map(drop)
            .map_err(io::Error::other)
    }

    pub fn recover_provider_outcome(&self) -> io::Result<Option<ActiveEffect>> {
        // The daemon admits at most one external provider worker at a time.
        let mut statement = self.connection.prepare(
            "SELECT goal_id, request_id, pending_result, 1 FROM model_operations WHERE pending_result IS NOT NULL
             UNION ALL
             SELECT goal_id, request_id, pending_result, 0 FROM tool_operations WHERE pending_result IS NOT NULL
             LIMIT 2",
        ).map_err(io::Error::other)?;
        let mut rows = statement.query([]).map_err(io::Error::other)?;
        let Some(row) = rows.next().map_err(io::Error::other)? else {
            return Ok(None);
        };
        let id: String = row.get(0).map_err(io::Error::other)?;
        let goal = GoalId::try_from(id)
            .map_err(|detail| io::Error::new(io::ErrorKind::InvalidData, detail))?;
        let request_id = row.get(1).map_err(io::Error::other)?;
        let result: String = row.get(2).map_err(io::Error::other)?;
        let kind = if row.get(3).map_err(io::Error::other)? {
            EffectKind::Model
        } else {
            EffectKind::Tool
        };
        let effect = ActiveEffect::restore(goal, request_id, kind, &result)?;
        if rows.next().map_err(io::Error::other)?.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "multiple provider outcomes await settlement",
            ));
        }
        Ok(Some(effect))
    }

    pub fn has_model_operations(&self, goal: &GoalId) -> io::Result<bool> {
        ledger::has_operations(&self.connection, goal)
    }

    pub fn stage_publication(&self, receipt: &Publication) -> io::Result<()> {
        publication::insert(&self.connection, receipt)
    }

    pub fn update_publication(&self, prior: &Publication, next: &Publication) -> io::Result<()> {
        publication::update(&self.connection, prior, next)
    }

    pub fn publication_approval_current(&self, id: &GoalId) -> io::Result<bool> {
        publication::approval_current(&self.connection, id)
    }

    pub fn publication(&self, id: &GoalId) -> io::Result<Option<Publication>> {
        publication::get(&self.connection, id)
    }

    pub fn reconcile_publication(
        &self,
        root: &PublicationRoot,
        prior: &Publication,
    ) -> io::Result<Publication> {
        let next = root.reconcile(prior)?;
        self.update_publication(prior, &next)?;
        Ok(next)
    }

    pub fn recover_publications(&self, root: &PublicationRoot) -> io::Result<()> {
        let mut statement = self
            .connection
            .prepare("SELECT goal_id FROM publications ORDER BY goal_id LIMIT ?1")
            .map_err(io::Error::other)?;
        let ids = statement
            .query_map([(MAX_GOALS + 1) as i64], |row| row.get::<_, String>(0))
            .map_err(io::Error::other)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(io::Error::other)?;
        if ids.len() > MAX_GOALS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "too many stored publications",
            ));
        }
        drop(statement);
        for id in ids {
            let id = GoalId::try_from(id)
                .map_err(|detail| io::Error::new(io::ErrorKind::InvalidData, detail))?;
            if let Some(prior) = self.publication(&id)?
                && prior.state == PublicationState::Publishing
                && root.matches(&prior.scope)
            {
                self.reconcile_publication(root, &prior)?;
            }
        }
        Ok(())
    }

    pub fn record_denial(
        &self,
        id: &GoalId,
        category: EventCategory,
        reason: ErrorCode,
        grant: Option<GrantObservation<'_>>,
    ) -> io::Result<Option<Watch>> {
        events::record(&self.connection, id, category, reason, grant)
    }

    pub fn event_log(&self, id: &GoalId, query: &EventQuery) -> io::Result<EventLog> {
        events::log(&self.connection, id, query)
    }

    pub fn arm_reflex(
        &self,
        id: &GoalId,
        rule: Rule,
        grant_id: Option<String>,
    ) -> io::Result<Watch> {
        reflex::arm(&self.connection, id, rule, grant_id)
    }

    pub fn recover_reflex(&self, id: &GoalId, input: Option<&InputReceipt>) -> io::Result<()> {
        let Some(watch) = self.reflex(id)? else {
            return Ok(());
        };
        if watch.action != Some(ActionState::Pending) {
            return Ok(());
        }
        let applied = input.is_some_and(|input| {
            input.state == crate::sandbox::InputState::Revoked
                && input.grant_id.as_ref() == watch.grant_id.as_ref()
        });
        let result = if applied {
            ActionState::Applied
        } else {
            ActionState::Expired
        };
        self.settle_reflex(id, watch.generation, result)
    }

    pub fn settle_reflex(
        &self,
        id: &GoalId,
        generation: u32,
        action: ActionState,
    ) -> io::Result<()> {
        reflex::settle(&self.connection, id, generation, action)
    }

    pub fn reflex_metrics(&self, id: &GoalId, watch: &Watch) -> io::Result<Option<Metrics>> {
        reflex::metrics(&self.connection, id, watch)
    }

    pub fn change_reflex(
        &self,
        id: &GoalId,
        generation: u32,
        action: WatchChange,
    ) -> io::Result<Option<Watch>> {
        reflex::change(&self.connection, id, generation, action)
    }

    pub fn reflex(&self, id: &GoalId) -> io::Result<Option<Watch>> {
        reflex::status(&self.connection, id)
    }

    pub fn audit(&self, owner: libc::uid_t, id: &GoalId) -> io::Result<Option<Packet>> {
        let Some(stored) = self
            .load(owner)?
            .into_iter()
            .find(|stored| &stored.summary.id == id)
        else {
            return Ok(None);
        };
        if stored.summary.state != GoalState::Closed {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a goal must be closed before auditing",
            ));
        }
        let checkpoint = self.checkpoint(id)?;
        audit::collect(
            &self.connection,
            stored.summary,
            stored.input,
            stored.output.as_deref(),
            stored.usage,
            checkpoint,
        )
        .map(Some)
    }

    pub fn forget_audited(
        &self,
        owner: libc::uid_t,
        id: &GoalId,
        expected: &str,
    ) -> io::Result<()> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(io::Error::other)?;
        let packet = self
            .audit(owner, id)?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "goal does not exist"))?;
        if packet.verify(Some(expected)).is_err() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the audit digest differs from the current goal",
            ));
        }
        if packet
            .record
            .model_operations
            .iter()
            .any(|operation| operation.charged_tokens.is_none())
            || packet
                .record
                .tool_operations
                .iter()
                .any(|operation| operation.charged_calls.is_none())
        {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "the goal has unresolved provider reservations",
            ));
        }
        tx.execute(
            "DELETE FROM tool_operations WHERE goal_id=?1",
            [id.as_str()],
        )
        .map_err(io::Error::other)?;
        tx.execute(
            "DELETE FROM model_operations WHERE goal_id=?1",
            [id.as_str()],
        )
        .map_err(io::Error::other)?;
        let changed = tx
            .execute(
                "DELETE FROM goals WHERE id=?1 AND owner=?2",
                params![id.as_str(), owner],
            )
            .map_err(io::Error::other)?;
        verify_change(changed)?;
        tx.commit().map_err(io::Error::other)
    }

    pub fn remove(&self, owner: libc::uid_t, id: &GoalId) -> io::Result<()> {
        let changed = self
            .connection
            .execute(
                "DELETE FROM goals WHERE id=?1 AND owner=?2",
                params![id.as_str(), owner],
            )
            .map_err(io::Error::other)?;
        verify_change(changed)
    }
}

pub(crate) fn initialize(connection: &mut Connection) -> rusqlite::Result<()> {
    let identity: u32 = connection.pragma_query_value(None, "application_id", |row| row.get(0))?;
    let version: u32 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if (identity, version) == (APPLICATION_ID, SCHEMA_VERSION) {
        return Ok(());
    }
    if !matches!(
        (identity, version),
        (0, 0) | (APPLICATION_ID, 1..SCHEMA_VERSION)
    ) {
        return Err(rusqlite::Error::InvalidQuery);
    }

    let tx = connection.transaction()?;
    if version == 0 {
        let objects: u32 =
            tx.query_row("SELECT count(*) FROM sqlite_schema", [], |row| row.get(0))?;
        if objects != 0 {
            return Err(rusqlite::Error::InvalidQuery);
        }
        tx.execute_batch(
            "CREATE TABLE goals (
            id TEXT PRIMARY KEY NOT NULL CHECK(length(id) = 32),
            owner INTEGER NOT NULL,
            summary TEXT NOT NULL
        ) STRICT;",
        )?;
        tx.pragma_update(None, "application_id", APPLICATION_ID)?;
    }
    if version < 2 {
        tx.execute_batch(
            "ALTER TABLE goals ADD COLUMN output BLOB; ALTER TABLE goals ADD COLUMN usage TEXT;",
        )?;
    }
    if version < 3 {
        tx.execute_batch("ALTER TABLE goals ADD COLUMN input TEXT;")?;
    }
    if version < 4 {
        tx.execute_batch(ledger::CREATE_LEDGER)?;
    } else if version == 4 {
        tx.execute_batch("ALTER TABLE model_operations ADD COLUMN result TEXT;")?;
    }
    if version < 6 {
        tx.execute_batch(tool_ledger::CREATE_LEDGER)?;
    } else if version == 6 {
        tx.execute_batch("ALTER TABLE tool_operations ADD COLUMN result TEXT;")?;
    }
    if version < 8 {
        tx.execute_batch(publication::CREATE_LEDGER)?;
    }
    if version < 9 {
        tx.execute_batch(events::CREATE_LEDGER)?;
    }
    if version < 10 {
        tx.execute_batch(events::CREATE_COUNTERS)?;
    }
    if version < 11 {
        tx.execute_batch(reflex::CREATE_LEDGER)?;
    }
    if version < 13 {
        tx.execute_batch(checkpoint::CREATE_LEDGER)?;
        tx.execute_batch(
            "CREATE TABLE worker_domains (
                goal_id TEXT PRIMARY KEY NOT NULL REFERENCES goals(id) ON DELETE CASCADE,
                identity TEXT NOT NULL
            ) STRICT;",
        )?;
    }
    if version < 17 {
        tx.execute_batch(
            "ALTER TABLE model_operations ADD COLUMN pending_result TEXT CHECK(
                pending_result IS NULL OR (state='dispatched' AND length(CAST(pending_result AS BLOB)) BETWEEN 1 AND 256)
            );
            ALTER TABLE tool_operations ADD COLUMN pending_result TEXT CHECK(
                pending_result IS NULL OR (state='dispatched' AND length(CAST(pending_result AS BLOB)) BETWEEN 1 AND 256)
            );",
        )?;
    }
    if version < 18 {
        tx.execute_batch(
            "CREATE TABLE pending_worker_outcomes (
                goal_id TEXT PRIMARY KEY NOT NULL REFERENCES goals(id) ON DELETE CASCADE,
                summary TEXT NOT NULL CHECK(length(CAST(summary AS BLOB)) BETWEEN 1 AND 8192),
                output BLOB CHECK(output IS NULL OR length(output) <= 4096),
                usage TEXT CHECK(usage IS NULL OR length(CAST(usage AS BLOB)) BETWEEN 1 AND 1024)
            ) STRICT;",
        )?;
    }
    if version < 26 {
        tx.execute_batch(
            "ALTER TABLE goal_checkpoints ADD COLUMN model_nonce TEXT
             CHECK(model_nonce IS NULL OR length(model_nonce) = 32);",
        )?;
    }
    if version < 28 {
        tx.execute_batch(
            "ALTER TABLE publications ADD COLUMN approval_deadline TEXT
             CHECK(approval_deadline IS NULL OR length(approval_deadline) <= 128);",
        )?;
    }
    if version < 29 {
        tx.execute_batch(
            "ALTER TABLE goal_reflexes ADD COLUMN deadline TEXT
             CHECK(deadline IS NULL OR length(deadline) <= 128);",
        )?;
    }
    tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    tx.commit()
}

fn owned_summary(
    database: &Connection,
    owner: libc::uid_t,
    id: &GoalId,
) -> io::Result<GoalSummary> {
    let text: String = database
        .query_row(
            "SELECT summary FROM goals WHERE id=?1 AND owner=?2",
            params![id.as_str(), owner],
            |row| row.get(0),
        )
        .map_err(io::Error::other)?;
    Ok(serde_json::from_str(&text)?)
}

fn settle_child_reservations(
    database: &Connection,
    owner: libc::uid_t,
    summary: &mut GoalSummary,
    usage: Option<ResourceUsage>,
) -> io::Result<Option<GoalSummary>> {
    let Some(GoalHierarchy::Child {
        parent,
        charged_cpu_ms: None,
        memory_mib,
        ..
    }) = &summary.hierarchy
    else {
        return Ok(None);
    };
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid child reservation");
    let prior = owned_summary(database, owner, &summary.id)?;
    if !matches!(prior.state, GoalState::Ready | GoalState::Running) {
        return Ok(None);
    }
    let allowance = summary
        .cpu_ms
        .filter(|budget| *budget > 0)
        .ok_or_else(invalid)?;
    if prior.hierarchy != summary.hierarchy || prior.cpu_ms != Some(allowance) {
        return Err(invalid());
    }
    let charge = if prior.state == GoalState::Ready {
        0
    } else {
        usage.map_or(allowance, |usage| measured_charge(usage, allowance))
    };
    let credit = allowance - charge;
    let supervisor = if credit > 0 || memory_mib.is_some() {
        let mut supervisor = owned_summary(database, owner, parent)?;
        let Some(GoalHierarchy::Supervisor {
            reserved_cpu_ms,
            memory,
            ..
        }) = &mut supervisor.hierarchy
        else {
            return Err(invalid());
        };
        if supervisor.state != GoalState::Ready {
            return Err(invalid());
        }
        *reserved_cpu_ms = reserved_cpu_ms.checked_sub(credit).ok_or_else(invalid)?;
        if let Some(mib) = memory_mib {
            let memory = memory.as_mut().ok_or_else(invalid)?;
            memory.reserved_mib = memory
                .reserved_mib
                .checked_sub(u32::from(*mib))
                .ok_or_else(invalid)?;
        }
        update_supervisor(database, owner, &supervisor)?;
        Some(supervisor)
    } else {
        None
    };
    let Some(GoalHierarchy::Child { charged_cpu_ms, .. }) = &mut summary.hierarchy else {
        unreachable!()
    };
    *charged_cpu_ms = Some(charge);
    Ok(supervisor)
}

fn update_supervisor(
    database: &Connection,
    owner: libc::uid_t,
    summary: &GoalSummary,
) -> io::Result<()> {
    let changed = database
        .execute(
            "UPDATE goals SET summary=?3 WHERE id=?1 AND owner=?2",
            params![summary.id.as_str(), owner, serde_json::to_string(summary)?],
        )
        .map_err(io::Error::other)?;
    verify_change(changed)
}

fn update_summary(
    database: &Connection,
    owner: libc::uid_t,
    summary: &GoalSummary,
    input: Option<&InputReceipt>,
) -> io::Result<()> {
    let text = serde_json::to_string(summary)?;
    let input = input.map(serde_json::to_string).transpose()?;
    let changed = database
        .execute(
            "UPDATE goals SET summary=?3, input=?4 WHERE id=?1 AND owner=?2",
            params![summary.id.as_str(), owner, text, input],
        )
        .map_err(io::Error::other)?;
    verify_change(changed)
}

fn delete_worker_domain(database: &Connection, id: &GoalId) -> io::Result<()> {
    database
        .execute("DELETE FROM worker_domains WHERE goal_id=?1", [id.as_str()])
        .map(drop)
        .map_err(io::Error::other)
}

fn verify_change(changed: usize) -> io::Result<()> {
    if changed == 1 {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "goal record no longer matches the state database",
        ))
    }
}
