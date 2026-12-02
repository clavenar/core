//! Owned goal records for the Linux control plane.

mod checkpoint_api;
mod effects;
mod publication_api;
mod reflex_api;

use crate::backend::Backend;
use crate::broker::{ActiveEffect, Broker};
use crate::cgroup::{Domain, MAX_CPU_MS, ResourceUsage};
use crate::definitions::{DefinitionPin, Definitions};
use crate::events::{self, EventQuery};
use crate::ledger;
use crate::machine::MachineReceipt;
use crate::protocol::{ErrorCode, Operation, Reply};
use crate::publication::PublicationRoot;
use crate::sandbox::{
    Completion, InputGrant, InputOrigin, InputReceipt, InputState, MAX_INPUT_BYTES, MAX_WALL_MS,
    Run, WorkerWait,
};
use crate::store::Store;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io;

pub const MAX_GOALS: usize = 64;
pub const MAX_WORKER_SLOTS: u16 = 4;
const MAX_NAME_BYTES: usize = 48;

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(try_from = "String")]
pub struct GoalId(String);

impl GoalId {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn random() -> io::Result<Self> {
        crate::protocol::random_id().map(Self)
    }
}

impl TryFrom<String> for GoalId {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value.len() != 32
            || !value
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err("goal ID must contain 32 lowercase hexadecimal digits");
        }
        Ok(Self(value))
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum EgressPolicy {
    #[default]
    GrantControlled,
    Offline,
}

impl EgressPolicy {
    pub const fn permits_providers(&self) -> bool {
        matches!(self, Self::GrantControlled)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GoalSummary {
    pub id: GoalId,
    pub name: String,
    pub state: GoalState,
    #[serde(default, skip_serializing_if = "EgressPolicy::permits_providers")]
    pub egress: EgressPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_generation: Option<u32>,
    pub timeout_ms: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub definition: Option<DefinitionPin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<MachineReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<GoalState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum GoalState {
    Ready,
    Paused,
    Running,
    Succeeded,
    Failed,
    TimedOut,
    CpuLimit,
    MemoryLimit,
    OutputLimit,
    Cancelled,
    Revoked,
    Interrupted,
    Closed,
}

struct Goal {
    owner: libc::uid_t,
    summary: GoalSummary,
    run: Option<Run>,
    output: Option<Vec<u8>>,
    input: Option<InputGrant>,
    usage: Option<ResourceUsage>,
}

impl Goal {
    fn input_receipt(&self) -> Option<&InputReceipt> {
        self.input.as_ref().map(|grant| &grant.receipt)
    }

    fn discard_unstarted_input(&mut self) {
        if let Some(input) = self.input.as_mut() {
            input.discard_unstarted();
        }
    }

    fn finish(&mut self, state: GoalState, exit_code: Option<i32>, output: Option<Vec<u8>>) {
        self.discard_unstarted_input();
        if let Some(run) = self.run.take() {
            self.usage = match run.usage() {
                Ok(usage) => usage,
                Err(error) => {
                    eprintln!("clavenard worker resource accounting: {error}");
                    None
                }
            };
        }
        if matches!(state, GoalState::Succeeded | GoalState::Failed)
            && self.usage.is_some_and(|usage| usage.oom_kills > 0)
        {
            self.summary.state = GoalState::MemoryLimit;
            self.summary.outcome = Some(GoalState::MemoryLimit);
            self.summary.exit_code = None;
            self.output = None;
            return;
        }
        self.summary.state = state;
        self.summary.outcome = Some(state);
        self.summary.exit_code = exit_code;
        self.output = output;
    }
}

pub struct Goals {
    goals: BTreeMap<GoalId, Goal>,
    sandbox: Option<Backend>,
    store: Option<Store>,
    definitions: Definitions,
    broker: Option<Broker>,
    publication: Option<PublicationRoot>,
    worker_slots: u16,
    active_effect: Option<ActiveEffect>,
}

impl Goals {
    pub fn new(
        sandbox: Option<Backend>,
        store: Option<Store>,
        definitions: Definitions,
        broker: Option<Broker>,
        publication: Option<PublicationRoot>,
        worker_slots: u16,
        owner: libc::uid_t,
    ) -> io::Result<Self> {
        let mut goals = BTreeMap::new();
        if let Some(store) = &store {
            for stored in store.load(owner)? {
                let mut summary = stored.summary;
                let mut input = stored.input;
                let mut usage = stored.usage;
                let interrupted = summary.state == GoalState::Running;
                let recovered_domain = if interrupted {
                    match (&sandbox, store.worker_domain(&summary.id)?) {
                        (Some(sandbox), Some(identity)) => {
                            sandbox.recover_domain(summary.id.as_str(), &identity)?
                        }
                        _ => None,
                    }
                } else {
                    None
                };
                if let Some(domain) = &recovered_domain {
                    domain.drain()?;
                    usage = match domain.usage() {
                        Ok(measured) => Some(measured),
                        Err(error) => {
                            eprintln!("clavenard interrupted worker resource accounting: {error}");
                            None
                        }
                    };
                }
                if interrupted {
                    summary.state = GoalState::Interrupted;
                    summary.outcome = Some(GoalState::Interrupted);
                    summary.exit_code = None;
                }
                let mut changed = false;
                if let Some(receipt) = &mut input
                    && receipt.state == InputState::Issued
                {
                    receipt.state = InputState::Discarded;
                    changed = true;
                }
                if interrupted {
                    store.finish(owner, &summary, None, usage, input.as_ref())?;
                } else if changed {
                    store.update(owner, &summary, input.as_ref())?;
                }
                drop(recovered_domain);
                store.recover_reflex(&summary.id, input.as_ref())?;
                if summary.state == GoalState::Paused && store.checkpoint(&summary.id)?.is_none() {
                    store.checkpoint_pause(owner, &summary, input.as_ref(), None)?;
                }
                goals.insert(
                    summary.id.clone(),
                    Goal {
                        owner,
                        summary,
                        run: None,
                        output: stored.output,
                        input: input.map(InputGrant::restored),
                        usage,
                    },
                );
            }
        }
        Ok(Self {
            goals,
            sandbox,
            store,
            definitions,
            broker,
            publication,
            worker_slots,
            active_effect: None,
        })
    }

    fn active_workers(&self) -> usize {
        self.goals
            .values()
            .filter(|goal| goal.run.is_some())
            .count()
    }

    pub fn wait_targets(&self) -> impl Iterator<Item = WorkerWait<'_>> {
        self.goals
            .values()
            .filter_map(|goal| goal.run.as_ref().map(Run::wait_targets))
            .chain(self.active_effect.as_ref().map(ActiveEffect::wait_targets))
    }

    pub fn shutdown(&mut self) -> io::Result<()> {
        let workers = self.shutdown_workers();
        let effect = self.shutdown_effect();
        workers.and(effect)
    }

    fn shutdown_workers(&mut self) -> io::Result<()> {
        self.reap();
        let mut outcome = Ok(());
        for goal in self.goals.values_mut() {
            let Some(run) = goal.run.as_mut() else {
                continue;
            };
            let stopped = match self.sandbox {
                Some(Backend::Kvm(_)) => run.stop_supervisor(),
                _ => run.terminate(),
            };
            let saved = stopped.and_then(|()| {
                goal.finish(GoalState::Interrupted, None, None);
                persist_outcome(self.store.as_ref(), goal)
            });
            if let Err(error) = saved {
                eprintln!("clavenard worker shutdown: {error}");
                if outcome.is_ok() {
                    outcome = Err(error);
                }
            }
        }
        outcome
    }

    pub fn reap(&mut self) {
        for goal in self.goals.values_mut() {
            let Some(run) = goal.run.as_mut() else {
                continue;
            };
            let (mut state, mut exit_code, mut output) = match run.poll() {
                Ok(None) => continue,
                Ok(Some(Completion::Exit { code, stdout })) => (
                    if code == Some(0) {
                        GoalState::Succeeded
                    } else {
                        GoalState::Failed
                    },
                    code,
                    Some(stdout),
                ),
                Ok(Some(Completion::Deadline)) => (GoalState::TimedOut, None, None),
                Ok(Some(Completion::CpuLimit)) => (GoalState::CpuLimit, None, None),
                Ok(Some(Completion::OutputLimit)) => (GoalState::OutputLimit, None, None),
                Err(error) => {
                    eprintln!("clavenard worker supervision: {error}");
                    (GoalState::Failed, None, None)
                }
            };
            if state == GoalState::Succeeded
                && let Some(Backend::Kvm(machine)) = &self.sandbox
            {
                match machine.confirm(
                    goal.summary.id.as_str(),
                    output.as_deref().unwrap_or_default(),
                ) {
                    Ok(receipt) => goal.summary.machine = Some(receipt),
                    Err(error) => {
                        eprintln!("clavenard machine receipt: {error}");
                        state = GoalState::Failed;
                        exit_code = None;
                        output = None;
                    }
                }
            }
            goal.finish(state, exit_code, output);
            if let Err(error) = persist_outcome(self.store.as_ref(), goal) {
                let _ = persistence_error(error);
            }
        }
        self.reap_effect();
    }

    pub fn handle(&mut self, owner: libc::uid_t, operation: Operation) -> Reply {
        let observed = events::observed_operation(&operation)
            .filter(|(id, _)| self.goals.get(id).is_some_and(|goal| goal.owner == owner))
            .map(|(id, category)| (id.clone(), category));
        let reply = self.handle_operation(owner, operation);
        if let (Some(store), Some((id, category)), Some(reason)) =
            (&self.store, observed, events::reason(&reply))
        {
            let grant = self.goals.get(&id).and_then(Goal::grant_observation);
            match store.record_denial(&id, category, reason, grant) {
                Ok(Some(watch)) => {
                    if let Err(error) = self.apply_reflex(owner, id, watch) {
                        return persistence_error(error);
                    }
                }
                Ok(None) => {}
                Err(error) => return persistence_error(error),
            }
        }
        reply
    }

    fn handle_operation(&mut self, owner: libc::uid_t, operation: Operation) -> Reply {
        match operation {
            Operation::Features {} => Reply::Features {
                backend: self.sandbox.as_ref().map_or("linux", Backend::name).into(),
                worker_slots: self.worker_slots,
                active_workers: self.active_workers(),
                persistent_goals: self.store.is_some(),
                publication: self.publication.is_some(),
                sandbox: self.sandbox.as_ref().map(Backend::info),
            },
            Operation::GoalResume {
                id,
                generation,
                checkpoint_sha256,
                claim_id,
            } => self.resume_goal(
                owner,
                id,
                generation,
                checkpoint_sha256.as_deref(),
                claim_id.as_deref(),
            ),
            Operation::CheckpointClaim {
                id,
                generation,
                checkpoint_sha256,
            } => self.claim_checkpoint(owner, id, generation, &checkpoint_sha256),
            Operation::CheckpointRelease {
                id,
                generation,
                claim_id,
            } => self.release_checkpoint_claim(owner, id, generation, &claim_id),
            Operation::GoalAudit { id } => self.audit_goal(owner, id),
            Operation::CheckpointInspect { id } => self.inspect_checkpoint(owner, id),
            Operation::GoalPause { id } => self.pause_goal(owner, id),
            Operation::GoalCancel { id } => self.cancel(owner, &id),
            Operation::ReflexArm { id, rule } => self.arm_reflex(owner, id, rule),
            Operation::ReflexCollect { id, generation } => {
                self.change_reflex(owner, id, generation, crate::reflex::WatchChange::Collect)
            }
            Operation::ReflexDisarm { id, generation } => {
                self.change_reflex(owner, id, generation, crate::reflex::WatchChange::Disarm)
            }
            Operation::ReflexMetrics { id } => self.reflex_metrics(owner, id),
            Operation::ReflexStatus { id } => self.reflex_status(owner, id),
            Operation::GoalEvents { id, query } => self.event_log(owner, id, &query),
            Operation::GoalUsage { id } => self.usage(owner, id),
            Operation::GoalResult { id } => self.result(owner, id),
            Operation::GoalRevokeInput { id, grant_id } => {
                self.revoke_input(owner, id, grant_id.as_deref())
            }
            Operation::GoalInputStatus { id } => self.input_status(owner, id),
            Operation::GoalGrantToolInput { id, request_id } => {
                self.grant_tool_input(owner, id, &request_id)
            }
            Operation::GoalGrantPublicationInput {
                id,
                source_goal,
                review_sha256,
                archive_manifest_sha256,
            } => self.grant_publication_input(
                owner,
                id,
                &source_goal,
                &review_sha256,
                archive_manifest_sha256.as_deref(),
            ),
            Operation::GoalGrantInput {
                id,
                data_hex,
                native_tree,
            } => self.grant_input(owner, id, &data_hex, native_tree),
            Operation::GoalStart { id } => self.start(owner, &id),
            Operation::Definitions {} => Reply::Definitions {
                agents: self.definitions.list(),
            },
            Operation::PublicationStage {
                id,
                target,
                tool_request_id,
            } => self.stage_publication(owner, id, target, tool_request_id.as_deref()),
            Operation::PublicationDiff { id } => self.publication_diff(owner, id),
            Operation::PublicationApprove { id, review_sha256 } => {
                self.approve_publication(owner, id, &review_sha256)
            }
            Operation::PublicationDiscard { id } => self.discard_publication(owner, id),
            Operation::PublicationCommit { id, review_sha256 } => {
                self.commit_publication(owner, id, &review_sha256)
            }
            Operation::PublicationStatus { id } => self.publication_status(owner, id),
            Operation::ToolReserve {
                id,
                request_id,
                plan_id,
            } => self.reserve_tool(owner, id, request_id, plan_id),
            Operation::ToolDispatch { id, request_id } => {
                self.dispatch_tool(owner, id, &request_id)
            }
            Operation::ToolCancel { id, request_id } => self.cancel_tool(owner, id, &request_id),
            Operation::ToolBudget { id } => self.tool_budget(owner, id),
            Operation::ToolStatus { id, request_id } => self.tool_status(owner, id, &request_id),
            Operation::ModelReserve {
                id,
                request_id,
                tokens,
            } => self.reserve_model(owner, id, request_id, tokens),
            Operation::ModelCancel { id, request_id } => self.cancel_model(owner, id, &request_id),
            Operation::ModelBudget { id } => self.model_budget(owner, id),
            Operation::ModelDispatch { id, request_id } => {
                self.dispatch_model(owner, id, &request_id)
            }
            Operation::ModelStatus { id, request_id } => self.model_status(owner, id, &request_id),
            Operation::GoalCreate {
                name,
                timeout_ms,
                cpu_ms,
                definition,
                egress,
            } => self.create(owner, name, timeout_ms, cpu_ms, definition, egress),
            Operation::GoalClose { id } => self.close(owner, &id),
            Operation::GoalForget { id, audit_sha256 } => {
                self.forget(owner, id, audit_sha256.as_deref())
            }
            Operation::GoalList {} => self.list(owner),
            Operation::GoalStatus { id } => self.status(owner, &id),
        }
    }

    fn audit_goal(&self, owner: libc::uid_t, id: GoalId) -> Reply {
        if self.goals.get(&id).is_none_or(|goal| goal.owner != owner) {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        }
        let Some(store) = &self.store else {
            return Reply::error(
                ErrorCode::Unavailable,
                "closed goal audit needs durable state",
            );
        };
        match store.audit(owner, &id) {
            Ok(Some(packet)) => Reply::GoalAudit { packet },
            Ok(None) => Reply::error(ErrorCode::NotFound, "goal does not exist"),
            Err(error) if error.kind() == io::ErrorKind::InvalidInput => Reply::error(
                ErrorCode::InvalidState,
                "a goal must be closed before auditing",
            ),
            Err(error) => persistence_error(error),
        }
    }

    fn event_log(&self, owner: libc::uid_t, id: GoalId, query: &EventQuery) -> Reply {
        if self.goals.get(&id).is_none_or(|goal| goal.owner != owner) {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        }
        let Some(store) = &self.store else {
            return Reply::error(ErrorCode::Unavailable, "goal events need durable state");
        };
        if !query.valid() {
            return Reply::error(
                ErrorCode::InvalidRequest,
                "invalid audit cursor or page limit",
            );
        }
        match store.event_log(&id, query) {
            Ok(log) => Reply::GoalEvents { id, log },
            Err(error) => persistence_error(error),
        }
    }

    fn create(
        &mut self,
        owner: libc::uid_t,
        name: String,
        timeout_ms: Option<u32>,
        cpu_ms: Option<u32>,
        definition: Option<DefinitionPin>,
        egress: EgressPolicy,
    ) -> Reply {
        if definition
            .as_ref()
            .is_some_and(|pin| self.definitions.lookup(pin).is_none())
        {
            return Reply::error(
                ErrorCode::Unavailable,
                "the requested definition digest is unavailable",
            );
        }
        let timeout_ms = timeout_ms.unwrap_or(MAX_WALL_MS);
        if !(1..=MAX_WALL_MS).contains(&timeout_ms) {
            return Reply::error(
                ErrorCode::InvalidRequest,
                "wall time must be between 1 and 3000 milliseconds",
            );
        }
        let profile = self.sandbox.as_ref().and_then(Backend::limits);
        let cpu_ms = match (cpu_ms, profile) {
            (Some(cpu), Some(profile))
                if (1..=profile.cpu_ms.unwrap_or(MAX_CPU_MS)).contains(&cpu) =>
            {
                Some(cpu)
            }
            (Some(_), None) => {
                return Reply::error(
                    ErrorCode::Unavailable,
                    "a CPU budget needs delegated cgroups",
                );
            }
            (Some(_), Some(_)) => {
                return Reply::error(
                    ErrorCode::InvalidRequest,
                    "CPU allowance is outside the sandbox budget",
                );
            }
            (None, profile) => profile.and_then(|profile| profile.cpu_ms),
        };
        if name.trim().is_empty()
            || name.len() > MAX_NAME_BYTES
            || name.chars().any(char::is_control)
        {
            return Reply::error(
                ErrorCode::InvalidRequest,
                "goal name must contain 1 to 48 readable bytes",
            );
        }
        if self.goals.len() == MAX_GOALS {
            return Reply::error(ErrorCode::Limit, "goal storage is full");
        }

        let Ok(id) = GoalId::random() else {
            return Reply::error(ErrorCode::Unavailable, "could not allocate a goal ID");
        };
        let std::collections::btree_map::Entry::Vacant(slot) = self.goals.entry(id.clone()) else {
            return Reply::error(
                ErrorCode::Unavailable,
                "could not allocate a distinct goal ID",
            );
        };
        let summary = GoalSummary {
            id,
            name,
            state: GoalState::Ready,
            egress,
            checkpoint_generation: None,
            timeout_ms,
            definition,
            worker_sha256: None,
            sandbox_sha256: match &self.sandbox {
                Some(Backend::Kvm(machine)) => Some(machine.info.policy_sha256.clone()),
                _ => None,
            },
            module_sha256: None,
            machine: None,
            cpu_ms,
            outcome: None,
            exit_code: None,
        };
        if let Some(store) = &self.store
            && let Err(error) = store.insert(owner, &summary)
        {
            return persistence_error(error);
        }
        slot.insert(Goal {
            owner,
            summary: summary.clone(),
            run: None,
            output: None,
            input: None,
            usage: None,
        });
        Reply::Goal { goal: summary }
    }

    fn revoke_input(&mut self, owner: libc::uid_t, id: GoalId, expected: Option<&str>) -> Reply {
        let Some(goal) = self.goals.get_mut(&id).filter(|goal| goal.owner == owner) else {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        };
        let Some(input) = goal.input.as_mut() else {
            return Reply::error(ErrorCode::NotFound, "the goal has no input grant");
        };
        if let Some(expected) = expected {
            if !ledger::valid_id(expected) {
                return Reply::error(ErrorCode::InvalidRequest, "invalid input grant ID");
            }
            if input.receipt.grant_id.as_deref() != Some(expected) {
                return Reply::error(ErrorCode::Conflict, "the current input grant differs");
            }
        }
        if input.receipt.state == InputState::Revoked {
            return Reply::GoalInput {
                id,
                input: input.receipt.clone(),
            };
        }
        let was_running = goal.summary.state == GoalState::Running;
        if !was_running && goal.summary.state != GoalState::Ready {
            return Reply::error(ErrorCode::InvalidState, "the goal already has an outcome");
        }
        if let Some(run) = goal.run.as_mut()
            && let Err(error) = run.terminate()
        {
            eprintln!("clavenard input revocation: {error}");
            return Reply::error(ErrorCode::Unavailable, "the worker could not be reaped");
        }
        let mut receipt = input.receipt.clone();
        receipt.state = InputState::Revoked;
        if !was_running
            && let Err(error) =
                persist_summary(self.store.as_ref(), owner, &goal.summary, Some(&receipt))
        {
            return persistence_error(error);
        }
        input.revoke();
        if was_running {
            goal.finish(GoalState::Revoked, None, None);
            if let Err(error) = persist_outcome(self.store.as_ref(), goal) {
                return persistence_error(error);
            }
        }
        Reply::GoalInput { id, input: receipt }
    }

    fn input_status(&self, owner: libc::uid_t, id: GoalId) -> Reply {
        let Some(goal) = self.goals.get(&id).filter(|goal| goal.owner == owner) else {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        };
        match &goal.input {
            Some(grant) => Reply::GoalInput {
                id,
                input: grant.receipt.clone(),
            },
            None => Reply::error(ErrorCode::NotFound, "the goal has no input grant"),
        }
    }

    fn grant_input(
        &mut self,
        owner: libc::uid_t,
        id: GoalId,
        encoded: &str,
        native_tree: Option<crate::sandbox::NativeTreeSource>,
    ) -> Reply {
        let Some(data) = crate::protocol::decode_hex(encoded, MAX_INPUT_BYTES) else {
            return Reply::error(
                ErrorCode::InvalidRequest,
                "expected up to 2048 input bytes as lowercase hexadecimal",
            );
        };
        let origin = if let Some(source) = native_tree {
            if !source.matches_bytes(&data) {
                return Reply::error(
                    ErrorCode::InvalidRequest,
                    "the native tree source differs from the sealed input",
                );
            }
            InputOrigin::NativeTree(source)
        } else {
            InputOrigin::Direct
        };
        self.grant_input_data(owner, id, &data, origin)
    }

    fn grant_tool_input(&mut self, owner: libc::uid_t, id: GoalId, request: &str) -> Reply {
        let Some(goal) = self.goals.get(&id).filter(|goal| goal.owner == owner) else {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        };
        match self.approved_tool_text(goal, request) {
            Ok((evidence, text)) => {
                self.grant_input_data(owner, id, text.as_bytes(), InputOrigin::Tool(evidence))
            }
            Err(reply) => reply,
        }
    }

    fn grant_input_data(
        &mut self,
        owner: libc::uid_t,
        id: GoalId,
        data: &[u8],
        origin: InputOrigin,
    ) -> Reply {
        let Some(goal) = self.goals.get_mut(&id).filter(|goal| goal.owner == owner) else {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        };
        if self
            .sandbox
            .as_ref()
            .is_some_and(|profile| !profile.accepts_input())
        {
            return Reply::error(
                ErrorCode::Forbidden,
                "the offline machine has no external input grant",
            );
        }
        if goal.summary.state != GoalState::Ready {
            return Reply::error(
                ErrorCode::InvalidState,
                "the goal cannot accept a new input grant",
            );
        }
        if let Some(maximum) = self.sandbox.as_ref().and_then(Backend::input_max_bytes)
            && data.len() > maximum
        {
            return Reply::error(
                ErrorCode::Forbidden,
                format!("the input exceeds the execution profile limit of {maximum} bytes"),
            );
        }
        if let (Some(store), Some(generation)) = (&self.store, goal.summary.checkpoint_generation) {
            let checkpoint = match store.checkpoint(&id) {
                Ok(checkpoint) => checkpoint,
                Err(error) => return persistence_error(error),
            };
            if checkpoint
                .as_ref()
                .filter(|checkpoint| {
                    checkpoint.manifest.goal.checkpoint_generation == Some(generation)
                })
                .and_then(|checkpoint| checkpoint.manifest.required_input())
                .is_some_and(|expected| !expected.matches_payload(data, &origin, true))
            {
                return Reply::error(
                    ErrorCode::Forbidden,
                    "the input differs from the logical checkpoint",
                );
            }
        }
        if let Some(previous) = goal.input_receipt()
            && previous.state == InputState::Discarded
            && (previous.publication.is_some() || previous.native_tree.is_some())
            && !previous.matches_payload(data, &origin, true)
        {
            return Reply::error(
                ErrorCode::Forbidden,
                "reissue the same published input or revoke its discarded grant",
            );
        }
        if let Some(grant) = &goal.input
            && grant.receipt.state == InputState::Issued
        {
            return if grant.receipt.matches_payload(data, &origin, false) {
                Reply::GoalInput {
                    id,
                    input: grant.receipt.clone(),
                }
            } else {
                Reply::error(
                    ErrorCode::InvalidState,
                    "the goal already has an input grant",
                )
            };
        }
        match InputGrant::from_bytes(data, origin) {
            Ok(grant) => {
                let input = grant.receipt.clone();
                if let Err(error) =
                    persist_summary(self.store.as_ref(), owner, &goal.summary, Some(&input))
                {
                    return persistence_error(error);
                }
                goal.input = Some(grant);
                Reply::GoalInput { id, input }
            }
            Err(error) => {
                eprintln!("clavenard input grant: {error}");
                Reply::error(ErrorCode::Unavailable, "could not seal the input grant")
            }
        }
    }

    fn start(&mut self, owner: libc::uid_t, id: &GoalId) -> Reply {
        if self
            .active_effect
            .as_ref()
            .is_some_and(|active| &active.goal == id)
        {
            return Reply::error(
                ErrorCode::InvalidState,
                "the goal has an in-flight provider operation",
            );
        }
        let running = self.active_workers();
        let Some(goal) = self.goals.get_mut(id).filter(|goal| goal.owner == owner) else {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        };
        if goal.summary.state != GoalState::Ready {
            return Reply::error(ErrorCode::InvalidState, "only a ready goal can start");
        }
        if goal
            .input_receipt()
            .is_some_and(|receipt| receipt.state == InputState::Discarded)
        {
            return Reply::error(
                ErrorCode::InvalidState,
                "issue the input grant again after recovery",
            );
        }
        if running >= usize::from(self.worker_slots) {
            return Reply::error(ErrorCode::Limit, "all configured worker slots are in use");
        }
        if goal
            .summary
            .definition
            .as_ref()
            .is_some_and(|pin| self.definitions.lookup(pin).is_none())
        {
            return Reply::error(
                ErrorCode::Unavailable,
                "the goal definition digest is unavailable",
            );
        }
        let Some(sandbox) = &self.sandbox else {
            return Reply::error(
                ErrorCode::Unavailable,
                "this daemon has no configured sandbox",
            );
        };
        if goal
            .summary
            .sandbox_sha256
            .as_deref()
            .is_some_and(|requested| requested != sandbox.policy_sha256())
        {
            return Reply::error(
                ErrorCode::Conflict,
                "the admitted execution profile differs",
            );
        }
        if !sandbox.accepts_input() && goal.input.is_some() {
            return Reply::error(
                ErrorCode::Forbidden,
                "the offline machine does not accept a retained input",
            );
        }
        if let (Some(store), Some(generation)) = (&self.store, goal.summary.checkpoint_generation) {
            let checkpoint = match store.checkpoint(id) {
                Ok(checkpoint) => checkpoint,
                Err(error) => return persistence_error(error),
            };
            if let Some(current) = checkpoint.as_ref().filter(|checkpoint| {
                checkpoint.manifest.goal.checkpoint_generation == Some(generation)
            }) {
                if current
                    .manifest
                    .sandbox_sha256
                    .as_deref()
                    .is_some_and(|policy| policy != sandbox.policy_sha256())
                {
                    return Reply::error(
                        ErrorCode::Unavailable,
                        "the checkpoint sandbox policy digest is unavailable",
                    );
                }
                if let Some(input) = current.manifest.required_input()
                    && goal.input_receipt().is_none_or(|current| {
                        current.state != InputState::Issued
                            || !input.permits_reissued_snapshot(current)
                    })
                {
                    return Reply::error(
                        ErrorCode::InvalidState,
                        "restore the checkpoint input before starting",
                    );
                }
            }
        }
        let mut admitted = goal.summary.clone();
        admitted.state = GoalState::Running;
        admitted.worker_sha256 = Some(sandbox.worker_sha256().into());
        admitted.sandbox_sha256 = Some(sandbox.policy_sha256().into());
        admitted.module_sha256 = sandbox.module_sha256().map(str::to_owned);
        let mut dispatched = goal.input_receipt().cloned();
        if let Some(receipt) = &mut dispatched
            && receipt.state == InputState::Issued
        {
            receipt.state = InputState::Dispatched;
        }
        let domain = match sandbox.prepare_domain(id.as_str()) {
            Ok(domain) => domain,
            Err(error) => {
                eprintln!("clavenard worker resource domain: {error}");
                return Reply::error(
                    ErrorCode::Unavailable,
                    "could not prepare the worker domain",
                );
            }
        };
        if let Some(store) = &self.store {
            let identity = match domain.as_ref().map(Domain::identity).transpose() {
                Ok(identity) => identity,
                Err(error) => return persistence_error(error),
            };
            if let Err(error) =
                store.admit(owner, &admitted, dispatched.as_ref(), identity.as_ref())
            {
                return persistence_error(error);
            }
        }
        match sandbox.spawn(
            id.as_str(),
            domain,
            goal.summary.timeout_ms,
            goal.summary.cpu_ms,
            goal.input.as_ref(),
        ) {
            Ok(run) => {
                goal.run = Some(run);
                if let Some(input) = goal.input.as_mut() {
                    input.dispatch();
                }
                goal.summary = admitted;
                Reply::Goal {
                    goal: goal.summary.clone(),
                }
            }
            Err(error) => {
                eprintln!("clavenard worker launch: {error}");
                if let Err(error) = persist_summary(
                    self.store.as_ref(),
                    owner,
                    &goal.summary,
                    goal.input_receipt(),
                ) {
                    admitted.state = GoalState::Interrupted;
                    admitted.outcome = Some(GoalState::Interrupted);
                    goal.summary = admitted;
                    return persistence_error(error);
                }
                Reply::error(ErrorCode::Unavailable, "the sandbox could not start")
            }
        }
    }

    fn cancel(&mut self, owner: libc::uid_t, id: &GoalId) -> Reply {
        let Some(goal) = self.goals.get_mut(id).filter(|goal| goal.owner == owner) else {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        };
        match goal.summary.state {
            GoalState::Running => {
                let run = goal.run.as_mut().expect("running goal has a worker");
                let stopped = match self.sandbox {
                    Some(Backend::Kvm(_)) => run.stop_supervisor(),
                    _ => run.terminate(),
                };
                if let Err(error) = stopped {
                    eprintln!("clavenard worker cancellation: {error}");
                    return Reply::error(ErrorCode::Unavailable, "the worker could not be reaped");
                }
            }
            GoalState::Ready | GoalState::Paused | GoalState::Cancelled => {}
            _ => return Reply::error(ErrorCode::InvalidState, "the goal already has an outcome"),
        }
        goal.finish(GoalState::Cancelled, None, None);
        if let Err(error) = persist_outcome(self.store.as_ref(), goal) {
            return persistence_error(error);
        }
        let reply = Reply::Goal {
            goal: goal.summary.clone(),
        };
        self.stop_effect(id, None);
        reply
    }

    fn close(&mut self, owner: libc::uid_t, id: &GoalId) -> Reply {
        match self.goals.get_mut(id).filter(|goal| goal.owner == owner) {
            Some(goal) => {
                if goal.run.is_some() {
                    return Reply::error(ErrorCode::InvalidState, "the worker is still running");
                }
                let mut summary = goal.summary.clone();
                summary.state = GoalState::Closed;
                let mut input = goal.input_receipt().cloned();
                if let Some(receipt) = &mut input
                    && receipt.state == InputState::Issued
                {
                    receipt.state = InputState::Discarded;
                }
                if let Err(error) =
                    persist_summary(self.store.as_ref(), owner, &summary, input.as_ref())
                {
                    return persistence_error(error);
                }
                goal.discard_unstarted_input();
                goal.summary = summary;
                let reply = Reply::Goal {
                    goal: goal.summary.clone(),
                };
                self.stop_effect(id, None);
                reply
            }
            None => Reply::error(ErrorCode::NotFound, "goal does not exist"),
        }
    }

    fn forget(&mut self, owner: libc::uid_t, id: GoalId, audit_sha256: Option<&str>) -> Reply {
        let std::collections::btree_map::Entry::Occupied(slot) = self.goals.entry(id.clone())
        else {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        };
        if slot.get().owner != owner {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        }
        if slot.get().summary.state != GoalState::Closed {
            return Reply::error(
                ErrorCode::InvalidState,
                "close the goal before forgetting it",
            );
        }
        if let Some(digest) = audit_sha256 {
            let Some(store) = &self.store else {
                return Reply::error(
                    ErrorCode::Unavailable,
                    "audited removal needs durable state",
                );
            };
            match store.forget_audited(owner, &id, digest) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::InvalidInput => {
                    return Reply::error(
                        ErrorCode::Conflict,
                        "the current goal audit digest differs",
                    );
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    return Reply::error(
                        ErrorCode::Conflict,
                        "the goal has unresolved provider reservations",
                    );
                }
                Err(error) => return persistence_error(error),
            }
        } else if let Some(store) = &self.store {
            match store.has_model_operations(&id) {
                Ok(true) => {
                    return Reply::error(
                        ErrorCode::Conflict,
                        "the goal has retained model operations",
                    );
                }
                Ok(false) => {}
                Err(error) => return persistence_error(error),
            }
            if let Err(error) = store.remove(owner, &id) {
                return persistence_error(error);
            }
        }
        slot.remove();
        Reply::GoalForgotten { id }
    }

    fn list(&self, owner: libc::uid_t) -> Reply {
        let goals = self
            .goals
            .values()
            .filter(|goal| goal.owner == owner)
            .map(|goal| goal.summary.clone())
            .collect();
        Reply::GoalList { goals }
    }

    fn usage(&self, owner: libc::uid_t, id: GoalId) -> Reply {
        let Some(goal) = self.goals.get(&id).filter(|goal| goal.owner == owner) else {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        };
        let (usage, complete) = match &goal.run {
            Some(run) => (run.usage(), false),
            None => (Ok(goal.usage), true),
        };
        match usage {
            Ok(Some(usage)) => Reply::GoalUsage {
                id,
                complete,
                usage,
            },
            Ok(None) => Reply::error(ErrorCode::Unavailable, "this goal has no cgroup usage"),
            Err(error) => {
                eprintln!("clavenard worker resource accounting: {error}");
                Reply::error(ErrorCode::Unavailable, "could not read cgroup usage")
            }
        }
    }

    fn result(&self, owner: libc::uid_t, id: GoalId) -> Reply {
        let Some(goal) = self.goals.get(&id).filter(|goal| goal.owner == owner) else {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        };
        match &goal.output {
            Some(stdout) => Reply::GoalResult {
                id,
                stdout_hex: crate::protocol::encode_hex(stdout),
            },
            None => Reply::error(ErrorCode::InvalidState, "the goal has no captured result"),
        }
    }

    fn status(&self, owner: libc::uid_t, id: &GoalId) -> Reply {
        match self.goals.get(id).filter(|goal| goal.owner == owner) {
            Some(goal) => Reply::Goal {
                goal: goal.summary.clone(),
            },
            None => Reply::error(ErrorCode::NotFound, "goal does not exist"),
        }
    }
}

fn persist_summary(
    store: Option<&Store>,
    owner: libc::uid_t,
    summary: &GoalSummary,
    input: Option<&InputReceipt>,
) -> io::Result<()> {
    store.map_or(Ok(()), |store| store.update(owner, summary, input))
}

fn persist_outcome(store: Option<&Store>, goal: &Goal) -> io::Result<()> {
    store.map_or(Ok(()), |store| {
        store.finish(
            goal.owner,
            &goal.summary,
            goal.output.as_deref(),
            goal.usage,
            goal.input_receipt(),
        )
    })
}

fn persistence_error(error: io::Error) -> Reply {
    eprintln!("clavenard durable state: {error}");
    Reply::error(ErrorCode::Unavailable, "could not commit Hosted goal state")
}
