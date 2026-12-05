//! Owned goal records for the Linux control plane.

mod checkpoint_api;
mod effects;
mod hierarchy;
mod publication_api;
mod reflex_api;
mod worker;

use self::effects::ReceiptAction;
use crate::backend::{Backend, Backends};
use crate::broker::{ActiveEffect, Broker, EffectKind};
use crate::cgroup::{MAX_CPU_MS, ResourceUsage};
use crate::checkpoint::Checkpoint;
use crate::definitions::{DefinitionPin, Definitions, Provider};
use crate::events::{self, EventQuery};
use crate::ledger::{ModelCostPolicy, ModelLimits};
use crate::machine::MachineReceipt;
use crate::process::{Run, WorkerWait};
use crate::protocol::{CreateGoal, ErrorCode, Operation, Reply, valid_id, valid_sha256};
use crate::publication::PublicationRoot;
use crate::sandbox::{
    InputGrant, InputOrigin, InputReceipt, InputState, MAX_INPUT_BYTES, valid_workspace_bytes,
};
use crate::store::Store;
pub(crate) use hierarchy::{GoalHierarchy, measured_charge, validate_inventory};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io;
use std::time::Duration;

pub const MAX_GOALS: usize = 64;
pub const MAX_WORKER_SLOTS: u16 = 4;
const MAX_NAME_BYTES: usize = 48;
const MAX_WALL_MS: u32 = 3000;
const OUTCOME_RETRY_DELAY: Duration = Duration::from_millis(250);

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
        if !valid_id(&value) {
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
    Internal,
    Confidential,
    Secret,
}

impl EgressPolicy {
    pub const fn is_grant_controlled(&self) -> bool {
        matches!(self, Self::GrantControlled)
    }

    pub const fn permits_effect(self, kind: EffectKind) -> bool {
        matches!(
            (self, kind),
            (Self::GrantControlled, _) | (Self::Internal, EffectKind::Model)
        )
    }

    pub const fn protects_result(self) -> bool {
        matches!(self, Self::Internal | Self::Confidential | Self::Secret)
    }

    pub const fn requires_volatile_state(self) -> bool {
        matches!(self, Self::Secret)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GoalSummary {
    pub id: GoalId,
    pub name: String,
    pub state: GoalState,
    #[serde(default, skip_serializing_if = "EgressPolicy::is_grant_controlled")]
    pub egress: EgressPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_generation: Option<u32>,
    pub timeout_ms: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub definition: Option<DefinitionPin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_token_ceiling: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inference_request_ceiling: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_cost: Option<ModelCostPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_ceiling: Option<u8>,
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
    pub workspace_bytes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hierarchy: Option<GoalHierarchy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<GoalState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
}

impl GoalSummary {
    pub(crate) fn owner_model_limits(&self) -> ModelLimits {
        ModelLimits {
            tokens: self.model_token_ceiling,
            requests: self.inference_request_ceiling,
            cost: self.model_cost,
        }
    }

    pub(crate) fn hide_protected_completion(&mut self) {
        if self.egress.protects_result() {
            self.exit_code = None;
        }
    }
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

impl GoalState {
    pub(crate) fn is_ready_or_running(self) -> bool {
        matches!(self, Self::Ready | Self::Running)
    }
}

struct Goal {
    owner: libc::uid_t,
    summary: GoalSummary,
    run: Option<Run>,
    output: Option<Vec<u8>>,
    input: Option<InputGrant>,
    usage: Option<ResourceUsage>,
    pending_worker_outcome: Option<worker::WorkerOutcome>,
    volatile_events: Option<events::VolatileEvents>,
}

impl Goal {
    fn model_limits(&self, definition_limit: Option<u32>) -> ModelLimits {
        let owner = self.summary.owner_model_limits();
        ModelLimits {
            tokens: definition_limit.map(|limit| owner.tokens.unwrap_or(limit).min(limit)),
            ..owner
        }
    }

    fn model_cost_matches(&self, fee: Option<u64>) -> bool {
        self.summary
            .model_cost
            .is_none_or(|cost| fee == Some(cost.request_usd_micros))
    }

    fn tool_call_limit(&self, definition_limit: u8) -> u8 {
        self.summary
            .tool_call_ceiling
            .unwrap_or(definition_limit)
            .min(definition_limit)
    }

    fn accepts_work(&self) -> bool {
        self.pending_worker_outcome.is_none() && self.summary.state.is_ready_or_running()
    }

    fn input_receipt(&self) -> Option<&InputReceipt> {
        self.input.as_ref().map(|grant| &grant.receipt)
    }

    fn current_checkpoint(&self, store: Option<&Store>) -> io::Result<Option<Checkpoint>> {
        let (Some(store), Some(generation)) = (store, self.summary.checkpoint_generation) else {
            return Ok(None);
        };
        Ok(store.checkpoint(&self.summary.id)?.filter(|checkpoint| {
            checkpoint.manifest.goal.checkpoint_generation == Some(generation)
        }))
    }

    fn sandbox_digest<'a>(&'a self, checkpoint: Option<&'a Checkpoint>) -> Option<&'a str> {
        self.summary.sandbox_sha256.as_deref().or_else(|| {
            checkpoint.and_then(|checkpoint| checkpoint.manifest.sandbox_sha256.as_deref())
        })
    }

    fn discard_unstarted_input(&mut self) {
        if let Some(input) = self.input.as_mut() {
            input.discard_unstarted();
        }
    }
}

pub struct Goals {
    goals: BTreeMap<GoalId, Goal>,
    backends: Backends,
    store: Option<Store>,
    definitions: Definitions,
    broker: Option<Broker>,
    publication: Option<PublicationRoot>,
    worker_slots: u16,
    active_effect: Option<ActiveEffect>,
}

impl Goals {
    pub fn new(
        backends: Backends,
        store: Option<Store>,
        definitions: Definitions,
        broker: Option<Broker>,
        publication: Option<PublicationRoot>,
        worker_slots: u16,
        owner: libc::uid_t,
    ) -> io::Result<Self> {
        let mut goals = BTreeMap::new();
        let mut supervisors = Vec::new();
        if let Some(store) = &store {
            for stored in store.load(owner)? {
                let mut summary = stored.summary;
                let mut input = stored.input;
                let mut usage = stored.usage;
                let pending_worker_outcome = store
                    .worker_outcome(&summary)?
                    .map(worker::WorkerOutcome::restored);
                let running = summary.state == GoalState::Running;
                let interrupted = running && pending_worker_outcome.is_none();
                let recovered_domain = if running {
                    match store.worker_domain(&summary.id)? {
                        Some(identity) => {
                            backends.recover_domain(summary.id.as_str(), &identity)?
                        }
                        None => None,
                    }
                } else {
                    None
                };
                if let Some(domain) = &recovered_domain {
                    domain.drain()?;
                    if interrupted {
                        usage = match domain.usage() {
                            Ok(measured) => Some(measured),
                            Err(error) => {
                                eprintln!(
                                    "clavenard interrupted worker resource accounting: {error}"
                                );
                                None
                            }
                        };
                    }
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
                    supervisors.extend(store.finish(
                        owner,
                        &mut summary,
                        None,
                        usage,
                        input.as_ref(),
                    )?);
                } else if changed {
                    store.update(owner, &summary, input.as_ref())?;
                }
                drop(recovered_domain);
                store.recover_reflex(&summary.id, input.as_ref())?;
                if summary.state == GoalState::Paused && store.checkpoint(&summary.id)?.is_none() {
                    store.checkpoint_pause(
                        owner,
                        &summary,
                        input.as_ref(),
                        summary.sandbox_sha256.as_deref(),
                    )?;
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
                        pending_worker_outcome,
                        volatile_events: None,
                    },
                );
            }
        }
        let active_effect = match &store {
            Some(store) => store.recover_provider_outcome()?,
            None => None,
        };
        if let Some(active) = &active_effect
            && goals.get(&active.goal).is_none_or(|goal| {
                goal.summary.state != GoalState::Ready
                    || !goal.summary.egress.permits_effect(active.kind)
            })
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "stored provider outcome has no eligible goal",
            ));
        }
        let mut service = Self {
            goals,
            backends,
            store,
            definitions,
            broker,
            publication,
            worker_slots,
            active_effect,
        };
        for supervisor in supervisors {
            service.publish_supervisor(supervisor);
        }
        Ok(service)
    }

    pub fn wait_targets(&self) -> impl Iterator<Item = WorkerWait<'_>> {
        self.goals
            .values()
            .filter_map(|goal| goal.run.as_ref().map(Run::wait_targets))
            .chain(
                self.active_effect
                    .as_ref()
                    .and_then(ActiveEffect::wait_targets),
            )
    }

    pub fn shutdown(&mut self) -> io::Result<()> {
        self.reap();
        let workers = self.shutdown_workers();
        let effect = self.shutdown_effect();
        workers.and(effect)
    }

    pub fn reap(&mut self) {
        self.expire_supervisors();
        self.reap_workers();
        self.reap_effect();
    }

    pub fn handle(&mut self, owner: libc::uid_t, operation: Operation) -> Reply {
        let show_model_result = matches!(
            &operation,
            Operation::ModelStatus {
                show_protected: true,
                ..
            }
        );
        let observed = events::observed_operation(&operation)
            .filter(|(id, _)| self.goals.get(id).is_some_and(|goal| goal.owner == owner))
            .map(|(id, category)| (id.clone(), category));
        let mut reply = self.handle_operation(owner, operation);
        if let (Some((id, category)), Some(reason)) = (observed, events::reason(&reply)) {
            if let Some(store) = &self.store {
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
            } else if let Some(log) = self
                .goals
                .get_mut(&id)
                .and_then(|goal| goal.volatile_events.as_mut())
                && let Err(error) = log.record(category, reason)
            {
                return persistence_error(error);
            }
        }
        match &mut reply {
            Reply::Goal { goal } => goal.hide_protected_completion(),
            Reply::GoalList { goals } => {
                for goal in goals {
                    goal.hide_protected_completion();
                }
            }
            Reply::ModelOperation { id, operation }
                if !show_model_result
                    && self
                        .goals
                        .get(id)
                        .is_some_and(|goal| goal.summary.egress == EgressPolicy::Internal) =>
            {
                operation.result = None;
            }
            _ => {}
        }
        reply
    }

    fn handle_operation(&mut self, owner: libc::uid_t, operation: Operation) -> Reply {
        match operation {
            Operation::Features {} => {
                let sandbox = self.backends.lookup(None);
                Reply::Features {
                    backend: sandbox.map_or("linux", Backend::name).into(),
                    worker_slots: self.worker_slots,
                    active_workers: self.active_workers(),
                    persistent_goals: self.store.is_some(),
                    publication: self.publication.is_some(),
                    sandbox: sandbox.map(Backend::info),
                    additional_sandboxes: self.backends.alternatives(),
                }
            }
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
            Operation::CheckpointInspect { id, show_protected } => {
                self.inspect_checkpoint(owner, id, show_protected)
            }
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
            Operation::GoalResult { id, show_protected } => self.result(owner, id, show_protected),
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
                reissue_grant,
            } => self.grant_input(owner, id, &data_hex, native_tree, reissue_grant.as_deref()),
            Operation::GoalStart { id } => self.start(owner, &id),
            Operation::Definitions {} => Reply::Definitions {
                agents: self.definitions.list(),
            },
            Operation::PublicationStage {
                id,
                target,
                tool_request_id,
            } => self.stage_publication(owner, id, target, tool_request_id.as_deref()),
            Operation::PublicationDiff {
                id,
                base_archive_hex,
            } => self.publication_diff(owner, id, base_archive_hex.as_deref()),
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
            Operation::ToolCancel { id, request_id } => self.provider_receipt(
                owner,
                id,
                &request_id,
                EffectKind::Tool,
                ReceiptAction::Cancel,
            ),
            Operation::ToolBudget { id } => self.provider_budget(owner, id, EffectKind::Tool),
            Operation::ToolStatus { id, request_id } => self.provider_receipt(
                owner,
                id,
                &request_id,
                EffectKind::Tool,
                ReceiptAction::Read,
            ),
            Operation::ModelReserve {
                id,
                request_id,
                tokens,
            } => self.reserve_model(owner, id, request_id, tokens),
            Operation::ModelCancel { id, request_id } => self.provider_receipt(
                owner,
                id,
                &request_id,
                EffectKind::Model,
                ReceiptAction::Cancel,
            ),
            Operation::ModelBudget { id } => self.provider_budget(owner, id, EffectKind::Model),
            Operation::ModelDispatch { id, request_id } => {
                self.dispatch_model(owner, id, &request_id)
            }
            Operation::ModelStatus { id, request_id, .. } => self.provider_receipt(
                owner,
                id,
                &request_id,
                EffectKind::Model,
                ReceiptAction::Read,
            ),
            Operation::GoalCreate(request) => self.create(owner, request),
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
        let Some(goal) = self.goals.get(&id).filter(|goal| goal.owner == owner) else {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        };
        match (&self.store, &goal.volatile_events) {
            (None, None) => Reply::error(ErrorCode::Unavailable, "goal events need durable state"),
            _ if !query.valid() => Reply::error(
                ErrorCode::InvalidRequest,
                "invalid audit cursor or page limit",
            ),
            (_, Some(events)) => Reply::GoalEvents {
                id,
                log: events.log(query),
            },
            (Some(store), None) => match store.event_log(&id, query) {
                Ok(log) => Reply::GoalEvents { id, log },
                Err(error) => persistence_error(error),
            },
        }
    }

    fn create(&mut self, owner: libc::uid_t, mut request: CreateGoal) -> Reply {
        let (parent_update, input, memory_mib) = match self.prepare_hierarchy(owner, &mut request) {
            Ok(Some(admission)) => (
                Some(admission.supervisor),
                admission.input,
                admission.memory_mib,
            ),
            Ok(None) => (None, None, None),
            Err(reply) => return reply,
        };
        let CreateGoal {
            name,
            timeout_ms,
            cpu_ms,
            workspace_bytes,
            child_cpu_ms,
            child_memory_mib,
            child_deadline_ms,
            child_limit,
            parent,
            parent_input,
            definition,
            model_tokens,
            inference_requests,
            model_cost_usd_micros,
            tool_calls,
            egress,
            sandbox_sha256,
        } = request;
        if egress.requires_volatile_state() && self.store.is_some() {
            return Reply::error(ErrorCode::Forbidden, "Secret goals require volatile state");
        }
        let registered = definition
            .as_ref()
            .and_then(|pin| self.definitions.lookup(pin));
        if definition.is_some() && registered.is_none() {
            return Reply::error(
                ErrorCode::Unavailable,
                "the requested definition digest is unavailable",
            );
        }
        let model_cost = if let Some(limit_usd_micros) = model_cost_usd_micros {
            if !egress.permits_effect(EffectKind::Model) {
                return Reply::error(ErrorCode::Forbidden, "the goal cannot use a model provider");
            }
            let Some(request_usd_micros) = registered
                .and_then(|definition| definition.provider.as_ref())
                .and_then(Provider::request_cost_usd_micros)
                .filter(|_| self.store.is_some())
            else {
                return Reply::error(
                    ErrorCode::Unavailable,
                    "a cost ceiling needs durable state and a pinned provider with a fixed request charge",
                );
            };
            Some(ModelCostPolicy {
                request_usd_micros,
                limit_usd_micros,
            })
        } else {
            None
        };
        if egress == EgressPolicy::Internal
            && (self.store.is_none()
                || registered.is_none_or(|definition| definition.provider.is_none()))
        {
            return Reply::error(
                ErrorCode::Unavailable,
                "Internal goals require a pinned inference definition and durable accounting",
            );
        }
        let timeout_ms = timeout_ms.unwrap_or(MAX_WALL_MS);
        if !(1..=MAX_WALL_MS).contains(&timeout_ms) {
            return Reply::error(
                ErrorCode::InvalidRequest,
                "wall time must be between 1 and 3000 milliseconds",
            );
        }
        let pin = sandbox_sha256.as_deref();
        if pin.is_some_and(|digest| !valid_sha256(digest)) {
            return Reply::error(
                ErrorCode::InvalidRequest,
                "expected a lowercase sandbox SHA-256",
            );
        }
        let sandbox = match configured_backend(&self.backends, pin) {
            Ok(sandbox) => sandbox,
            Err(reply) => return reply,
        };
        if let Some(bytes) = workspace_bytes {
            if !valid_workspace_bytes(bytes) {
                return Reply::error(
                    ErrorCode::InvalidRequest,
                    "workspace size must be a multiple of 4096 bytes from 4096 to 65536",
                );
            }
            if !matches!(sandbox, Some(Backend::Linux(_))) || child_cpu_ms.is_some() {
                return Reply::error(
                    ErrorCode::Unavailable,
                    "a workspace quota requires a goal that runs a Linux worker",
                );
            }
        }
        if (child_cpu_ms.is_some() || parent.is_some())
            && !matches!(sandbox, Some(backend @ Backend::Linux(_)) if backend.limits().is_some())
        {
            return Reply::error(
                ErrorCode::Unavailable,
                "goal delegation needs a delegated Linux sandbox",
            );
        }
        let memory = if let Some(limit_mib) = child_memory_mib {
            let worker_mib = sandbox
                .and_then(Backend::limits)
                .expect("supervisors require delegated limits")
                .memory_mib;
            if limit_mib < u32::from(worker_mib) {
                return Reply::error(
                    ErrorCode::InvalidRequest,
                    "the supervisor memory ceiling must fit one worker",
                );
            }
            Some(hierarchy::ChildMemoryBudget {
                limit_mib,
                reserved_mib: 0,
            })
        } else {
            None
        };
        let deadline = match child_deadline_ms
            .map(|ms| crate::boot_deadline::BootDeadline::after(u64::from(ms)))
            .transpose()
        {
            Ok(deadline) => deadline,
            Err(error) => return persistence_error(error),
        };
        let hierarchy = child_cpu_ms.map_or_else(
            || {
                parent.map(|parent| GoalHierarchy::Child {
                    parent,
                    charged_cpu_ms: None,
                    source_grant_id: parent_input,
                    memory_mib,
                })
            },
            |_| {
                Some(GoalHierarchy::Supervisor {
                    reserved_cpu_ms: 0,
                    memory,
                    deadline,
                    child_limit,
                })
            },
        );
        if matches!(hierarchy, Some(GoalHierarchy::Child { .. }))
            && sandbox.is_some_and(Backend::requires_input)
            && input.is_none()
        {
            return Reply::error(
                ErrorCode::InvalidRequest,
                "select the supervisor's input archive for this child",
            );
        }
        if !sandbox.map_or(
            !egress.protects_result() || egress == EgressPolicy::Internal,
            |backend| backend.permits_egress(egress),
        ) {
            return Reply::error(
                ErrorCode::Unavailable,
                if egress.protects_result() {
                    "protected goals require a pinned Wasm module in an approved profile"
                } else if matches!(sandbox, Some(Backend::Kvm(machine)) if machine.info.classification == Some(EgressPolicy::Internal))
                {
                    "the selected profile requires an Internal goal"
                } else {
                    "the selected profile requires a Confidential goal"
                },
            );
        }
        let cpu_ms = match cpu_allowance(sandbox, cpu_ms) {
            Ok(cpu_ms) => cpu_ms,
            Err(reply) => return reply,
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
            model_token_ceiling: model_tokens,
            inference_request_ceiling: inference_requests,
            model_cost,
            tool_call_ceiling: tool_calls,
            worker_sha256: None,
            sandbox_sha256: sandbox_sha256.or_else(|| {
                sandbox
                    .filter(|backend| {
                        egress.protects_result()
                            || hierarchy.is_some()
                            || workspace_bytes.is_some()
                            || self.backends.has_alternatives()
                            || matches!(backend, Backend::Kvm(_))
                    })
                    .map(|backend| backend.policy_sha256().into())
            }),
            module_sha256: None,
            machine: None,
            cpu_ms,
            workspace_bytes,
            hierarchy,
            outcome: None,
            exit_code: None,
        };
        if let Some(store) = &self.store
            && let Err(error) = store.insert(
                owner,
                &summary,
                input.as_ref().map(|grant| &grant.receipt),
                parent_update.as_ref(),
            )
        {
            return persistence_error(error);
        }
        slot.insert(Goal {
            owner,
            summary: summary.clone(),
            run: None,
            output: None,
            input,
            usage: None,
            pending_worker_outcome: None,
            volatile_events: egress
                .requires_volatile_state()
                .then(events::VolatileEvents::default),
        });
        if let Some(parent) = parent_update {
            self.publish_supervisor(parent);
        }
        Reply::Goal { goal: summary }
    }

    fn revoke_input(&mut self, owner: libc::uid_t, id: GoalId, expected: Option<&str>) -> Reply {
        let Some(goal) = self.goals.get(&id).filter(|goal| goal.owner == owner) else {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        };
        if goal.pending_worker_outcome.is_some() {
            return worker::outcome_pending();
        }
        let Some(input) = goal.input.as_ref() else {
            return Reply::error(ErrorCode::NotFound, "the goal has no input grant");
        };
        if goal.delegated_input_source().is_some() {
            return Reply::error(
                ErrorCode::Forbidden,
                "cancel the child or revoke the supervisor's input grant",
            );
        }
        if let Some(expected) = expected {
            if !valid_id(expected) {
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
        let mut receipt = input.receipt.clone();
        receipt.state = InputState::Revoked;
        if matches!(
            goal.summary.hierarchy,
            Some(GoalHierarchy::Supervisor { .. })
        ) && let Some(source) = receipt.grant_id.as_deref()
        {
            let children: Vec<_> = self
                .children(owner, &id)
                .filter(|child| {
                    child.summary.state.is_ready_or_running()
                        && child.delegated_input_source() == Some(source)
                })
                .map(|child| child.summary.id.clone())
                .collect();
            for child in children {
                let reply = self.cancel_one(owner, &child);
                if matches!(reply, Reply::Error { .. }) {
                    return reply;
                }
            }
        }
        let goal = self
            .goals
            .get_mut(&id)
            .expect("the input grant retains its owning goal");
        if let Some(run) = goal.run.as_mut()
            && let Err(error) = run.terminate()
        {
            eprintln!("clavenard input revocation: {error}");
            return Reply::error(ErrorCode::Unavailable, "the worker could not be reaped");
        }
        if !was_running
            && let Err(error) =
                persist_summary(self.store.as_ref(), owner, &goal.summary, Some(&receipt))
        {
            return persistence_error(error);
        }
        goal.input.as_mut().expect("validated input grant").revoke();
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
        reissue_grant: Option<&str>,
    ) -> Reply {
        let Some(data) = crate::protocol::decode_hex(encoded, MAX_INPUT_BYTES) else {
            return Reply::error(
                ErrorCode::InvalidRequest,
                format!("expected up to {MAX_INPUT_BYTES} input bytes as lowercase hexadecimal"),
            );
        };
        if let Some(expected) = reissue_grant {
            if native_tree.is_some() || !valid_id(expected) {
                return Reply::error(
                    ErrorCode::InvalidRequest,
                    "supply one direct supervisor input grant ID",
                );
            }
            return self.reissue_supervised_input(owner, id, expected, &data);
        }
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
        let Some(goal) = self.goals.get(&id).filter(|goal| goal.owner == owner) else {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        };
        match &goal.summary.hierarchy {
            Some(GoalHierarchy::Child { .. }) => {
                return Reply::error(
                    ErrorCode::Forbidden,
                    "child input must come from its supervisor",
                );
            }
            Some(GoalHierarchy::Supervisor { .. }) => {
                if let Err(reply) = goal.check_supervision_deadline() {
                    return reply;
                }
                if !matches!(origin, InputOrigin::Direct) {
                    return Reply::error(
                        ErrorCode::Forbidden,
                        "a supervisor accepts direct sealed input",
                    );
                }
                if goal
                    .input_receipt()
                    .is_some_and(|input| input.state != InputState::Issued)
                    && self.children(owner, &id).any(|child| {
                        child.summary.state.is_ready_or_running()
                            && child.delegated_input_source().is_some()
                    })
                {
                    return Reply::error(
                        ErrorCode::Conflict,
                        "cancel children using the earlier grant before replacing it",
                    );
                }
            }
            None => {}
        }
        let checkpoint = match goal.current_checkpoint(self.store.as_ref()) {
            Ok(checkpoint) => checkpoint,
            Err(error) => return persistence_error(error),
        };
        let sandbox = match self
            .backends
            .lookup(goal.sandbox_digest(checkpoint.as_ref()))
        {
            Some(sandbox) => Some(sandbox),
            // Legacy goals can reissue their exact checkpoint input before
            // the checkpoint's profile is restored. Admission still needs it.
            None => {
                match configured_backend(&self.backends, goal.summary.sandbox_sha256.as_deref()) {
                    Ok(sandbox) => sandbox,
                    Err(reply) => return reply,
                }
            }
        };
        if sandbox.is_some_and(|profile| !profile.accepts_input()) {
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
        if let Some(maximum) = sandbox.and_then(Backend::input_max_bytes)
            && data.len() > maximum
        {
            return Reply::error(
                ErrorCode::Forbidden,
                format!("the input exceeds the execution profile limit of {maximum} bytes"),
            );
        }
        if let Some(Backend::Linux(sandbox)) = sandbox
            && let Err(error) = sandbox.validate_input(data)
        {
            return Reply::error(ErrorCode::InvalidRequest, error.to_string());
        }
        if checkpoint
            .as_ref()
            .and_then(|checkpoint| checkpoint.manifest.required_input())
            .is_some_and(|expected| !expected.matches_payload(data, &origin, true))
        {
            return Reply::error(
                ErrorCode::Forbidden,
                "the input differs from the logical checkpoint",
            );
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
                self.goals
                    .get_mut(&id)
                    .expect("the input goal still exists")
                    .input = Some(grant);
                Reply::GoalInput { id, input }
            }
            Err(error) => {
                eprintln!("clavenard input grant: {error}");
                Reply::error(ErrorCode::Unavailable, "could not seal the input grant")
            }
        }
    }

    fn close(&mut self, owner: libc::uid_t, id: &GoalId) -> Reply {
        if self
            .children(owner, id)
            .any(|child| child.summary.state.is_ready_or_running())
        {
            return Reply::error(
                ErrorCode::InvalidState,
                "the supervisor still has active children",
            );
        }
        match self.goals.get_mut(id).filter(|goal| goal.owner == owner) {
            Some(goal) => {
                if goal.pending_worker_outcome.is_some() {
                    return worker::outcome_pending();
                }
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
                let updated_supervisor = if goal.summary.state == GoalState::Ready
                    && matches!(goal.summary.hierarchy, Some(GoalHierarchy::Child { .. }))
                {
                    self.store
                        .as_ref()
                        .expect("goal delegation requires durable state")
                        .finish(owner, &mut summary, None, None, input.as_ref())
                } else {
                    persist_summary(self.store.as_ref(), owner, &summary, input.as_ref())
                        .map(|()| None)
                };
                let updated_supervisor = match updated_supervisor {
                    Ok(summary) => summary,
                    Err(error) => return persistence_error(error),
                };
                goal.discard_unstarted_input();
                goal.summary = summary;
                let reply = Reply::Goal {
                    goal: goal.summary.clone(),
                };
                if let Some(summary) = updated_supervisor {
                    self.publish_supervisor(summary);
                }
                self.stop_effect(id, None);
                reply
            }
            None => Reply::error(ErrorCode::NotFound, "goal does not exist"),
        }
    }

    fn forget(&mut self, owner: libc::uid_t, id: GoalId, audit_sha256: Option<&str>) -> Reply {
        if self.children(owner, &id).next().is_some() {
            return Reply::error(
                ErrorCode::InvalidState,
                "forget the retained children first",
            );
        }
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

    fn result(&self, owner: libc::uid_t, id: GoalId, show_protected: bool) -> Reply {
        let Some(goal) = self.goals.get(&id).filter(|goal| goal.owner == owner) else {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        };
        match &goal.output {
            Some(_) if goal.summary.egress.protects_result() && !show_protected => Reply::error(
                ErrorCode::Forbidden,
                "collect a protected result with --show-protected",
            ),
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

fn configured_backend<'a>(
    backends: &'a Backends,
    digest: Option<&str>,
) -> Result<Option<&'a Backend>, Reply> {
    let sandbox = backends.lookup(digest);
    if digest.is_some() && sandbox.is_none() {
        return Err(Reply::error(
            ErrorCode::Unavailable,
            "the sandbox policy digest is unavailable",
        ));
    }
    Ok(sandbox)
}

fn cpu_allowance(sandbox: Option<&Backend>, requested: Option<u32>) -> Result<Option<u32>, Reply> {
    let limits = sandbox.and_then(Backend::limits);
    match (requested, limits) {
        (Some(cpu), Some(limits)) if (1..=limits.cpu_ms.unwrap_or(MAX_CPU_MS)).contains(&cpu) => {
            Ok(Some(cpu))
        }
        (Some(_), None) => Err(Reply::error(
            ErrorCode::Unavailable,
            "a CPU budget needs delegated cgroups",
        )),
        (Some(_), Some(_)) => Err(Reply::error(
            ErrorCode::InvalidRequest,
            "CPU allowance is outside the sandbox budget",
        )),
        (None, limits) => Ok(limits.and_then(|limits| limits.cpu_ms)),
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

fn persist_outcome(store: Option<&Store>, goal: &mut Goal) -> io::Result<Option<GoalSummary>> {
    store.map_or(Ok(None), |store| {
        let input = goal.input.as_ref().map(|grant| &grant.receipt);
        store.finish(
            goal.owner,
            &mut goal.summary,
            goal.output.as_deref(),
            goal.usage,
            input,
        )
    })
}

fn persistence_error(error: io::Error) -> Reply {
    eprintln!("clavenard durable state: {error}");
    Reply::error(ErrorCode::Unavailable, "could not commit Hosted goal state")
}
