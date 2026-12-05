//! Admit, supervise and settle the worker for a Hosted goal.

use super::{
    Goal, GoalHierarchy, GoalId, GoalState, GoalSummary, Goals, OUTCOME_RETRY_DELAY, cpu_allowance,
    persist_outcome, persist_summary, persistence_error,
};
use crate::backend::Backend;
use crate::cgroup::Domain;
use crate::events::EventCategory;
use crate::process::{Completion, Run};
use crate::protocol::{ErrorCode, Reply};
use crate::sandbox::InputState;
use crate::store::{Store, StoredWorkerOutcome};
use std::io;
use std::time::Instant;

pub(super) struct WorkerOutcome {
    result: StoredWorkerOutcome,
    staged: bool,
    retry_at: Instant,
}

impl WorkerOutcome {
    pub(super) fn restored(result: StoredWorkerOutcome) -> Self {
        Self {
            result,
            staged: true,
            retry_at: Instant::now(),
        }
    }
}

pub(super) fn outcome_pending() -> Reply {
    Reply::error(
        ErrorCode::Unavailable,
        "the worker outcome is awaiting durable storage",
    )
}

impl Goal {
    pub(super) fn finish(
        &mut self,
        state: GoalState,
        exit_code: Option<i32>,
        output: Option<Vec<u8>>,
    ) {
        let outcome = self.collect_worker_outcome(state, exit_code, output);
        self.apply_worker_outcome(outcome);
    }

    fn collect_worker_outcome(
        &mut self,
        state: GoalState,
        exit_code: Option<i32>,
        output: Option<Vec<u8>>,
    ) -> StoredWorkerOutcome {
        self.discard_unstarted_input();
        let usage = match self.run.take() {
            Some(run) => match run.usage() {
                Ok(usage) => usage,
                Err(error) => {
                    eprintln!("clavenard worker resource accounting: {error}");
                    None
                }
            },
            None => self.usage,
        };
        let (state, exit_code, output) =
            if matches!(state, GoalState::Succeeded | GoalState::Failed)
                && usage.is_some_and(|usage| usage.oom_kills > 0)
            {
                (GoalState::MemoryLimit, None, None)
            } else {
                (state, exit_code, output)
            };
        let mut summary = self.summary.clone();
        summary.state = state;
        summary.outcome = Some(state);
        summary.exit_code = exit_code;
        StoredWorkerOutcome {
            summary,
            output,
            usage,
        }
    }

    fn apply_worker_outcome(&mut self, outcome: StoredWorkerOutcome) {
        self.summary = outcome.summary;
        self.output = outcome.output;
        self.usage = outcome.usage;
    }

    fn settle_worker_outcome(
        &mut self,
        store: Option<&Store>,
        result: StoredWorkerOutcome,
    ) -> io::Result<Option<GoalSummary>> {
        self.pending_worker_outcome = Some(WorkerOutcome {
            result,
            staged: false,
            retry_at: Instant::now(),
        });
        self.commit_worker_outcome(store)
    }

    fn commit_worker_outcome(&mut self, store: Option<&Store>) -> io::Result<Option<GoalSummary>> {
        let Some(outcome) = self.pending_worker_outcome.as_mut() else {
            return Ok(None);
        };
        let limit_event = EventCategory::for_worker_limit(outcome.result.summary.state);
        let persisted = store.map_or_else(
            || match self.volatile_events.as_mut().zip(limit_event) {
                Some((events, category)) => {
                    events.record(category, ErrorCode::Limit).map(|()| None)
                }
                None => Ok(None),
            },
            |store| {
                if !outcome.staged {
                    store.stage_worker_outcome(self.owner, &self.summary, &outcome.result)?;
                    outcome.staged = true;
                }
                store.finish(
                    self.owner,
                    &mut outcome.result.summary,
                    outcome.result.output.as_deref(),
                    outcome.result.usage,
                    self.input.as_ref().map(|input| &input.receipt),
                )
            },
        );
        let supervisor = match persisted {
            Ok(supervisor) => supervisor,
            Err(error) => {
                outcome.retry_at = Instant::now() + OUTCOME_RETRY_DELAY;
                return Err(error);
            }
        };
        let outcome = self
            .pending_worker_outcome
            .take()
            .expect("there is a pending worker outcome");
        self.apply_worker_outcome(outcome.result);
        Ok(supervisor)
    }
}

impl Goals {
    pub(super) fn active_workers(&self) -> usize {
        self.goals
            .values()
            .filter(|goal| goal.run.is_some())
            .count()
    }

    pub(super) fn start(&mut self, owner: libc::uid_t, id: &GoalId) -> Reply {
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
        let Some(goal) = self.goals.get(id).filter(|goal| goal.owner == owner) else {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        };
        if goal.summary.state != GoalState::Ready {
            return Reply::error(ErrorCode::InvalidState, "only a ready goal can start");
        }
        if matches!(
            goal.summary.hierarchy,
            Some(GoalHierarchy::Supervisor { .. })
        ) {
            return Reply::error(
                ErrorCode::Forbidden,
                "a supervisor reserves resources for its children",
            );
        }
        if let Some(GoalHierarchy::Child { parent, .. }) = &goal.summary.hierarchy
            && let Err(reply) = self.goals[parent].check_supervision_deadline()
        {
            return reply;
        }
        let goal = self.goals.get_mut(id).expect("checked goal");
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
        let checkpoint = match goal.current_checkpoint(self.store.as_ref()) {
            Ok(checkpoint) => checkpoint,
            Err(error) => return persistence_error(error),
        };
        let Some(sandbox) = self
            .backends
            .lookup(goal.sandbox_digest(checkpoint.as_ref()))
        else {
            return if self.backends.lookup(None).is_none() {
                Reply::error(
                    ErrorCode::Unavailable,
                    "this daemon has no configured sandbox",
                )
            } else if goal.summary.sandbox_sha256.is_some() {
                Reply::error(
                    ErrorCode::Conflict,
                    "the admitted execution profile differs",
                )
            } else {
                Reply::error(
                    ErrorCode::Unavailable,
                    "the checkpoint sandbox policy digest is unavailable",
                )
            };
        };
        if !sandbox.permits_egress(goal.summary.egress)
            || goal.summary.egress.protects_result() && goal.summary.sandbox_sha256.is_none()
        {
            return Reply::error(
                ErrorCode::Unavailable,
                "the selected profile cannot enforce the admitted goal classification",
            );
        }
        if let Some(GoalHierarchy::Child {
            memory_mib: Some(memory_mib),
            ..
        }) = &goal.summary.hierarchy
            && !matches!(sandbox, Backend::Linux(_) if sandbox.limits().is_some_and(|limits| limits.memory_mib == *memory_mib))
        {
            return Reply::error(
                ErrorCode::Conflict,
                "the admitted worker memory limit differs from the sandbox",
            );
        }
        if goal.summary.workspace_bytes.is_some() && !matches!(sandbox, Backend::Linux(_)) {
            return Reply::error(
                ErrorCode::Conflict,
                "the admitted workspace quota requires a Linux worker",
            );
        }
        let cpu_ms = match cpu_allowance(Some(sandbox), goal.summary.cpu_ms) {
            Ok(cpu_ms) => cpu_ms,
            Err(reply) => return reply,
        };
        if checkpoint
            .as_ref()
            .and_then(|checkpoint| checkpoint.manifest.sandbox_sha256.as_deref())
            .is_some_and(|policy| policy != sandbox.policy_sha256())
        {
            return Reply::error(
                ErrorCode::Unavailable,
                "the checkpoint sandbox policy digest is unavailable",
            );
        }
        if !sandbox.accepts_input() && goal.input.is_some() {
            return Reply::error(
                ErrorCode::Forbidden,
                "the offline machine does not accept a retained input",
            );
        }
        if sandbox.requires_input()
            && goal
                .input_receipt()
                .is_none_or(|input| input.state != InputState::Issued)
        {
            return Reply::error(
                ErrorCode::InvalidState,
                match sandbox {
                    Backend::Linux(_) => "issue a sealed newc input archive before starting",
                    Backend::Kvm(_) => "issue a sealed WASI input before starting",
                },
            );
        }
        if let Some(input) = checkpoint
            .as_ref()
            .and_then(|checkpoint| checkpoint.manifest.required_input())
            && goal.input_receipt().is_none_or(|current| {
                current.state != InputState::Issued || !input.permits_reissued_snapshot(current)
            })
        {
            return Reply::error(
                ErrorCode::InvalidState,
                "restore the checkpoint input before starting",
            );
        }
        let mut admitted = goal.summary.clone();
        admitted.state = GoalState::Running;
        admitted.cpu_ms = cpu_ms;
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
            // Persist the domain identity before spawning so restart can find an interrupted worker.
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
            cpu_ms,
            goal.summary.workspace_bytes,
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
                // Roll back the admission while the in-memory goal still holds the original grant.
                if let Err(error) = persist_summary(
                    self.store.as_ref(),
                    owner,
                    &goal.summary,
                    goal.input_receipt(),
                ) {
                    // Settle the durable launch before releasing its reservations.
                    goal.summary = admitted;
                    let outcome = goal.collect_worker_outcome(GoalState::Failed, None, None);
                    if let Ok(Some(supervisor)) =
                        goal.settle_worker_outcome(self.store.as_ref(), outcome)
                    {
                        self.publish_supervisor(supervisor);
                    }
                    return persistence_error(error);
                }
                Reply::error(ErrorCode::Unavailable, "the sandbox could not start")
            }
        }
    }

    pub(super) fn cancel(&mut self, owner: libc::uid_t, id: &GoalId) -> Reply {
        self.stop_with_children(owner, id, GoalState::Cancelled)
    }

    pub(super) fn stop_with_children(
        &mut self,
        owner: libc::uid_t,
        id: &GoalId,
        state: GoalState,
    ) -> Reply {
        let children: Vec<_> = self
            .children(owner, id)
            .filter(|child| child.summary.state.is_ready_or_running())
            .map(|child| child.summary.id.clone())
            .collect();
        let mut failure = None;
        for child in children {
            let reply = self.stop_one(owner, &child, state);
            if matches!(reply, Reply::Error { .. }) {
                failure.get_or_insert(reply);
            }
        }
        if let Some(reply) = failure {
            return reply;
        }
        self.stop_one(owner, id, state)
    }

    pub(super) fn cancel_one(&mut self, owner: libc::uid_t, id: &GoalId) -> Reply {
        self.stop_one(owner, id, GoalState::Cancelled)
    }

    fn stop_one(&mut self, owner: libc::uid_t, id: &GoalId, state: GoalState) -> Reply {
        let Some(goal) = self.goals.get_mut(id).filter(|goal| goal.owner == owner) else {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        };
        if goal.pending_worker_outcome.is_some() {
            return outcome_pending();
        }
        let previous = goal.summary.state;
        match previous {
            GoalState::Running => {
                let run = goal.run.as_mut().expect("running goal has a worker");
                let backend = self.backends.lookup(goal.summary.sandbox_sha256.as_deref());
                if let Err(error) = stop_worker(backend, run) {
                    eprintln!("clavenard worker cancellation: {error}");
                    return Reply::error(ErrorCode::Unavailable, "the worker could not be reaped");
                }
            }
            GoalState::Ready | GoalState::Paused | GoalState::Cancelled => {}
            _ => return Reply::error(ErrorCode::InvalidState, "the goal already has an outcome"),
        }
        let store = self.store.as_ref();
        let settled = if goal.summary.hierarchy.is_some() {
            let mut outcome = goal.collect_worker_outcome(state, None, None);
            if previous == GoalState::Running {
                goal.settle_worker_outcome(store, outcome)
            } else {
                let store = store.expect("goal delegation requires durable state");
                store
                    .finish(
                        owner,
                        &mut outcome.summary,
                        None,
                        outcome.usage,
                        goal.input_receipt(),
                    )
                    .map(|supervisor| {
                        goal.apply_worker_outcome(outcome);
                        supervisor
                    })
            }
        } else {
            goal.finish(state, None, None);
            persist_outcome(store, goal)
        };
        let supervisor = match settled {
            Ok(supervisor) => supervisor,
            Err(error) => return persistence_error(error),
        };
        let reply = Reply::Goal {
            goal: goal.summary.clone(),
        };
        if let Some(summary) = supervisor {
            self.publish_supervisor(summary);
        }
        self.stop_effect(id, None);
        reply
    }

    pub(super) fn usage(&self, owner: libc::uid_t, id: GoalId) -> Reply {
        let Some(goal) = self.goals.get(&id).filter(|goal| goal.owner == owner) else {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        };
        let (usage, complete) = match &goal.run {
            Some(run) => (run.usage(), false),
            None => match &goal.pending_worker_outcome {
                Some(outcome) => (Ok(outcome.result.usage), false),
                None => (Ok(goal.usage), true),
            },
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

    pub(crate) fn outcome_retry_deadline(&self) -> Option<Instant> {
        self.goals
            .values()
            .filter_map(|goal| {
                goal.pending_worker_outcome
                    .as_ref()
                    .map(|outcome| outcome.retry_at)
            })
            .chain(
                self.active_effect
                    .as_ref()
                    .and_then(|effect| effect.pending())
                    .map(|(_, retry_at)| retry_at),
            )
            .min()
    }

    pub(super) fn reap_workers(&mut self) {
        let mut supervisors = Vec::new();
        for goal in self.goals.values_mut() {
            if let Some(outcome) = &goal.pending_worker_outcome {
                if Instant::now() >= outcome.retry_at
                    && let Ok(supervisor) = goal.commit_worker_outcome(self.store.as_ref())
                {
                    supervisors.extend(supervisor);
                }
                continue;
            }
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
                    if let Err(error) = run.terminate() {
                        eprintln!("clavenard worker reap: {error}");
                        continue;
                    }
                    (GoalState::Failed, None, None)
                }
            };
            let mut machine_receipt = None;
            if state == GoalState::Succeeded
                && let Some(Backend::Kvm(machine)) =
                    self.backends.lookup(goal.summary.sandbox_sha256.as_deref())
            {
                match machine.confirm(
                    goal.summary.id.as_str(),
                    output.as_deref().unwrap_or_default(),
                    goal.input_receipt(),
                ) {
                    Ok(receipt) => machine_receipt = Some(receipt),
                    Err(error) => {
                        eprintln!("clavenard machine receipt: {error}");
                        state = GoalState::Failed;
                        exit_code = None;
                        output = None;
                    }
                }
            }
            let mut outcome = goal.collect_worker_outcome(state, exit_code, output);
            if let Some(receipt) = machine_receipt {
                outcome.summary.machine = Some(receipt);
            }
            match goal.settle_worker_outcome(self.store.as_ref(), outcome) {
                Ok(supervisor) => supervisors.extend(supervisor),
                Err(error) => {
                    let _ = persistence_error(error);
                }
            }
        }
        for supervisor in supervisors {
            self.publish_supervisor(supervisor);
        }
    }

    pub(super) fn shutdown_workers(&mut self) -> io::Result<()> {
        let mut outcome = Ok(());
        for goal in self.goals.values_mut() {
            let saved = if goal.pending_worker_outcome.is_some() {
                goal.commit_worker_outcome(self.store.as_ref())
            } else if let Some(run) = goal.run.as_mut() {
                let backend = self.backends.lookup(goal.summary.sandbox_sha256.as_deref());
                stop_worker(backend, run).and_then(|()| {
                    goal.finish(GoalState::Interrupted, None, None);
                    persist_outcome(self.store.as_ref(), goal)
                })
            } else {
                continue;
            };
            if let Err(error) = saved {
                eprintln!("clavenard worker shutdown: {error}");
                if outcome.is_ok() {
                    outcome = Err(error);
                }
            }
        }
        outcome
    }
}

fn stop_worker(backend: Option<&Backend>, run: &mut Run) -> io::Result<()> {
    if matches!(backend, Some(Backend::Kvm(_))) {
        // Let the launcher clean up the guest before forcibly draining its cgroup.
        run.stop_supervisor()
    } else {
        run.terminate()
    }
}
