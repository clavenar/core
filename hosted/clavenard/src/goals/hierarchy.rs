//! Bound offline Linux child work and delegate sealed input.

use super::{
    EgressPolicy, Goal, GoalId, GoalState, GoalSummary, Goals, OUTCOME_RETRY_DELAY,
    configured_backend, persistence_error, valid_id, valid_sha256,
};
use crate::backend::Backend;
use crate::boot_deadline::BootDeadline;
use crate::cgroup::ResourceUsage;
use crate::protocol::{CreateGoal, ErrorCode, Reply};
use crate::sandbox::{InputGrant, InputOrigin, InputState};
use crate::store::StoredGoal;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChildMemoryBudget {
    pub limit_mib: u32,
    pub reserved_mib: u32,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "role", rename_all = "kebab-case", deny_unknown_fields)]
pub enum GoalHierarchy {
    Supervisor {
        reserved_cpu_ms: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        memory: Option<ChildMemoryBudget>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        deadline: Option<BootDeadline>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        child_limit: Option<u16>,
    },
    Child {
        parent: GoalId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        charged_cpu_ms: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_grant_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        memory_mib: Option<u16>,
    },
}

pub(super) struct ChildAdmission {
    pub supervisor: GoalSummary,
    pub input: Option<InputGrant>,
    pub memory_mib: Option<u16>,
}

impl Goal {
    fn supervision_deadline(&self) -> Option<&BootDeadline> {
        match &self.summary.hierarchy {
            Some(GoalHierarchy::Supervisor { deadline, .. })
                if self.summary.state == GoalState::Ready =>
            {
                deadline.as_ref()
            }
            _ => None,
        }
    }

    pub(super) fn check_supervision_deadline(&self) -> Result<(), Reply> {
        if let Some(deadline) = self.supervision_deadline()
            && !deadline.is_current().map_err(persistence_error)?
        {
            return Err(Reply::error(
                ErrorCode::Limit,
                "the supervisor deadline elapsed",
            ));
        }
        Ok(())
    }

    pub(super) fn delegated_input_source(&self) -> Option<&str> {
        match &self.summary.hierarchy {
            Some(GoalHierarchy::Child {
                source_grant_id, ..
            }) => source_grant_id.as_deref(),
            _ => None,
        }
    }
}

impl Goals {
    pub(super) fn prepare_hierarchy(
        &self,
        owner: libc::uid_t,
        request: &mut CreateGoal,
    ) -> Result<Option<ChildAdmission>, Reply> {
        if request
            .parent_input
            .as_deref()
            .is_some_and(|id| request.parent.is_none() || !valid_id(id))
        {
            return Err(Reply::error(
                ErrorCode::InvalidRequest,
                "supply a supervisor and a valid input grant ID",
            ));
        }
        if request.child_memory_mib.is_some() && request.child_cpu_ms.is_none() {
            return Err(Reply::error(
                ErrorCode::InvalidRequest,
                "a supervisor memory ceiling requires a supervisor CPU budget",
            ));
        }
        if request
            .child_deadline_ms
            .is_some_and(|lifetime| lifetime == 0 || request.child_cpu_ms.is_none())
        {
            return Err(Reply::error(
                ErrorCode::InvalidRequest,
                "a shared deadline requires a positive duration and a supervisor CPU budget",
            ));
        }
        if request.child_limit.is_some() && request.child_cpu_ms.is_none() {
            return Err(Reply::error(
                ErrorCode::InvalidRequest,
                "a child limit requires a supervisor CPU budget",
            ));
        }
        if request.child_cpu_ms.is_none() && request.parent.is_none() {
            return Ok(None);
        }
        if request.egress != EgressPolicy::Offline
            || request.definition.is_some()
            || request.model_tokens.is_some()
            || request.inference_requests.is_some()
            || request.model_cost_usd_micros.is_some()
            || request.tool_calls.is_some()
        {
            return Err(Reply::error(
                ErrorCode::Forbidden,
                "goal delegation requires offline worker authority",
            ));
        }
        if self.store.is_none() {
            return Err(Reply::error(
                ErrorCode::Unavailable,
                "goal delegation requires durable state",
            ));
        }
        if let Some(budget) = request.child_cpu_ms {
            if request.parent.is_some() || request.cpu_ms.is_some() {
                return Err(Reply::error(
                    ErrorCode::InvalidRequest,
                    "choose a supervisor CPU budget or a child goal",
                ));
            }
            request.cpu_ms = Some(budget);
            return Ok(None);
        }
        let parent = self
            .goals
            .get(
                request
                    .parent
                    .as_ref()
                    .expect("a child names its supervisor"),
            )
            .filter(|goal| goal.owner == owner)
            .ok_or_else(|| Reply::error(ErrorCode::NotFound, "the supervisor does not exist"))?;
        let mut updated = parent.summary.clone();
        let Some(GoalHierarchy::Supervisor {
            reserved_cpu_ms,
            memory,
            child_limit,
            ..
        }) = &mut updated.hierarchy
        else {
            return Err(Reply::error(
                ErrorCode::Forbidden,
                "the parent has no delegable CPU budget",
            ));
        };
        if updated.state != GoalState::Ready {
            return Err(Reply::error(
                ErrorCode::InvalidState,
                "the supervisor is inactive",
            ));
        }
        parent.check_supervision_deadline()?;
        let cpu = request.cpu_ms.filter(|cpu| *cpu > 0).ok_or_else(|| {
            Reply::error(
                ErrorCode::InvalidRequest,
                "supply a positive CPU budget for the child",
            )
        })?;
        if child_limit.is_some_and(|limit| {
            self.children(owner, &parent.summary.id)
                .filter(|child| child.summary.state.is_ready_or_running())
                .count()
                >= usize::from(limit)
        }) {
            return Err(Reply::error(
                ErrorCode::Limit,
                "the supervisor child limit is full",
            ));
        }
        *reserved_cpu_ms = reserved_cpu_ms
            .checked_add(cpu)
            .filter(|total| updated.cpu_ms.is_some_and(|budget| *total <= budget))
            .ok_or_else(|| {
                Reply::error(ErrorCode::Limit, "the supervisor CPU budget is exhausted")
            })?;
        let timeout = request.timeout_ms.unwrap_or(updated.timeout_ms);
        if timeout > updated.timeout_ms {
            return Err(Reply::error(
                ErrorCode::Limit,
                "the child wall time exceeds its supervisor's allowance",
            ));
        }
        if request.sandbox_sha256.is_some() && request.sandbox_sha256 != updated.sandbox_sha256 {
            return Err(Reply::error(
                ErrorCode::Forbidden,
                "the child must use its supervisor's sandbox",
            ));
        }
        request.sandbox_sha256.clone_from(&updated.sandbox_sha256);
        request.timeout_ms = Some(timeout);
        let memory_mib = if let Some(memory) = memory {
            let limits = configured_backend(&self.backends, updated.sandbox_sha256.as_deref())?
                .and_then(Backend::limits)
                .ok_or_else(|| {
                    Reply::error(
                        ErrorCode::Unavailable,
                        "the supervisor sandbox has no memory limit",
                    )
                })?;
            memory.reserved_mib = memory
                .reserved_mib
                .checked_add(u32::from(limits.memory_mib))
                .filter(|reserved| *reserved <= memory.limit_mib)
                .ok_or_else(|| {
                    Reply::error(
                        ErrorCode::Limit,
                        "the supervisor memory allowance is exhausted",
                    )
                })?;
            Some(limits.memory_mib)
        } else {
            None
        };
        let input = request
            .parent_input
            .as_deref()
            .map(|expected| inherit_input(parent, expected))
            .transpose()?;
        Ok(Some(ChildAdmission {
            supervisor: updated,
            input,
            memory_mib,
        }))
    }

    pub(super) fn expire_supervisors(&mut self) {
        let expired: Vec<_> = self
            .goals
            .values()
            .filter(|goal| {
                goal.supervision_deadline()
                    .is_some_and(|deadline| !deadline.is_current().unwrap_or(false))
            })
            .map(|goal| (goal.owner, goal.summary.id.clone()))
            .collect();
        for (owner, id) in expired {
            let _ = self.stop_with_children(owner, &id, GoalState::TimedOut);
        }
    }

    pub(crate) fn next_supervisor_wakeup(&self) -> io::Result<Option<u64>> {
        self.goals
            .values()
            .filter_map(Goal::supervision_deadline)
            .try_fold(None, |earliest: Option<u64>, deadline| {
                let wakeup = deadline.wakeup_ms(OUTCOME_RETRY_DELAY.as_millis() as u64)?;
                Ok(Some(
                    earliest.map_or(wakeup, |previous| previous.min(wakeup)),
                ))
            })
    }

    pub(super) fn children<'a>(
        &'a self,
        owner: libc::uid_t,
        id: &'a GoalId,
    ) -> impl Iterator<Item = &'a Goal> {
        self.goals.values().filter(move |goal| {
            goal.owner == owner
                && matches!(&goal.summary.hierarchy, Some(GoalHierarchy::Child { parent, .. }) if parent == id)
        })
    }

    pub(super) fn publish_supervisor(&mut self, summary: GoalSummary) {
        let supervisor = self
            .goals
            .get_mut(&summary.id)
            .expect("a child update retains its supervisor");
        supervisor.summary = summary;
    }

    pub(super) fn reissue_supervised_input(
        &mut self,
        owner: libc::uid_t,
        id: GoalId,
        expected: &str,
        data: &[u8],
    ) -> Reply {
        let Some(supervisor) = self.goals.get(&id).filter(|goal| goal.owner == owner) else {
            return Reply::error(ErrorCode::NotFound, "the supervisor does not exist");
        };
        if let Err(reply) = supervisor.check_supervision_deadline() {
            return reply;
        }
        if !matches!(
            supervisor.summary.hierarchy,
            Some(GoalHierarchy::Supervisor { .. })
        ) {
            return Reply::error(
                ErrorCode::Forbidden,
                "reissue the input through its supervisor",
            );
        }
        let Some(prior) = supervisor.input_receipt() else {
            return Reply::error(ErrorCode::NotFound, "the supervisor has no input grant");
        };
        if prior.grant_id.as_deref() != Some(expected) {
            return Reply::error(ErrorCode::Conflict, "the supervisor's input grant differs");
        }
        if supervisor.summary.state != GoalState::Ready
            || !matches!(prior.state, InputState::Discarded | InputState::Issued)
        {
            return Reply::error(
                ErrorCode::InvalidState,
                "the supervisor cannot reissue this input grant",
            );
        }
        if !prior.matches_payload(data, &InputOrigin::Direct, false) {
            return Reply::error(
                ErrorCode::Forbidden,
                "reissue the exact original input bytes",
            );
        }
        if prior.state == InputState::Issued {
            return Reply::GoalInput {
                id,
                input: prior.clone(),
            };
        }
        let source = match InputGrant::reissue_direct(data, prior) {
            Ok(grant) => grant,
            Err(error) => return persistence_error(error),
        };
        let mut delegated = Vec::new();
        for child in self.children(owner, &id).filter(|child| {
            child.summary.state == GoalState::Ready
                && child.delegated_input_source() == Some(expected)
        }) {
            let Some(receipt) = child
                .input_receipt()
                .filter(|input| input.state == InputState::Discarded)
            else {
                return Reply::error(
                    ErrorCode::InvalidState,
                    "the child input receipt cannot be reissued",
                );
            };
            match source.reissue_delegation(receipt) {
                Ok(grant) => delegated.push((child.summary.id.clone(), grant)),
                Err(error) => return persistence_error(error),
            }
        }
        let store = self
            .store
            .as_ref()
            .expect("goal delegation requires durable state");
        let receipts = std::iter::once((&id, &source.receipt))
            .chain(delegated.iter().map(|(goal, grant)| (goal, &grant.receipt)));
        if let Err(error) = store.reissue_inputs(owner, receipts) {
            return persistence_error(error);
        }
        for (child, grant) in delegated {
            self.goals
                .get_mut(&child)
                .expect("the input child still exists")
                .input = Some(grant);
        }
        let input = source.receipt.clone();
        self.goals
            .get_mut(&id)
            .expect("the input supervisor still exists")
            .input = Some(source);
        Reply::GoalInput { id, input }
    }
}

fn inherit_input(parent: &Goal, expected: &str) -> Result<InputGrant, Reply> {
    let input = parent
        .input
        .as_ref()
        .filter(|input| input.receipt.state == InputState::Issued)
        .ok_or_else(|| {
            Reply::error(
                ErrorCode::InvalidState,
                "the supervisor has no live input grant",
            )
        })?;
    if input.receipt.grant_id.as_deref() != Some(expected) {
        return Err(Reply::error(
            ErrorCode::Conflict,
            "the supervisor's input grant differs",
        ));
    }
    input.delegated().map_err(persistence_error)
}

pub(crate) fn measured_charge(usage: ResourceUsage, allowance: u32) -> u32 {
    usage.cpu_usec.div_ceil(1000).min(u64::from(allowance)) as u32
}

#[derive(Clone, Copy, Default)]
struct SupervisorTotals {
    reserved_cpu_ms: u32,
    live_memory_mib: u32,
    live_children: usize,
}

pub(crate) fn validate_inventory(goals: &[StoredGoal]) -> io::Result<()> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid Hosted goal hierarchy");
    let retained: BTreeMap<_, _> = goals.iter().map(|goal| (&goal.summary.id, goal)).collect();
    let mut child_reservations = BTreeMap::<_, SupervisorTotals>::new();
    for goal in goals {
        let summary = &goal.summary;
        let Some(hierarchy) = &summary.hierarchy else {
            continue;
        };
        let cpu = summary
            .cpu_ms
            .filter(|budget| *budget > 0)
            .ok_or_else(invalid)?;
        if summary.egress != EgressPolicy::Offline
            || !summary.sandbox_sha256.as_deref().is_some_and(valid_sha256)
            || summary.definition.is_some()
            || summary.model_token_ceiling.is_some()
            || summary.inference_request_ceiling.is_some()
            || summary.model_cost.is_some()
            || summary.tool_call_ceiling.is_some()
            || summary.checkpoint_generation.is_some()
            || goal
                .input
                .as_ref()
                .is_some_and(|input| !input.is_direct() || input.grant_id.is_none())
        {
            return Err(invalid());
        }
        match hierarchy {
            GoalHierarchy::Supervisor {
                reserved_cpu_ms,
                memory,
                deadline,
                ..
            } => {
                if *reserved_cpu_ms > cpu
                    || summary.outcome == Some(GoalState::TimedOut) && deadline.is_none()
                    || memory.as_ref().is_some_and(|budget| {
                        budget.limit_mib == 0 || budget.reserved_mib > budget.limit_mib
                    })
                    || !matches!(
                        summary.state,
                        GoalState::Ready
                            | GoalState::Cancelled
                            | GoalState::TimedOut
                            | GoalState::Closed
                    )
                    || summary.worker_sha256.is_some()
                    || goal.output.is_some()
                    || goal.usage.is_some()
                    || goal.input.as_ref().is_some_and(|input| {
                        input.state == InputState::Dispatched
                            || input.state == InputState::Issued
                                && summary.state != GoalState::Ready
                    })
                {
                    return Err(invalid());
                }
            }
            GoalHierarchy::Child {
                parent,
                charged_cpu_ms,
                source_grant_id,
                memory_mib,
            } => {
                let supervisor = retained.get(parent).ok_or_else(invalid)?;
                let Some(GoalHierarchy::Supervisor {
                    reserved_cpu_ms,
                    memory,
                    ..
                }) = supervisor.summary.hierarchy.as_ref()
                else {
                    return Err(invalid());
                };
                let live = summary.state.is_ready_or_running();
                let input_valid = match (source_grant_id, &goal.input) {
                    (None, None) => true,
                    (Some(source), Some(input)) => {
                        valid_id(source)
                            && input.grant_id.as_ref() != Some(source)
                            && (!live
                                || supervisor.input.as_ref().is_some_and(|prior| {
                                    prior.grant_id.as_ref() == Some(source)
                                        && matches!(
                                            prior.state,
                                            InputState::Issued | InputState::Discarded
                                        )
                                        && prior.permits_reissued_snapshot(input)
                                }))
                    }
                    _ => false,
                };
                if summary.sandbox_sha256 != supervisor.summary.sandbox_sha256
                    || summary.timeout_ms > supervisor.summary.timeout_ms
                    || summary.state == GoalState::Paused
                    || !input_valid
                    || live
                        && (supervisor.summary.state != GoalState::Ready
                            || charged_cpu_ms.is_some())
                    || charged_cpu_ms.is_some_and(|charge| {
                        charge > cpu
                            || goal
                                .usage
                                .is_some_and(|usage| charge != measured_charge(usage, cpu))
                    })
                {
                    return Err(invalid());
                }
                let totals = child_reservations.entry(parent).or_default();
                totals.reserved_cpu_ms = totals
                    .reserved_cpu_ms
                    .checked_add(charged_cpu_ms.unwrap_or(cpu))
                    .filter(|total| total <= reserved_cpu_ms)
                    .ok_or_else(invalid)?;
                if live {
                    totals.live_children += 1;
                }
                match (memory_mib, memory) {
                    (None, None) => {}
                    (Some(mib), Some(budget))
                        if (1..=budget.limit_mib).contains(&u32::from(*mib)) =>
                    {
                        if live {
                            totals.live_memory_mib = totals
                                .live_memory_mib
                                .checked_add(u32::from(*mib))
                                .filter(|total| *total <= budget.reserved_mib)
                                .ok_or_else(invalid)?;
                        } else if charged_cpu_ms.is_none() {
                            return Err(invalid());
                        }
                    }
                    _ => return Err(invalid()),
                }
            }
        }
    }
    // The supervisor can retain CPU spent by forgotten children. Memory and slots track live work.
    for goal in goals {
        let Some(GoalHierarchy::Supervisor {
            memory,
            child_limit,
            ..
        }) = &goal.summary.hierarchy
        else {
            continue;
        };
        let totals = child_reservations
            .get(&goal.summary.id)
            .copied()
            .unwrap_or_default();
        if memory
            .as_ref()
            .is_some_and(|budget| budget.reserved_mib != totals.live_memory_mib)
            || child_limit.is_some_and(|limit| totals.live_children > usize::from(limit))
        {
            return Err(invalid());
        }
    }
    Ok(())
}
