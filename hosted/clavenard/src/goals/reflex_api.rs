use super::{Goal, GoalId, GoalState, Goals, InputState, persistence_error};
use crate::protocol::{ErrorCode, Reply};
use crate::reflex::{ActionState, GrantObservation, Mode, Rule, Watch, WatchChange};
use std::io;

impl Goals {
    pub(super) fn arm_reflex(&self, owner: libc::uid_t, id: GoalId, rule: Rule) -> Reply {
        let Some(goal) = self.goals.get(&id).filter(|goal| goal.owner == owner) else {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        };
        if goal.pending_worker_outcome.is_some() {
            return super::worker::outcome_pending();
        }
        if !matches!(
            goal.summary.state,
            GoalState::Ready | GoalState::Running | GoalState::Succeeded
        ) {
            return Reply::error(
                ErrorCode::InvalidState,
                "the goal no longer accepts new denial watches",
            );
        }
        if !rule.valid() {
            return Reply::error(
                ErrorCode::InvalidRequest,
                "a denial watch needs a tracked reason, a threshold from 1 to 16, and a positive timeout when set",
            );
        }
        let grant_id = if rule.mode != Mode::Observe {
            if goal.summary.hierarchy.is_some() {
                return Reply::error(
                    ErrorCode::Forbidden,
                    "hierarchical goals use observe watches and explicit input revocation",
                );
            }
            let Some(grant) = goal.grant_observation() else {
                return Reply::error(
                    ErrorCode::InvalidState,
                    "a revocation rule needs a current input grant",
                );
            };
            Some(grant.id.to_owned())
        } else {
            None
        };
        let Some(store) = &self.store else {
            return Reply::error(ErrorCode::Unavailable, "denial watches need durable state");
        };
        match store.arm_reflex(&id, rule, grant_id) {
            Ok(watch) => Reply::ReflexWatch { id, watch },
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                Reply::error(ErrorCode::Conflict, "the goal already has a denial watch")
            }
            Err(error) if error.kind() == io::ErrorKind::InvalidInput => Reply::error(
                ErrorCode::InvalidRequest,
                "the denial watch timeout is too large",
            ),
            Err(error) => persistence_error(error),
        }
    }

    pub(super) fn apply_reflex(
        &mut self,
        owner: libc::uid_t,
        id: GoalId,
        watch: Watch,
    ) -> io::Result<()> {
        let action = if watch.deadline_elapsed() {
            ActionState::Expired
        } else {
            let grant = watch
                .grant_id
                .as_deref()
                .expect("revocation target was bound at arm time");
            match self.revoke_input(owner, id.clone(), Some(grant)) {
                Reply::GoalInput { input, .. } if input.state == InputState::Revoked => {
                    ActionState::Applied
                }
                Reply::Error {
                    code: ErrorCode::Conflict | ErrorCode::InvalidState | ErrorCode::NotFound,
                    ..
                } => ActionState::Expired,
                _ => ActionState::Failed,
            }
        };
        let store = self.store.as_ref().expect("a pending reflex was persisted");
        store.settle_reflex(&id, watch.generation, action)
    }

    pub(super) fn change_reflex(
        &self,
        owner: libc::uid_t,
        id: GoalId,
        generation: u32,
        action: WatchChange,
    ) -> Reply {
        if self.goals.get(&id).is_none_or(|goal| goal.owner != owner) {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        }
        let Some(store) = &self.store else {
            return Reply::error(ErrorCode::Unavailable, "denial watches need durable state");
        };
        match store.change_reflex(&id, generation, action) {
            Ok(Some(watch)) => Reply::ReflexWatch { id, watch },
            Ok(None) => Reply::error(ErrorCode::NotFound, "the goal has no denial watch"),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                Reply::error(ErrorCode::Conflict, "the watch generation has changed")
            }
            Err(error) if error.kind() == io::ErrorKind::InvalidInput => Reply::error(
                ErrorCode::InvalidState,
                "the watch does not accept this transition",
            ),
            Err(error) => persistence_error(error),
        }
    }

    pub(super) fn reflex_metrics(&self, owner: libc::uid_t, id: GoalId) -> Reply {
        if self.goals.get(&id).is_none_or(|goal| goal.owner != owner) {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        }
        let Some(store) = &self.store else {
            return Reply::error(ErrorCode::Unavailable, "denial watches need durable state");
        };
        let watch = match store.reflex(&id) {
            Ok(Some(watch)) => watch,
            Ok(None) => return Reply::error(ErrorCode::NotFound, "the goal has no denial watch"),
            Err(error) => return persistence_error(error),
        };
        match store.reflex_metrics(&id, &watch) {
            Ok(Some(metrics)) => Reply::ReflexMetrics { id, metrics },
            Ok(None) => Reply::error(ErrorCode::Unavailable, "the watch predates bounded metrics"),
            Err(error) => persistence_error(error),
        }
    }

    pub(super) fn reflex_status(&self, owner: libc::uid_t, id: GoalId) -> Reply {
        if self.goals.get(&id).is_none_or(|goal| goal.owner != owner) {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        }
        let Some(store) = &self.store else {
            return Reply::error(ErrorCode::Unavailable, "denial watches need durable state");
        };
        match store.reflex(&id) {
            Ok(Some(watch)) => Reply::ReflexWatch { id, watch },
            Ok(None) => Reply::error(ErrorCode::NotFound, "the goal has no denial watch"),
            Err(error) => persistence_error(error),
        }
    }
}

impl Goal {
    pub(super) fn grant_observation(&self) -> Option<GrantObservation<'_>> {
        if !self.accepts_work() {
            return None;
        }
        let receipt = self
            .input_receipt()
            .filter(|input| matches!(input.state, InputState::Issued | InputState::Dispatched))?;
        Some(GrantObservation {
            id: receipt.grant_id.as_deref()?,
            running: self.run.is_some(),
        })
    }
}
