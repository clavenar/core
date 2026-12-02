use super::{Goal, GoalId, GoalState, Goals, InputState, persistence_error};
use crate::protocol::{ErrorCode, Reply};
use crate::reflex::{GrantObservation, Mode, Rule, WatchChange};
use std::io;

impl Goals {
    pub(super) fn arm_reflex(&self, owner: libc::uid_t, id: GoalId, rule: Rule) -> Reply {
        let Some(goal) = self.goals.get(&id).filter(|goal| goal.owner == owner) else {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        };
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
                "a denial watch needs a tracked reason and threshold from 1 to 16",
            );
        }
        let grant_id = if rule.mode == Mode::Preview {
            let Some(grant) = goal.grant_observation() else {
                return Reply::error(
                    ErrorCode::InvalidState,
                    "a revocation preview needs a current input grant",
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
            Err(error) => persistence_error(error),
        }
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
        if !matches!(self.summary.state, GoalState::Ready | GoalState::Running) {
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
