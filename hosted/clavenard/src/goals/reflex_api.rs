use super::{GoalId, GoalState, Goals, persistence_error};
use crate::protocol::{ErrorCode, Reply};
use crate::reflex::{Rule, WatchChange};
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
        let Some(store) = &self.store else {
            return Reply::error(ErrorCode::Unavailable, "denial watches need durable state");
        };
        match store.arm_reflex(&id, rule) {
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
