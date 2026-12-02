use super::{GoalId, GoalState, Goals, persistence_error};
use crate::protocol::{ErrorCode, Reply};

impl Goals {
    pub(super) fn resume_goal(&mut self, owner: libc::uid_t, id: GoalId, generation: u32) -> Reply {
        let Some(goal) = self.goals.get_mut(&id).filter(|goal| goal.owner == owner) else {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        };
        if goal.summary.checkpoint_generation != Some(generation) || generation == 0 {
            return Reply::error(
                ErrorCode::Conflict,
                "the current checkpoint generation differs",
            );
        }
        if goal.summary.state == GoalState::Ready {
            return Reply::Goal {
                goal: goal.summary.clone(),
            };
        }
        if goal.summary.state != GoalState::Paused {
            return Reply::error(
                ErrorCode::InvalidState,
                "the goal no longer has a resumable checkpoint",
            );
        }
        if goal
            .summary
            .definition
            .as_ref()
            .is_some_and(|pin| self.definitions.lookup(pin).is_none())
        {
            return Reply::error(
                ErrorCode::Unavailable,
                "the checkpoint definition digest is unavailable",
            );
        }
        let Some(store) = &self.store else {
            return Reply::error(
                ErrorCode::Unavailable,
                "a logical checkpoint needs durable state",
            );
        };
        let mut next = goal.summary.clone();
        next.state = GoalState::Ready;
        if let Err(error) = store.update(owner, &next, goal.input_receipt()) {
            return persistence_error(error);
        }
        goal.summary = next;
        Reply::Goal {
            goal: goal.summary.clone(),
        }
    }

    pub(super) fn pause_goal(&mut self, owner: libc::uid_t, id: GoalId) -> Reply {
        let Some(goal) = self.goals.get_mut(&id).filter(|goal| goal.owner == owner) else {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        };
        let Some(store) = &self.store else {
            return Reply::error(
                ErrorCode::Unavailable,
                "a logical checkpoint needs durable state",
            );
        };
        if goal.summary.state == GoalState::Paused {
            return Reply::Goal {
                goal: goal.summary.clone(),
            };
        }
        if goal.summary.state != GoalState::Ready
            || self
                .active_effect
                .as_ref()
                .is_some_and(|active| active.goal == id)
        {
            return Reply::error(
                ErrorCode::InvalidState,
                "a logical checkpoint needs a goal with no running work",
            );
        }
        let Some(generation) = goal
            .summary
            .checkpoint_generation
            .unwrap_or(0)
            .checked_add(1)
        else {
            return Reply::error(
                ErrorCode::Limit,
                "goal checkpoint generations are exhausted",
            );
        };
        let mut next = goal.summary.clone();
        next.state = GoalState::Paused;
        next.checkpoint_generation = Some(generation);
        if let Err(error) = store.update(owner, &next, goal.input_receipt()) {
            return persistence_error(error);
        }
        goal.summary = next;
        Reply::Goal {
            goal: goal.summary.clone(),
        }
    }
}
