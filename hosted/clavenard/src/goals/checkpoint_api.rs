use super::{GoalId, GoalState, Goals, persistence_error};
use crate::protocol::{ErrorCode, Reply};
use crate::sandbox::Sandbox;

impl Goals {
    pub(super) fn inspect_checkpoint(&self, owner: libc::uid_t, id: GoalId) -> Reply {
        if self.goals.get(&id).is_none_or(|goal| goal.owner != owner) {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        }
        let Some(store) = &self.store else {
            return Reply::error(
                ErrorCode::Unavailable,
                "a logical checkpoint needs durable state",
            );
        };
        match store.checkpoint(&id) {
            Ok(Some(checkpoint)) => Reply::Checkpoint { checkpoint },
            Ok(None) => Reply::error(ErrorCode::NotFound, "the goal has no logical checkpoint"),
            Err(error) => persistence_error(error),
        }
    }

    pub(super) fn resume_goal(
        &mut self,
        owner: libc::uid_t,
        id: GoalId,
        generation: u32,
        digest: Option<&str>,
    ) -> Reply {
        let Some(goal) = self.goals.get_mut(&id).filter(|goal| goal.owner == owner) else {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        };
        if goal.summary.checkpoint_generation != Some(generation) || generation == 0 {
            return Reply::error(
                ErrorCode::Conflict,
                "the current checkpoint generation differs",
            );
        }
        let Some(store) = &self.store else {
            return Reply::error(
                ErrorCode::Unavailable,
                "a logical checkpoint needs durable state",
            );
        };
        let checkpoint = match store.checkpoint(&id) {
            Ok(checkpoint) => checkpoint,
            Err(error) => return persistence_error(error),
        };
        if let Some(digest) = digest
            && checkpoint
                .as_ref()
                .is_none_or(|checkpoint| checkpoint.sha256 != digest)
        {
            return Reply::error(ErrorCode::Conflict, "the current checkpoint digest differs");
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
        let Some(checkpoint) = checkpoint else {
            return Reply::error(
                ErrorCode::Unavailable,
                "the goal has no verified checkpoint manifest",
            );
        };
        if checkpoint
            .manifest
            .sandbox_sha256
            .as_deref()
            .is_some_and(|policy| {
                self.sandbox
                    .as_ref()
                    .is_none_or(|sandbox| sandbox.policy_sha256() != policy)
            })
        {
            return Reply::error(
                ErrorCode::Unavailable,
                "the checkpoint sandbox policy digest is unavailable",
            );
        }
        match store.checkpoint_agrees(&checkpoint, &goal.summary, goal.input_receipt()) {
            Ok(true) => {}
            Ok(false) => {
                return Reply::error(
                    ErrorCode::Conflict,
                    "the logical checkpoint resources differ",
                );
            }
            Err(error) => return persistence_error(error),
        }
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
        let policy = self.sandbox.as_ref().map(Sandbox::policy_sha256);
        if let Err(error) = store.checkpoint_pause(owner, &next, goal.input_receipt(), policy) {
            return persistence_error(error);
        }
        goal.summary = next;
        Reply::Goal {
            goal: goal.summary.clone(),
        }
    }
}
