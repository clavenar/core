use super::{GoalId, GoalState, Goals, configured_backend, persistence_error};
use crate::backend::Backend;
use crate::checkpoint::ClaimState;
use crate::protocol::{ErrorCode, Reply};

impl Goals {
    pub(super) fn inspect_checkpoint(
        &self,
        owner: libc::uid_t,
        id: GoalId,
        show_protected: bool,
    ) -> Reply {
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
            Ok(Some(checkpoint)) => Reply::Checkpoint {
                checkpoint: checkpoint.view(show_protected),
            },
            Ok(None) => Reply::error(ErrorCode::NotFound, "the goal has no logical checkpoint"),
            Err(error) => persistence_error(error),
        }
    }

    pub(super) fn claim_checkpoint(
        &self,
        owner: libc::uid_t,
        id: GoalId,
        generation: u32,
        digest: &str,
    ) -> Reply {
        let Some(goal) = self.goals.get(&id).filter(|goal| goal.owner == owner) else {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        };
        if goal.summary.state != GoalState::Paused {
            return Reply::error(ErrorCode::InvalidState, "only a paused goal can be claimed");
        }
        let Some(store) = &self.store else {
            return Reply::error(
                ErrorCode::Unavailable,
                "a logical checkpoint needs durable state",
            );
        };
        match store.claim_checkpoint(&id, generation, digest) {
            Ok(checkpoint) => Reply::Checkpoint {
                checkpoint: checkpoint.view(false),
            },
            Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => Reply::error(
                ErrorCode::Conflict,
                "the current checkpoint identity differs",
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Reply::error(ErrorCode::NotFound, "the goal has no logical checkpoint")
            }
            Err(error) => persistence_error(error),
        }
    }

    pub(super) fn release_checkpoint_claim(
        &self,
        owner: libc::uid_t,
        id: GoalId,
        generation: u32,
        claim: &str,
    ) -> Reply {
        let Some(goal) = self.goals.get(&id).filter(|goal| goal.owner == owner) else {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        };
        if goal.summary.state != GoalState::Paused {
            return Reply::error(
                ErrorCode::InvalidState,
                "only a paused checkpoint can release its claim",
            );
        }
        let Some(store) = &self.store else {
            return Reply::error(
                ErrorCode::Unavailable,
                "a logical checkpoint needs durable state",
            );
        };
        match store.release_checkpoint_claim(&id, generation, claim) {
            Ok(checkpoint) => Reply::Checkpoint {
                checkpoint: checkpoint.view(false),
            },
            Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => {
                Reply::error(ErrorCode::Conflict, "the current checkpoint claim differs")
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Reply::error(ErrorCode::NotFound, "the goal has no logical checkpoint")
            }
            Err(error) => persistence_error(error),
        }
    }

    pub(super) fn resume_goal(
        &mut self,
        owner: libc::uid_t,
        id: GoalId,
        generation: u32,
        digest: Option<&str>,
        claim_id: Option<&str>,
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
        if checkpoint
            .as_ref()
            .is_some_and(|checkpoint| checkpoint.manifest.goal.egress != goal.summary.egress)
        {
            return Reply::error(ErrorCode::Conflict, "the checkpoint egress policy differs");
        }
        let saved_claim = checkpoint
            .as_ref()
            .and_then(|checkpoint| checkpoint.claim.as_ref())
            .filter(|claim| matches!(claim.state, ClaimState::Claimed | ClaimState::Consumed));
        match (saved_claim, claim_id) {
            (Some(claim), Some(given)) if claim.id == given && digest.is_some() => {}
            (None, None) => {}
            _ => {
                return Reply::error(
                    ErrorCode::Forbidden,
                    "resume requires the current checkpoint claim and digest",
                );
            }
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
        let pin = goal.sandbox_digest(Some(&checkpoint));
        let policy = self.backends.lookup(pin).map(Backend::policy_sha256);
        if pin.is_some_and(|pin| Some(pin) != policy)
            || checkpoint
                .manifest
                .sandbox_sha256
                .as_deref()
                .is_some_and(|saved| Some(saved) != policy)
        {
            return Reply::error(
                ErrorCode::Unavailable,
                "the checkpoint sandbox policy digest is unavailable",
            );
        }
        if checkpoint
            .claim
            .as_ref()
            .is_some_and(|claim| !matches!(claim.state, ClaimState::Claimed | ClaimState::Released))
        {
            return Reply::error(
                ErrorCode::InvalidState,
                "the checkpoint claim is no longer available",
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
        if self.backends.has_alternatives() {
            next.sandbox_sha256 = policy.map(str::to_owned);
        }
        if let Err(error) = store.checkpoint_resume(owner, &next, goal.input_receipt(), &checkpoint)
        {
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
        if goal.summary.hierarchy.is_some() {
            return Reply::error(
                ErrorCode::Forbidden,
                "goal delegation has no logical checkpoint authority",
            );
        }
        if goal.summary.egress.requires_volatile_state() {
            return Reply::error(ErrorCode::Forbidden, "checkpoint denied by Secret policy");
        }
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
        let checkpoint = match goal.current_checkpoint(Some(store)) {
            Ok(checkpoint) => checkpoint,
            Err(error) => return persistence_error(error),
        };
        let policy =
            match configured_backend(&self.backends, goal.sandbox_digest(checkpoint.as_ref())) {
                Ok(sandbox) => sandbox.map(Backend::policy_sha256),
                Err(reply) => return reply,
            };
        let mut next = goal.summary.clone();
        next.state = GoalState::Paused;
        next.checkpoint_generation = Some(generation);
        if let Err(error) = store.checkpoint_pause(owner, &next, goal.input_receipt(), policy) {
            return persistence_error(error);
        }
        goal.summary = next;
        Reply::Goal {
            goal: goal.summary.clone(),
        }
    }
}
