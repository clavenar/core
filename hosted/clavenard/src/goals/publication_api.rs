//! Owner review and publication of captured goal output.

use super::{Goal, GoalId, GoalState, Goals};
use crate::protocol::{ErrorCode, Reply};
use crate::publication::{
    Publication, PublicationRoot, PublicationSource, PublicationState, ReviewOrigin,
    compare_archives, valid_target,
};
use crate::sandbox::{InputOrigin, InputState, MAX_INPUT_BYTES};
use std::io;

impl Goals {
    pub(super) fn grant_publication_input(
        &mut self,
        owner: libc::uid_t,
        target: GoalId,
        source: &GoalId,
        review: &str,
        archive: Option<&str>,
    ) -> Reply {
        if !crate::protocol::valid_sha256(review)
            || archive.is_some_and(|pin| !crate::protocol::valid_sha256(pin))
        {
            return Reply::error(
                ErrorCode::InvalidRequest,
                "expected lowercase SHA-256 digests",
            );
        }
        let Some(goal) = self.goals.get(&target).filter(|goal| goal.owner == owner) else {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        };
        if goal.summary.hierarchy.is_some() {
            return Reply::error(
                ErrorCode::Forbidden,
                "goal delegation uses direct sealed input",
            );
        }
        if goal.summary.state != GoalState::Ready || &target == source {
            return Reply::error(
                ErrorCode::InvalidState,
                "the destination goal cannot accept this publication",
            );
        }
        let receipt = match self.owned_publication(owner, source) {
            Ok((_, receipt)) => receipt,
            Err(error) => return error,
        };
        if receipt.state != PublicationState::Published {
            return Reply::error(
                ErrorCode::InvalidState,
                "the source result must be published",
            );
        }
        if receipt.review_sha256 != review {
            return Reply::error(
                ErrorCode::Conflict,
                "the source publication differs from the requested review",
            );
        }
        if usize::from(receipt.scope.bytes) > MAX_INPUT_BYTES {
            return Reply::error(
                ErrorCode::Limit,
                "the publication exceeds the goal input limit",
            );
        }
        let contents = match archive {
            Some(expected) => {
                let store = self.store.as_ref().expect("loaded review has a store");
                match store.recovered_publication(expected, &receipt) {
                    Ok(bytes) => bytes,
                    Err(error) => {
                        eprintln!("clavenard recovered publication: {error}");
                        return Reply::error(
                            ErrorCode::Conflict,
                            "the archived publication differs or is unavailable",
                        );
                    }
                }
            }
            None => {
                let root = match self.reviewed_root(&receipt) {
                    Ok(root) => root,
                    Err(error) => return error,
                };
                match root.snapshot(&receipt) {
                    Ok(bytes) => bytes,
                    Err(error) => return publication_error(error),
                }
            }
        };
        let mut origin = PublicationSource::from_receipt(&receipt);
        origin.archive_manifest_sha256 = archive.map(str::to_owned);
        self.grant_input_data(owner, target, &contents, InputOrigin::Publication(origin))
    }

    pub(super) fn stage_publication(
        &self,
        owner: libc::uid_t,
        id: GoalId,
        target: String,
        tool_request: Option<&str>,
    ) -> Reply {
        let goal = match self.publication_goal(owner, &id) {
            Ok(goal) => goal,
            Err(error) => return error,
        };
        if !valid_target(&target) {
            return Reply::error(
                ErrorCode::InvalidRequest,
                "expected a single publication filename",
            );
        }
        let (Some(root), Some(store)) = (&self.publication, &self.store) else {
            return Reply::error(
                ErrorCode::Unavailable,
                "this daemon has no private publication directory",
            );
        };
        if !root.available() {
            return Reply::error(
                ErrorCode::Unavailable,
                "the current publication directory is unavailable",
            );
        }
        let Some(output) = goal
            .output
            .as_deref()
            .filter(|_| goal.summary.state == GoalState::Succeeded)
        else {
            return Reply::error(
                ErrorCode::InvalidState,
                "the goal must have a successful captured result",
            );
        };
        let tool = match tool_request
            .map(|request| self.approved_tool_text(goal, request))
            .transpose()
        {
            Ok(tool) => tool.map(|(evidence, _)| evidence),
            Err(reply) => return reply,
        };
        let input = goal
            .input_receipt()
            .filter(|input| input.state == InputState::Dispatched);
        let input_sha256 = input.map(|input| input.sha256.clone());
        let origin = ReviewOrigin {
            tool,
            worker_sha256: goal.summary.worker_sha256.clone(),
            input_sha256,
            sandbox_sha256: goal.summary.sandbox_sha256.clone(),
            input_publication: input.and_then(|input| input.publication.clone()),
            module_sha256: goal.summary.module_sha256.clone(),
        };
        let receipt = match root.review(id, target, output, origin) {
            Ok(receipt) => receipt,
            Err(error) => return publication_error(error),
        };
        match store.publication(&receipt.scope.id) {
            Ok(Some(previous)) if previous.scope == receipt.scope => {
                return Reply::Publication { receipt: previous };
            }
            Ok(Some(_)) => {
                return Reply::error(
                    ErrorCode::Conflict,
                    "the goal already has a staged publication",
                );
            }
            Ok(None) => {}
            Err(error) => return publication_error(error),
        }
        match root.exists(&receipt.scope.target) {
            Ok(false) => {}
            Ok(true) => {
                return Reply::error(ErrorCode::Conflict, "the publication filename exists");
            }
            Err(error) => return publication_error(error),
        }
        match store.stage_publication(&receipt) {
            Ok(()) => Reply::Publication { receipt },
            Err(error) => publication_error(error),
        }
    }

    fn verify_tool_evidence(&self, goal: &Goal, review: &Publication) -> Result<(), Reply> {
        if let Some(expected) = &review.scope.tool {
            let (current, _) = self.approved_tool_text(goal, &expected.request_id)?;
            if &current != expected {
                return Err(Reply::error(
                    ErrorCode::Conflict,
                    "the tool evidence changed since staging",
                ));
            }
        }
        Ok(())
    }

    fn publication_goal(&self, owner: libc::uid_t, id: &GoalId) -> Result<&Goal, Reply> {
        let goal = self
            .goals
            .get(id)
            .filter(|goal| goal.owner == owner)
            .ok_or_else(|| Reply::error(ErrorCode::NotFound, "goal does not exist"))?;
        if goal.summary.hierarchy.is_some() {
            return Err(Reply::error(
                ErrorCode::Forbidden,
                "goal delegation has no publication authority",
            ));
        }
        if goal.summary.egress.protects_result() {
            return Err(Reply::error(
                ErrorCode::Forbidden,
                "protected goal results cannot be published",
            ));
        }
        Ok(goal)
    }

    fn owned_publication(
        &self,
        owner: libc::uid_t,
        id: &GoalId,
    ) -> Result<(&Goal, Publication), Reply> {
        let goal = self.publication_goal(owner, id)?;
        let store = self.store.as_ref().ok_or_else(|| {
            Reply::error(ErrorCode::Unavailable, "publication needs durable state")
        })?;
        let receipt = store
            .publication(id)
            .map_err(publication_error)?
            .ok_or_else(|| {
                Reply::error(ErrorCode::NotFound, "the goal has no staged publication")
            })?;
        Ok((goal, receipt))
    }

    pub(super) fn publication_status(&self, owner: libc::uid_t, id: GoalId) -> Reply {
        match self.owned_publication(owner, &id) {
            Ok((_, receipt)) => Reply::Publication { receipt },
            Err(reply) => reply,
        }
    }

    fn reviewed_root(&self, review: &Publication) -> Result<&PublicationRoot, Reply> {
        self.publication
            .as_ref()
            .filter(|root| root.matches(&review.scope))
            .ok_or_else(|| {
                Reply::error(
                    ErrorCode::Unavailable,
                    "the reviewed publication directory is unavailable",
                )
            })
    }

    pub(super) fn approve_publication(
        &self,
        owner: libc::uid_t,
        id: GoalId,
        digest: &str,
    ) -> Reply {
        let (goal, prior) = match self.owned_publication(owner, &id) {
            Ok(entry) => entry,
            Err(reply) => return reply,
        };
        if prior.review_sha256 != digest {
            return Reply::error(
                ErrorCode::Forbidden,
                "approval requires the demonstrated review digest",
            );
        }
        if let Err(reply) = self.verify_tool_evidence(goal, &prior) {
            return reply;
        }
        let root = match self.reviewed_root(&prior) {
            Ok(root) => root,
            Err(reply) => return reply,
        };
        if goal.summary.state != GoalState::Succeeded {
            return Reply::error(
                ErrorCode::InvalidState,
                "the goal no longer accepts new publication approvals",
            );
        }
        if prior.state == PublicationState::Published {
            return Reply::Publication { receipt: prior };
        }
        let store = self.store.as_ref().expect("loaded review has a store");
        if prior.state == PublicationState::Approved {
            match store.publication_approval_current(&id) {
                Ok(true) => return Reply::Publication { receipt: prior },
                Ok(false) => {}
                Err(error) => return publication_error(error),
            }
        } else if prior.state != PublicationState::Staged {
            return Reply::error(
                ErrorCode::InvalidState,
                "the publication is no longer staged",
            );
        }
        if !goal
            .output
            .as_deref()
            .is_some_and(|output| prior.scope.matches_output(output))
        {
            return Reply::error(
                ErrorCode::Unavailable,
                "the captured output differs from the review",
            );
        }
        match root.exists(&prior.scope.target) {
            Ok(false) => {}
            Ok(true) => {
                return Reply::error(ErrorCode::Conflict, "the publication filename exists");
            }
            Err(error) => return publication_error(error),
        }
        let mut receipt = prior.clone();
        receipt.state = PublicationState::Approved;
        match store.update_publication(&prior, &receipt) {
            Ok(()) => Reply::Publication { receipt },
            Err(error) => publication_error(error),
        }
    }

    pub(super) fn commit_publication(&self, owner: libc::uid_t, id: GoalId, digest: &str) -> Reply {
        let (goal, prior) = match self.owned_publication(owner, &id) {
            Ok(entry) => entry,
            Err(reply) => return reply,
        };
        if prior.review_sha256 != digest {
            return Reply::error(
                ErrorCode::Forbidden,
                "publication requires the approved review digest",
            );
        }
        if prior.state == PublicationState::Published {
            return Reply::Publication { receipt: prior };
        }
        if let Err(reply) = self.verify_tool_evidence(goal, &prior) {
            return reply;
        }
        let root = match self.reviewed_root(&prior) {
            Ok(root) => root,
            Err(reply) => return reply,
        };
        if prior.state == PublicationState::Publishing {
            let store = self.store.as_ref().expect("loaded review has a store");
            return match store.reconcile_publication(root, &prior) {
                Ok(receipt) => Reply::Publication { receipt },
                Err(error) => publication_error(error),
            };
        }
        if prior.state != PublicationState::Approved || goal.summary.state != GoalState::Succeeded {
            return Reply::error(
                ErrorCode::InvalidState,
                "the current review has no usable publication approval",
            );
        }
        let Some(output) = goal
            .output
            .as_deref()
            .filter(|output| prior.scope.matches_output(output))
        else {
            return Reply::error(
                ErrorCode::Unavailable,
                "the captured output differs from the review",
            );
        };
        let (file, identity) = match root.prepare(output) {
            Ok(prepared) => prepared,
            Err(error) => return publication_error(error),
        };
        let mut pending = prior.clone();
        pending.state = PublicationState::Publishing;
        pending.file = Some(identity);
        let store = self.store.as_ref().expect("loaded review has a store");
        match store.publication_approval_current(&id) {
            Ok(true) => {}
            Ok(false) => {
                return Reply::error(
                    ErrorCode::InvalidState,
                    "the publication approval expired or needs renewal",
                );
            }
            Err(error) => return publication_error(error),
        }
        if let Err(error) = store.update_publication(&prior, &pending) {
            return publication_error(error);
        }

        if let Err(error) = root.install(&file, &prior.scope.target) {
            let conflict = error.kind() == io::ErrorKind::AlreadyExists;
            let mut receipt = prior;
            if conflict {
                receipt.state = PublicationState::Conflict;
            }
            if let Err(update_error) = store.update_publication(&pending, &receipt) {
                return publication_error(update_error);
            }
            return if conflict {
                Reply::error(ErrorCode::Conflict, "the publication filename exists")
            } else {
                publication_error(error)
            };
        }
        if let Err(error) = root.sync() {
            return publication_error(error);
        }
        let mut receipt = pending.clone();
        receipt.state = PublicationState::Published;
        match store.update_publication(&pending, &receipt) {
            Ok(()) => Reply::Publication { receipt },
            Err(error) => publication_error(error),
        }
    }

    pub(super) fn discard_publication(&self, owner: libc::uid_t, id: GoalId) -> Reply {
        let (_, prior) = match self.owned_publication(owner, &id) {
            Ok(entry) => entry,
            Err(reply) => return reply,
        };
        if prior.state == PublicationState::Discarded {
            return Reply::Publication { receipt: prior };
        }
        if !matches!(
            prior.state,
            PublicationState::Staged | PublicationState::Approved
        ) {
            return Reply::error(
                ErrorCode::InvalidState,
                "the publication cannot be discarded",
            );
        }
        let mut receipt = prior.clone();
        receipt.state = PublicationState::Discarded;
        let store = self.store.as_ref().expect("loaded review has a store");
        match store.update_publication(&prior, &receipt) {
            Ok(()) => Reply::Publication { receipt },
            Err(error) => publication_error(error),
        }
    }

    pub(super) fn publication_diff(
        &self,
        owner: libc::uid_t,
        id: GoalId,
        base_archive: Option<&str>,
    ) -> Reply {
        let (goal, receipt) = match self.owned_publication(owner, &id) {
            Ok(entry) => entry,
            Err(reply) => return reply,
        };
        let Some(output) = goal
            .output
            .as_deref()
            .filter(|output| receipt.scope.matches_output(output))
        else {
            return Reply::error(
                ErrorCode::Unavailable,
                "the captured output differs from the review",
            );
        };
        let archive_diff = if let Some(encoded) = base_archive {
            let Some(base) = crate::protocol::decode_hex(encoded, MAX_INPUT_BYTES) else {
                return Reply::error(
                    ErrorCode::InvalidRequest,
                    "expected a bounded base archive in lowercase hexadecimal",
                );
            };
            if !receipt.scope.matches_input(&base) {
                return Reply::error(
                    ErrorCode::Forbidden,
                    "the base archive differs from the sealed input on the review",
                );
            }
            match compare_archives(&base, output) {
                Ok(changes) => Some(changes),
                Err(_) => {
                    return Reply::error(
                        ErrorCode::InvalidRequest,
                        "the base and captured result must contain valid newc archives",
                    );
                }
            }
        } else {
            None
        };
        Reply::PublicationDiff {
            receipt,
            created_hex: crate::protocol::encode_hex(output),
            archive_diff,
        }
    }
}

fn publication_error(error: io::Error) -> Reply {
    eprintln!("clavenard publication: {error}");
    Reply::error(ErrorCode::Unavailable, "could not record the publication")
}
