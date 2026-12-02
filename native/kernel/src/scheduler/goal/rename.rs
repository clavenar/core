use clv_abi::agent::{
    DefinitionPin, GrantedFileChange, ORGANIZE_FILE_V2, ORGANIZE_FILE_V4, ORGANIZE_FILE_V5,
    PlanIntent, SHA256_BYTES,
};
use clv_abi::audit::{
    DenialDetail, DenialEvent, PublicationObservation, PublicationOutcome, PublicationReviewer,
    RenameDenial, RenameRecord, ReplacementRecord,
};
use clv_abi::goal::{
    CommitOutcome, CommitReceipt, CommitResult, DiscardResult, FILE_REPLACEMENT_MAX_BYTES,
    FileChange, FileChangeCounts, FileChangeKind, GoalDeadline, GoalStatus, MAX_GOAL_RENAMES,
    PublicationError, RenameJournalStatus, RenameReviewReceipt, ReviewToken, TimedRenameReview,
    TimedReviewToken,
};
use clv_abi::{
    ChildCancelReason, LaunchParent, PATH_MAX_BYTES, Program, ReplyKind, TaskCompletion,
};
use core::num::{NonZeroU64, NonZeroUsize};
use core::task::Poll;

use super::{Goal, HostStep, MemberRole, Scheduler};
use crate::arch::{TrapFrame, monotonic_nanos};
use crate::drivers::uart;
use crate::drivers::virtio::block::{JournalRecord, JournalSaveError};
use crate::fs::ramfs::{
    PreparedFileChanges, RamFs, RenamePolicy, StagedFileChange, StagedFileChanges, TaskFs,
};
use crate::programs::{ECHO_REPORT_TASK_INDEX, GOAL_MONITOR_TASK_INDEX, task_index};
use crate::scheduler::{LaunchGrant, TaskState, WaitResult};

const REVIEW_LIFETIME_NS: u64 = 60 * 1_000_000_000;
const EXTERNAL_REVIEW_TIMEOUT_NS: u64 = 2 * 1_000_000_000;

fn review_is_live(review: TimedReviewToken, now_ns: u64) -> bool {
    let issued_at_ns = review.deadline_ns - REVIEW_LIFETIME_NS;
    (issued_at_ns..review.deadline_ns).contains(&now_ns)
}

fn with_creation_input<T>(
    name_len: usize,
    contents_len: usize,
    copy: impl FnOnce(&mut [u8], &mut [u8]) -> bool,
    apply: impl FnOnce(&[u8], &[u8]) -> Result<T, RenameDenial>,
) -> Result<T, RenameDenial> {
    let mut basename = [0; PATH_MAX_BYTES];
    let mut contents = [0; FILE_REPLACEMENT_MAX_BYTES];
    let name = basename
        .get_mut(..name_len)
        .filter(|name| !name.is_empty())
        .ok_or(RenameDenial::InvalidBasename)?;
    let data = contents
        .get_mut(..contents_len)
        .ok_or(RenameDenial::InvalidBuffer)?;
    if !copy(name, data) {
        return Err(RenameDenial::InvalidBuffer);
    }
    apply(name, data)
}

fn journal_receipt(record: JournalRecord) -> CommitReceipt {
    CommitReceipt {
        generation: NonZeroU64::new(record.generation).expect("journal generation is nonzero"),
        checksum: record.checksum,
    }
}

#[derive(Clone, Copy)]
struct RenameApproval {
    review: TimedReviewToken,
    reviewer: PublicationReviewer,
}

#[derive(Clone, Copy)]
struct BoundReviewer {
    launch: NonZeroUsize,
    preview_digest: Option<[u8; SHA256_BYTES]>,
}

pub(in crate::scheduler) struct DurableCommit {
    token: ReviewToken,
    reviewer: PublicationReviewer,
    prepared: PreparedFileChanges,
    pub(in crate::scheduler) saved: Option<Result<JournalRecord, JournalSaveError>>,
}

pub(super) struct PendingRenames {
    changes: StagedFileChanges,
    approval: Option<RenameApproval>,
    reviewer: Option<BoundReviewer>,
}

impl PendingRenames {
    pub(super) fn replacement_bytes(&self) -> usize {
        self.changes.replacement_bytes()
    }

    fn check_review(
        &self,
        fs: &RamFs,
        policy: &RenamePolicy,
        next_handle: &mut usize,
    ) -> Result<TimedReviewToken, PublicationError> {
        self.changes.check(fs, policy)?;
        let now_ns = monotonic_nanos();
        if let Some(review) = self
            .approval
            .map(|approval| approval.review)
            .filter(|&review| review_is_live(review, now_ns))
        {
            return Ok(review);
        }
        let deadline_ns = now_ns
            .checked_add(REVIEW_LIFETIME_NS)
            .ok_or(PublicationError::Unavailable)?;
        let token = ReviewToken::new(*next_handle).ok_or(PublicationError::Unavailable)?;
        *next_handle = token
            .get()
            .checked_add(1)
            .ok_or(PublicationError::Unavailable)?;
        Ok(TimedReviewToken { token, deadline_ns })
    }
}

fn review_with_goal_deadline(
    result: Result<TimedReviewToken, PublicationError>,
    deadline: GoalDeadline,
) -> TimedRenameReview {
    match result {
        Ok(mut review) => {
            if let GoalDeadline::At(at) = deadline {
                review.deadline_ns = review.deadline_ns.min(at);
            }
            TimedRenameReview::Ready(review)
        }
        Err(reason) => TimedRenameReview::Blocked(reason),
    }
}

impl Goal {
    pub(in crate::scheduler) fn external_reviewer_deadline(&self) -> Option<u64> {
        let limit = monotonic_nanos().checked_add(EXTERNAL_REVIEW_TIMEOUT_NS)?;
        match self.deadline {
            GoalDeadline::Unlimited => Some(limit),
            GoalDeadline::At(at) => Some(at.min(limit)),
            GoalDeadline::Expired => None,
        }
    }

    pub(super) fn staged_change_counts(&self) -> FileChangeCounts {
        self.rename
            .as_ref()
            .map_or_else(FileChangeCounts::default, |pending| {
                pending.changes.change_counts()
            })
    }

    pub(in crate::scheduler) fn bind_rename_reviewer(
        &mut self,
        handle: usize,
        reviewer: usize,
        program: Program,
    ) -> Option<()> {
        if self.handle != handle
            || !matches!(self.status(), GoalStatus::Completed { .. })
            || program != self.required_reviewer.unwrap_or(Program::Echo)
        {
            return None;
        }
        self.rename.as_mut()?.reviewer = Some(BoundReviewer {
            launch: NonZeroUsize::new(reviewer)?,
            preview_digest: None,
        });
        Some(())
    }

    fn stage_rename(
        &mut self,
        fs: &mut RamFs,
        task_fs: &TaskFs,
        fd: usize,
        name: &[u8],
        caller: LaunchParent,
    ) -> Result<(), RenameDenial> {
        if !self.is_active() {
            return Err(RenameDenial::GoalInactive);
        }
        if let LaunchParent::Agent(child) = caller
            && let Some(member) = self.live_member(child)
            && let MemberRole::Agent(binding) = member.role
            && let Some(pin) = binding.definition.and_then(DefinitionPin::decode)
        {
            if pin.id.intent != PlanIntent::OrganizeFile {
                return Err(RenameDenial::DefinitionEffectDenied);
            }
            match pin.id {
                ORGANIZE_FILE_V2 if member.host_step != HostStep::SearchApproved => {
                    return Err(RenameDenial::PlanRequired);
                }
                ORGANIZE_FILE_V4 if member.host_step != HostStep::ToolConfirmed => {
                    return Err(RenameDenial::HostToolRequired);
                }
                ORGANIZE_FILE_V5 => {
                    let source = member
                        .native_search_source
                        .ok_or(RenameDenial::NativeToolRequired)?;
                    if task_fs.rename_source_version(fs, fd, self.handle)? != source {
                        return Err(RenameDenial::BaseChanged);
                    }
                }
                _ => {}
            }
        }
        if self
            .rename
            .as_ref()
            .is_some_and(|pending| pending.changes.len() == self.rename_limit)
        {
            return Err(RenameDenial::AlreadyStaged);
        }
        let change =
            task_fs.stage_rename(fs, fd, name, self.handle, caller, &self.rename_policy)?;
        self.add_file_change(fs, change)
    }

    fn check_file_staging(&self) -> Result<(), RenameDenial> {
        if self.guest_only {
            return Err(RenameDenial::GuestOnly);
        }
        if !self.is_active() {
            return Err(RenameDenial::GoalInactive);
        }
        if self
            .rename
            .as_ref()
            .is_some_and(|pending| pending.changes.len() == self.rename_limit)
        {
            return Err(RenameDenial::AlreadyStaged);
        }
        Ok(())
    }

    fn check_deletion_staging(&self) -> Result<(), RenameDenial> {
        self.check_file_staging()?;
        if self.required_reviewer.is_none() {
            return Err(RenameDenial::DeletionReviewRequired);
        }
        Ok(())
    }

    fn record_replacement(
        &mut self,
        fs: &mut RamFs,
        caller: LaunchParent,
        requested: Option<usize>,
        staged: Result<StagedFileChange, RenameDenial>,
    ) -> Result<(), RenameDenial> {
        let bytes = match &staged {
            Ok(change) => Some(change.diff().payload().len()),
            Err(RenameDenial::GuestOnly) => None,
            Err(_) => requested,
        };
        let outcome = staged.and_then(|change| self.add_file_change(fs, change));
        self.audit.replacements.record(
            ReplacementRecord {
                caller,
                bytes,
                outcome,
            }
            .encode(),
        );
        outcome
    }

    fn add_file_change(
        &mut self,
        fs: &mut RamFs,
        change: StagedFileChange,
    ) -> Result<(), RenameDenial> {
        if let Some(pending) = &mut self.rename {
            pending.changes.append(fs, change, &self.rename_policy)?;
            return Ok(());
        }
        self.install_file_changes(StagedFileChanges::new(change));
        Ok(())
    }

    fn record_deletion(
        &mut self,
        fs: &mut RamFs,
        caller: LaunchParent,
        staged: Result<StagedFileChange, RenameDenial>,
    ) -> Result<(), RenameDenial> {
        let outcome = staged.and_then(|change| self.add_file_change(fs, change));
        let accepted = outcome.map(|()| {
            self.rename
                .as_ref()
                .and_then(|pending| pending.changes.iter().last())
                .expect("accepted deletion is in the batch")
        });
        self.audit.record_deletion(caller, accepted);
        outcome
    }

    fn install_file_changes(&mut self, changes: StagedFileChanges) {
        self.publication_report = None;
        self.rename = Some(PendingRenames {
            changes,
            approval: None,
            reviewer: None,
        });
    }

    fn discard_rename(
        &mut self,
        fs: &mut RamFs,
        outcome: Option<PublicationOutcome>,
    ) -> DiscardResult {
        let Some(rename) = self.rename.take() else {
            return DiscardResult::Empty;
        };
        if let Some(outcome) = outcome {
            self.audit
                .publication
                .record(fs, &rename.changes, outcome, None);
            self.record_publication(
                outcome,
                rename.approval.map(|approval| approval.reviewer),
                rename.changes.change_counts(),
            );
        }
        rename.changes.discard(fs);
        DiscardResult::Discarded
    }

    fn record_publication(
        &mut self,
        outcome: PublicationOutcome,
        reviewer: Option<PublicationReviewer>,
        counts: FileChangeCounts,
    ) {
        self.publication_report = Some(PublicationObservation {
            goal: self.handle,
            outcome,
            reviewer,
            renames: counts.renames,
            replacements: counts.replacements,
            creations: counts.creations,
            deletions: counts.deletions,
            budget: self.budget(),
        });
    }

    pub(super) fn has_granted_rename(&self) -> bool {
        self.rename
            .as_ref()
            .is_some_and(|rename| rename.changes.iter().any(|change| change.from_file_grant()))
    }

    pub(super) fn discard_granted_rename(&mut self, fs: &mut RamFs) -> bool {
        let from_grant = self.has_granted_rename();
        if from_grant {
            self.discard_rename(fs, Some(PublicationOutcome::DiscardedByRevoke));
        }
        from_grant
    }

    pub(super) fn release_transaction(
        &mut self,
        fs: &mut RamFs,
        outcome: Option<PublicationOutcome>,
    ) -> DiscardResult {
        self.creation_grant = None;
        let discarded = self.discard_rename(fs, outcome);
        self.rename_policy.release_inputs(fs);
        discarded
    }
}

impl Scheduler {
    pub(crate) fn external_review_deadline_ns(&self) -> Option<u64> {
        let launch = self.tasks[task_index(Program::External)].launch.as_ref()?;
        match launch.grant {
            Some(LaunchGrant::ReviewRename { deadline_ns }) => deadline_ns,
            _ => None,
        }
    }

    /// Returns true if the deadline stopped the task whose frame is on the trap stack.
    pub(crate) fn expire_external_review_if_due(&mut self, fs: &mut RamFs) -> bool {
        let Some(deadline) = self.external_review_deadline_ns() else {
            return false;
        };
        if monotonic_nanos() < deadline {
            return false;
        }
        let slot = task_index(Program::External);
        let launch = self.tasks[slot]
            .launch
            .as_mut()
            .expect("active external review");
        let handle = launch.handle;
        launch.reply = None;
        if let Some(pending) = self.goal.as_mut().and_then(|goal| goal.rename.as_mut()) {
            if pending
                .reviewer
                .is_some_and(|reviewer| reviewer.launch.get() == handle)
            {
                pending.reviewer = None;
            }
            if pending.approval.is_some_and(|approval| {
                matches!(approval.reviewer, PublicationReviewer::Supervisor(reviewer) if reviewer.get() == handle)
            }) {
                pending.approval = None;
            }
        }
        self.stop_task(
            slot,
            fs,
            TaskCompletion::Cancelled(ChildCancelReason::Deadline),
        );
        slot == self.current
    }

    pub(crate) fn durable_rename_health(&self) -> Option<clv_abi::goal::JournalHealth> {
        if !self.is_shell() {
            return None;
        }
        let disk = self.durable_disk.as_ref()?;
        Some(clv_abi::goal::JournalHealth {
            writes: disk.write_state(),
            attempt: disk.unconfirmed_record().map(journal_receipt),
            invalid_slot_sector: disk
                .invalid_slot_sector()
                .and_then(core::num::NonZeroU64::new),
        })
    }

    pub(crate) fn durable_rename_status(&self) -> Option<RenameJournalStatus> {
        if !self.is_shell() {
            return None;
        }
        let disk = self.durable_disk.as_ref()?;
        Some(RenameJournalStatus {
            format: disk.rename_format()?,
            writable: disk.is_writable(),
            receipt: disk.latest_record().map(journal_receipt),
        })
    }

    pub(crate) fn stage_goal_rename(
        &mut self,
        handle: usize,
        fs: &mut RamFs,
        fd: usize,
        length: usize,
        copy: impl FnOnce(&mut [u8]) -> bool,
    ) -> Option<usize> {
        self.shell_goal(handle)?;
        self.stage_rename(fs, fd, LaunchParent::Shell, Some(length), copy)
    }

    pub(crate) fn stage_goal_replacement(
        &mut self,
        handle: usize,
        fs: &mut RamFs,
        fd: usize,
        length: usize,
        copy: impl FnOnce(&mut [u8]) -> bool,
    ) -> Option<usize> {
        self.shell_goal(handle)?;
        let goal = self.goal.as_mut()?;
        let staged = goal.check_file_staging().and_then(|()| {
            self.tasks[self.current]
                .fs
                .stage_replacement(fs, fd, length, &goal.rename_policy, copy)
        });
        let outcome = goal.record_replacement(fs, LaunchParent::Shell, Some(length), staged);
        self.file_stage_result(LaunchParent::Shell, FileChangeKind::Replace, outcome)
    }

    pub(crate) fn stage_goal_creation(
        &mut self,
        handle: usize,
        fs: &mut RamFs,
        name_len: usize,
        contents_len: usize,
        copy: impl FnOnce(&mut [u8], &mut [u8]) -> bool,
    ) -> Option<usize> {
        self.shell_goal(handle)?;
        let goal = self.goal.as_mut()?;
        let caller = LaunchParent::Shell;
        let outcome = goal.check_file_staging().and_then(|()| {
            with_creation_input(name_len, contents_len, copy, |name, data| {
                let change = fs.stage_file_creation(name, data, &goal.rename_policy, caller)?;
                goal.add_file_change(fs, change)
            })
        });
        self.file_stage_result(caller, FileChangeKind::Create, outcome)
    }

    pub(crate) fn stage_goal_deletion(
        &mut self,
        handle: usize,
        fs: &mut RamFs,
        fd: usize,
    ) -> Option<usize> {
        self.shell_goal(handle)?;
        let goal = self.goal.as_mut()?;
        let caller = LaunchParent::Shell;
        let staged = goal.check_deletion_staging().and_then(|()| {
            self.tasks[self.current]
                .fs
                .stage_deletion(fs, fd, &goal.rename_policy)
        });
        let outcome = goal.record_deletion(fs, caller, staged);
        self.file_stage_result(caller, FileChangeKind::Delete, outcome)
    }

    pub(crate) fn stage_agent_deletion(&mut self, fs: &mut RamFs, fd: usize) -> Option<usize> {
        let (_, member, binding) = self.current_agent_member()?;
        let caller = LaunchParent::Agent(member.handle);
        let goal = self.goal.as_mut()?;
        let staged = goal.check_deletion_staging().and_then(|()| {
            if binding.definition.is_some() {
                return Err(RenameDenial::DefinitionEffectDenied);
            }
            self.tasks[self.current].fs.stage_granted_deletion(
                fs,
                fd,
                goal.handle,
                &goal.rename_policy,
                caller,
            )
        });
        let outcome = goal.record_deletion(fs, caller, staged);
        self.file_stage_result(caller, FileChangeKind::Delete, outcome)
    }

    pub(crate) fn grant_goal_creation(
        &mut self,
        handle: usize,
        fs: &RamFs,
        name_len: usize,
        contents_len: usize,
        copy: impl FnOnce(&mut [u8], &mut [u8]) -> bool,
    ) -> Option<usize> {
        let goal = self.shell_goal(handle)?;
        if goal.status() != GoalStatus::Ready || goal.guest_only || goal.creation_grant.is_some() {
            return None;
        }
        let goal = self.goal.as_mut()?;
        let grant = with_creation_input(name_len, contents_len, copy, |name, data| {
            fs.grant_file_creation(name, data, &goal.rename_policy)
        })
        .ok()?;
        goal.creation_grant = Some(grant);
        Some(0)
    }

    pub(crate) fn stage_agent_creation(&mut self, fs: &mut RamFs) -> Option<usize> {
        let (_, member, binding) = self.current_agent_member()?;
        let caller = LaunchParent::Agent(member.handle);
        let goal = self.goal.as_mut()?;
        let outcome = goal.check_file_staging().and_then(|()| {
            if binding.definition.is_some() {
                return Err(RenameDenial::DefinitionEffectDenied);
            }
            let grant = goal
                .creation_grant
                .as_ref()
                .ok_or(RenameDenial::NoCreationGrant)?;
            let change = grant.stage(fs, &goal.rename_policy, caller)?;
            goal.add_file_change(fs, change)?;
            goal.creation_grant = None;
            Ok(())
        });
        self.file_stage_result(caller, FileChangeKind::Create, outcome)
    }

    pub(crate) fn stage_agent_rename(
        &mut self,
        fs: &mut RamFs,
        fd: usize,
        length: Option<usize>,
        copy: impl FnOnce(&mut [u8]) -> bool,
    ) -> Option<usize> {
        let (_, member, _) = self.current_agent_member()?;
        self.stage_rename(fs, fd, LaunchParent::Agent(member.handle), length, copy)
    }

    pub(crate) fn stage_agent_replacement(
        &mut self,
        fs: &mut RamFs,
        fd: usize,
        length: Option<usize>,
        copy: impl FnOnce(&mut [u8]) -> bool,
    ) -> Option<usize> {
        let (_, member, binding) = self.current_agent_member()?;
        let child = member.handle;
        let goal = self.goal.as_mut()?;
        let staged = goal.check_file_staging().and_then(|()| {
            if binding.definition.is_some() {
                return Err(RenameDenial::DefinitionEffectDenied);
            }
            self.tasks[self.current].fs.stage_granted_replacement(
                fs,
                fd,
                goal.handle,
                child,
                &goal.rename_policy,
                length,
                copy,
            )
        });
        let caller = LaunchParent::Agent(child);
        let outcome = goal.record_replacement(fs, caller, length, staged);
        self.file_stage_result(caller, FileChangeKind::Replace, outcome)
    }

    pub(crate) fn agent_file_change_preview(&self, fd: usize) -> Option<(FileChange<'_>, u64)> {
        let (goal, member, _) = self.current_agent_member()?;
        let changes = &goal.rename.as_ref()?.changes;
        self.tasks[self.current]
            .fs
            .staged_file_change(fd, goal.handle, member.handle, changes)
    }

    pub(crate) fn stage_agent_file_pair(
        &mut self,
        fs: &mut RamFs,
        files: [usize; 2],
        operations: [GrantedFileChange; 2],
    ) -> Option<usize> {
        let (_, member, binding) = self.current_agent_member()?;
        let caller = LaunchParent::Agent(member.handle);
        let goal = self.goal.as_mut()?;
        if goal.guest_only
            || !goal.is_active()
            || goal.rename_limit != MAX_GOAL_RENAMES
            || goal.rename.is_some()
            || binding.definition.is_some()
        {
            return None;
        }
        let handle = goal.handle;
        let [first, second] = self.tasks[self.current]
            .fs
            .exact_file_pair(handle, files, operations)?;
        let staged = match first.stage(fs, &goal.rename_policy, caller) {
            Ok(staged) => staged,
            Err(reason) => {
                goal.audit
                    .record_exact_file_stage(caller, first.change, None, Err(reason));
                return self.file_stage_result(caller, first.change.kind(), Err(reason));
            }
        };
        let mut batch = StagedFileChanges::new(staged);
        let outcome = second
            .stage(fs, &goal.rename_policy, caller)
            .and_then(|staged| batch.append(fs, staged, &goal.rename_policy));
        {
            let mut accepted = batch.iter();
            goal.audit.record_exact_file_stage(
                caller,
                first.change,
                accepted.next(),
                outcome.map_err(|_| RenameDenial::BatchAborted),
            );
            goal.audit
                .record_exact_file_stage(caller, second.change, accepted.next(), outcome);
        }
        if outcome.is_err() {
            batch.discard(fs);
            return self.file_stage_result(caller, second.change.kind(), outcome);
        }
        goal.install_file_changes(batch);
        Some(0)
    }

    fn stage_rename(
        &mut self,
        fs: &mut RamFs,
        fd: usize,
        caller: LaunchParent,
        length: Option<usize>,
        copy: impl FnOnce(&mut [u8]) -> bool,
    ) -> Option<usize> {
        let goal = self.goal.as_mut()?;
        let task_fs = &self.tasks[self.current].fs;
        let mut buffer = [0; PATH_MAX_BYTES];
        let name = if goal.guest_only {
            Err(RenameDenial::GuestOnly)
        } else if let Some(length) = length {
            match buffer.get_mut(..length) {
                Some(name) => copy(name)
                    .then_some(&*name)
                    .ok_or(RenameDenial::InvalidBuffer),
                None => Err(RenameDenial::InvalidBasename),
            }
        } else {
            task_fs.granted_rename_destination(fd, goal.handle)
        };
        let outcome = name.and_then(|name| goal.stage_rename(fs, task_fs, fd, name, caller));
        goal.audit.renames.record(
            RenameRecord {
                caller,
                basename: name.ok(),
                outcome,
            }
            .encode(),
        );
        self.file_stage_result(caller, FileChangeKind::Rename, outcome)
    }

    fn file_stage_result(
        &mut self,
        caller: LaunchParent,
        operation: FileChangeKind,
        outcome: Result<(), RenameDenial>,
    ) -> Option<usize> {
        if let Err(reason) = outcome {
            let goal = self.goal.as_mut()?;
            let event = DenialEvent {
                goal: goal.handle,
                detail: DenialDetail::FileStage {
                    caller,
                    operation,
                    reason,
                },
            };
            goal.audit.file_stage_denials.record(event.encode());
            self.record_denial(event);
            return None;
        }
        Some(0)
    }

    pub(crate) fn read_goal_diff(
        &mut self,
        handle: usize,
        review: bool,
        fs: &RamFs,
        deliver: impl FnOnce(Option<&StagedFileChanges>) -> Option<(usize, usize)>,
    ) -> Option<(usize, usize, TimedRenameReview)> {
        let goal = self.shell_goal(handle)?;
        let can_review = review && matches!(goal.status(), GoalStatus::Completed { .. });
        let goal = self.goal.as_mut()?;
        let (count, detail) = deliver(goal.rename.as_ref().map(|pending| &pending.changes))?;
        let Some(pending) = &mut goal.rename else {
            return Some((count, detail, TimedRenameReview::Preview));
        };
        let result = if review && goal.required_reviewer.is_some() {
            // Inspection preserves the supervisor approval and its original deadline.
            TimedRenameReview::SupervisorRequired
        } else if can_review {
            let checked = pending.check_review(fs, &goal.rename_policy, &mut self.next_handle);
            pending.approval = checked.ok().map(|review| RenameApproval {
                review,
                reviewer: PublicationReviewer::Owner,
            });
            review_with_goal_deadline(checked, goal.deadline)
        } else {
            TimedRenameReview::Preview
        };
        Some((count, detail, result))
    }

    pub(crate) fn read_goal_batch_digest(
        &self,
        handle: usize,
        deliver: impl FnOnce(&[u8; SHA256_BYTES]) -> bool,
    ) -> Option<(usize, u64)> {
        let changes = &self.shell_goal(handle)?.rename.as_ref()?.changes;
        deliver(&changes.digest()).then(|| (changes.len(), changes.base_revision()))
    }

    fn bound_rename_reviewer(&self) -> Option<BoundReviewer> {
        let launch = self.tasks[self.current].launch.as_ref()?;
        if !matches!(launch.grant, Some(LaunchGrant::ReviewRename { .. })) || launch.reply.is_some()
        {
            return None;
        }
        self.live_parent(launch.parent)?;
        let pending = self.goal.as_ref()?.rename.as_ref()?;
        pending
            .reviewer
            .filter(|reviewer| reviewer.launch.get() == launch.handle)
    }

    pub(crate) fn preview_granted_rename(
        &mut self,
        deliver: impl FnOnce(&StagedFileChanges, &[u8; SHA256_BYTES]) -> Option<(usize, usize)>,
    ) -> Option<(usize, usize, u64)> {
        let reviewer = self.bound_rename_reviewer()?;
        let pending = self.goal.as_mut()?.rename.as_mut()?;
        let digest = pending.changes.digest();
        let (count, entries) = deliver(&pending.changes, &digest)?;
        pending.reviewer = Some(BoundReviewer {
            preview_digest: Some(digest),
            ..reviewer
        });
        Some((count, entries, pending.changes.base_revision()))
    }

    pub(crate) fn read_granted_original(
        &self,
        fs: &RamFs,
        entry: usize,
        deliver: impl FnOnce(&[u8]) -> bool,
    ) -> Option<(usize, u64)> {
        let preview = self.bound_rename_reviewer()?.preview_digest?;
        let changes = &self.goal.as_ref()?.rename.as_ref()?.changes;
        if changes.digest() != preview {
            return None;
        }
        let bytes = changes.original_contents(fs, entry)?;
        deliver(bytes).then(|| (bytes.len(), changes.base_revision()))
    }

    pub(crate) fn review_granted_rename(
        &mut self,
        fs: &RamFs,
        decision: Option<(&[u8; SHA256_BYTES], bool)>,
        deliver: impl FnOnce(&StagedFileChanges) -> Option<(usize, usize)>,
    ) -> Option<(usize, usize, Result<(), PublicationError>)> {
        let reviewer = self.bound_rename_reviewer()?;
        let goal = self.goal.as_ref()?;
        let pending = goal.rename.as_ref()?;
        let approve = match decision {
            Some((digest, approve))
                if reviewer.preview_digest.as_ref() == Some(digest)
                    && pending.changes.digest() == *digest =>
            {
                approve
            }
            None if self.current == ECHO_REPORT_TASK_INDEX => true,
            _ => return None,
        };
        let (count, detail) = deliver(&pending.changes)?;

        // Keep the current token and next handle intact if the receipt cannot be queued.
        let mut next_handle = self.next_handle;
        let checked = if approve {
            pending.check_review(fs, &goal.rename_policy, &mut next_handle)
        } else {
            Err(PublicationError::ReviewerRejected)
        };
        let receipt = RenameReviewReceipt {
            reviewer: reviewer.launch.get(),
            goal: goal.handle,
            base_revision: pending.changes.base_revision(),
            review: review_with_goal_deadline(checked, goal.deadline),
        }
        .encode();
        let bytes = receipt.as_flattened();
        self.send_reply(Some(ReplyKind::RenameReviewed), bytes.len(), |reply| {
            reply.copy_from_slice(bytes);
            true
        })?;
        let goal = self.goal.as_mut()?;
        let pending = goal.rename.as_mut()?;
        let attribution = PublicationReviewer::Supervisor(reviewer.launch);
        if !approve {
            goal.audit.publication.record(
                fs,
                &pending.changes,
                PublicationOutcome::ReviewerRejected,
                Some(attribution),
            );
        }
        pending.approval = checked.ok().map(|review| RenameApproval {
            review,
            reviewer: attribution,
        });
        pending.reviewer = None;
        self.next_handle = next_handle;
        Some((count, detail, checked.map(|_| ())))
    }

    pub(crate) fn discard_goal_rename(
        &mut self,
        handle: usize,
        fs: &mut RamFs,
    ) -> Option<(DiscardResult, usize)> {
        self.shell_goal(handle)?;
        let goal = self.goal.as_mut()?;
        let kinds = goal.staged_change_counts().discard_flags();
        let result = goal.discard_rename(fs, Some(PublicationOutcome::Discarded));
        self.wake_goal_monitor();
        Some((result, kinds))
    }

    pub(crate) fn commit_goal(
        &mut self,
        handle: usize,
        token: ReviewToken,
        expected_digest: Option<&[u8; SHA256_BYTES]>,
        fs: &mut RamFs,
        frame: &mut TrapFrame,
    ) -> WaitResult<CommitOutcome> {
        match self.commit_step(handle, token, expected_digest, fs) {
            Some(Poll::Ready(outcome)) => WaitResult::Ready(outcome),
            Some(Poll::Pending) => {
                self.wait_for_journal_save(frame);
                WaitResult::Blocked
            }
            None => WaitResult::Unavailable,
        }
    }

    fn commit_step(
        &mut self,
        handle: usize,
        token: ReviewToken,
        expected_digest: Option<&[u8; SHA256_BYTES]>,
        fs: &mut RamFs,
    ) -> Option<Poll<CommitOutcome>> {
        let goal = self.shell_goal(handle)?;
        if let Some(commit) = &self.durable_commit {
            if commit.token != token {
                return None;
            }
            if commit.saved.is_none() {
                return Some(Poll::Pending);
            }
            let commit = self.durable_commit.take().expect("commit is present");
            let (result, record) = match commit.saved.expect("commit has a storage result") {
                Ok(record) => {
                    commit.prepared.publish(fs);
                    if fs.durable_batch().is_some_and(|(_, revision)| {
                        revision.is_some_and(|value| value.get() == u64::MAX)
                    }) {
                        self.durable_disk
                            .as_mut()
                            .expect("committed journal")
                            .exhaust_revision();
                    }
                    (CommitResult::Committed, Some(record))
                }
                Err(JournalSaveError::OutcomeUnknown { attempt, cause }) => {
                    uart::write(cause.diagnostic());
                    (CommitResult::StorageOutcomeUnknown, Some(attempt))
                }
                Err(JournalSaveError::Failed) => (CommitResult::StorageFailed, None),
            };
            let outcome = self.record_commit(fs, commit.reviewer, Some(result), record);
            self.expire_goal_if_due(fs);
            self.tasks[GOAL_MONITOR_TASK_INDEX]
                .state
                .wake_from(TaskState::WaitingForJournalSave);
            return outcome.map(Poll::Ready);
        }
        if goal.guest_only || !matches!(goal.status(), GoalStatus::Completed { .. }) {
            return None;
        }
        let goal = self.goal.as_mut()?;
        let pending = goal.rename.as_mut()?;
        let approval = pending.approval.filter(|approval| {
            approval.review.token == token
                && (goal.required_reviewer.is_none()
                    || matches!(approval.reviewer, PublicationReviewer::Supervisor(_)))
        })?;
        let live_review = review_is_live(approval.review, monotonic_nanos());
        if live_review && expected_digest.is_some_and(|digest| *digest != pending.changes.digest())
        {
            return self
                .record_commit(
                    fs,
                    approval.reviewer,
                    Some(CommitResult::DigestMismatch),
                    None,
                )
                .map(Poll::Ready);
        }
        pending.approval = None;
        let result = if live_review {
            match pending.changes.prepare(fs, &goal.rename_policy) {
                Ok(prepared) => {
                    if let Some(files) = prepared.durable_files(fs) {
                        if self
                            .durable_disk
                            .as_mut()
                            .is_some_and(|disk| disk.begin_save(files.payload()).is_ok())
                        {
                            // The shell is the sole RamFS writer and all goal members have exited.
                            self.durable_commit = Some(DurableCommit {
                                token,
                                reviewer: approval.reviewer,
                                prepared,
                                saved: None,
                            });
                            return Some(Poll::Pending);
                        }
                        Some(CommitResult::StorageFailed)
                    } else {
                        prepared.publish(fs);
                        Some(CommitResult::Committed)
                    }
                }
                Err(PublicationError::Conflict) => Some(CommitResult::Conflict),
                Err(PublicationError::PostconditionFailed) => {
                    Some(CommitResult::PostconditionFailed)
                }
                Err(PublicationError::Unavailable | PublicationError::ReviewerRejected) => None,
            }
        } else {
            Some(CommitResult::ReviewExpired)
        };
        self.record_commit(fs, approval.reviewer, result, None)
            .map(Poll::Ready)
    }

    fn record_commit(
        &mut self,
        fs: &mut RamFs,
        reviewer: PublicationReviewer,
        result: Option<CommitResult>,
        record: Option<JournalRecord>,
    ) -> Option<CommitOutcome> {
        let goal = self.goal.as_mut()?;
        let pending = goal.rename.as_ref()?;
        let outcome = result.map_or(PublicationOutcome::Unavailable, PublicationOutcome::Commit);
        goal.audit
            .publication
            .record(fs, &pending.changes, outcome, Some(reviewer));
        if result == Some(CommitResult::Committed) {
            let counts = pending.changes.change_counts();
            goal.release_transaction(fs, None);
            goal.record_publication(outcome, Some(reviewer), counts);
            self.wake_goal_monitor();
        }
        Some(CommitOutcome {
            result: result?,
            receipt: record.map(journal_receipt),
        })
    }
}
