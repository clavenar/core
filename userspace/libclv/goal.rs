use clv_abi::agent::SHA256_BYTES;
use clv_abi::audit::{
    AUDIT_CAPACITY, DelegationRecord, DelegationRecordWithCaller, DelegationRecordWithTool,
    DenialSnapshot, EgressOperation, EncodedDeletionRecord, EncodedDenialEvent,
    EncodedDenialSnapshot, EncodedEgressRecord, EncodedFileGrantDecision,
    EncodedPublicationObservation, EncodedPublicationRecord, EncodedPublicationRecordWithDigest,
    EncodedPublicationRecordWithStager, EncodedReadDecision, EncodedReadRecordWithLimit,
    EncodedRecordWithTool, EncodedReflexRecord, EncodedRenameRecord, EncodedReplacementRecord,
    EncodedReplyRecord, GOAL_AUDIT_DELETIONS, GOAL_AUDIT_EGRESS, GOAL_AUDIT_FILE_GRANTS,
    GOAL_AUDIT_FILE_STAGE_DENIALS, GOAL_AUDIT_HTTPS, GOAL_AUDIT_HTTPS_DENIALS, GOAL_AUDIT_REFLEXES,
    GOAL_AUDIT_REPLACEMENTS, HTTPS_AUDIT_WITH_COLLECTION, HTTPS_AUDIT_WITH_RESULT,
    HTTPS_AUDIT_WITH_TIMING, HTTPS_AUDIT_WITH_TRAFFIC, PUBLICATION_AUDIT_WITH_DIGEST,
    PUBLICATION_AUDIT_WITH_STAGER, PublicationAuditView, PublicationObservation,
    PublicationReviewer, ReadAuditView, ReadLimitScope, ReadRecord, ReadRecordWithLimit,
    ReplyRecord,
};
use clv_abi::budget::{
    CPU_TIME_NANOSECONDS, CPU_TIME_USAGE, HTTPS_RX_BUDGET, HTTPS_TX_BUDGET, MODEL_TOKEN_BUDGET,
    MODEL_TOKEN_LIMIT_CONFIGURED, READ_BYTES_BUDGET, REPLACEMENT_BYTES_BUDGET,
    WRITABLE_HELPER_LIMIT, WRITABLE_PAGE_USAGE,
};
pub use clv_abi::budget::{
    CpuTimeBudget, CpuTimeNanos, GoalBudgetScope, HttpsRxBudget, HttpsTxBudget, ModelTokenBudget,
    ReadBudget, ReplacementBudget, ReplyBudget, WritablePages,
};
use clv_abi::goal::{
    APPROVE_GRANTED_BATCH, COMMIT_EXPECTED_DIGEST, DENIAL_WATCH_METRICS, DENIAL_WATCH_STATUS,
    DISARM_DENIAL_WATCH, DISCARDED_CREATION, DISCARDED_DELETION, DISCARDED_REPLACEMENT,
    EncodedGoalCreate, FILE_BATCH_DIGEST, GOAL_CANCEL_CHECKPOINT, GOAL_STATUS_DURABLE,
    GOAL_STATUS_DURABLE_DIGEST, GOAL_STATUS_EGRESS, GOAL_STATUS_GUEST_ONLY, GOAL_STATUS_HTTPS,
    GOAL_STATUS_HTTPS_FINGERPRINT, GRANT_FILE_CREATION, GRANT_FILE_DELETION,
    GRANT_FILE_REPLACEMENT, GRANT_FILE_REPLACEMENT_LIMIT, GoalCreateRequest, PREVIEW_GRANTED_BATCH,
    PROBE_GOAL_CREATE_SUPPORT, READ_GRANTED_ORIGINAL, REJECT_GRANTED_BATCH,
    RENAME_DELEGATION_MAX_BYTES, RESTART_DENIAL_WATCH, RESTART_FINISH_MONITOR, STAGE_FILE_CREATION,
    STAGE_FILE_DELETION, STAGE_FILE_REPLACEMENT, TAKE_DENIAL_WATCH_SUPPRESSED,
    WAIT_DENIAL_WATCH_UPDATE, decode_file_changes, decode_rename_batch,
};
pub use clv_abi::goal::{
    CancelOutcome, CancelResult, CheckpointCancelError, CloseResult, CommitOutcome, CommitReceipt,
    CommitResult, CreateOptions, CreatePolicy, DenialAction, DenialOutcome, DenialWatchMetrics,
    DenialWatchPhase, DenialWatchStatus, DiscardResult, EgressPolicy, EncodedGoalObservation,
    FileChange, FileChangeBatch, FileOptions, FileRecipient, GoalCancelReason, GoalCreateSupport,
    GoalDeadline, GoalMonitorKind, GoalMonitorOptions, GoalObservation, GoalStatus,
    PublicationError, ReadLimits, RenameBatchDiff, RenameDelegation, RenameJournalFormat,
    RenameJournalStatus, RenameOptions, RenameReviewReceipt, RenameText, ReviewToken,
    TimedRenameReview, TimedReviewToken,
};
use clv_abi::net::{
    EncodedHttpsAuditRecord, EncodedHttpsAuditWithCollection, EncodedHttpsAuditWithResult,
    EncodedHttpsAuditWithTiming, EncodedHttpsAuditWithTraffic, HttpsPeer, HttpsRequest,
};
use clv_abi::tool::ToolId;
use clv_abi::{
    MESSAGE_MAX_BYTES, PATH_MAX_BYTES, Program, SYS_GOAL_AUDIT, SYS_GOAL_BUDGET, SYS_GOAL_CANCEL,
    SYS_GOAL_CLOSE, SYS_GOAL_COMMIT, SYS_GOAL_CREATE, SYS_GOAL_DISCARD,
    SYS_GOAL_GRANT_DELEGABLE_FILE, SYS_GOAL_GRANT_FILE, SYS_GOAL_GRANT_FILE_FOR_RENAME,
    SYS_GOAL_GRANT_FILE_TO, SYS_GOAL_GRANT_FILE_TO_WITH_ARG, SYS_GOAL_LAUNCH_OBSERVER,
    SYS_GOAL_LAUNCH_RENAME_REVIEWER, SYS_GOAL_MONITOR, SYS_GOAL_OBSERVE,
    SYS_GOAL_PUBLICATION_DECISIONS_WITH_REVIEWER, SYS_GOAL_READ_AUDIT, SYS_GOAL_RENAME_AUDIT,
    SYS_GOAL_RENAME_DIFF, SYS_GOAL_REPLY_AUDIT, SYS_GOAL_REVIEW_BATCH_GRANTED,
    SYS_GOAL_REVOKE_FILE, SYS_GOAL_RUN, SYS_GOAL_RUN_WITH_REPLY_BUDGET, SYS_GOAL_STAGE_RENAME,
    SYS_GOAL_STATUS, SYS_PROBE,
};

use super::{ecall, ecall6, syscall, syscall_result, with_stack_bytes};

/// Queries the native kernel for the request layouts and policies it decodes.
pub fn running_create_support() -> Option<GoalCreateSupport> {
    let (marker, versions, egress, maximum_bytes) =
        ecall(SYS_PROBE, PROBE_GOAL_CREATE_SUPPORT, 0, 0, 0, 0);
    GoalCreateSupport::from_registers([marker, versions, egress, maximum_bytes])
}

pub fn create() -> Option<usize> {
    create_with_options(1, None)
}

pub fn create_with_reply_budget(bytes: usize) -> Option<usize> {
    create_with_options(1, Some(bytes))
}

/// Creates a goal with room for the given number of launches and a shared reply budget.
pub fn create_with_options(children: usize, reply_bytes: Option<usize>) -> Option<usize> {
    create_configured(CreateOptions {
        child_limit: children,
        reply_limit: reply_bytes,
        allowed_helper: None,
    })
}

/// Creates a goal with its child limit, reply budget and optional helper restriction.
pub fn create_configured(options: CreateOptions) -> Option<usize> {
    create_with_read_limit(options, None)
}

/// All members of the goal share the optional cumulative RamFS read limit.
pub fn create_with_read_limit(options: CreateOptions, read_limit: Option<usize>) -> Option<usize> {
    create_with_read_limits(
        options,
        ReadLimits {
            goal: read_limit,
            helpers: None,
        },
    )
}

/// Sets independent ceilings for all goal reads and for the subset made by delegated helpers.
pub fn create_with_read_limits(options: CreateOptions, limits: ReadLimits) -> Option<usize> {
    create_with_allowed_tool(options, limits, None)
}

/// Creates a goal with an optional exact tool revision for helper delegations.
pub fn create_with_allowed_tool(
    options: CreateOptions,
    limits: ReadLimits,
    allowed_tool: Option<ToolId>,
) -> Option<usize> {
    create_with_rename_options(options, limits, allowed_tool, RenameOptions::default())
}

/// A preserved descriptor binds the goal's rename to that file and its current bytes.
pub fn create_with_preserved_file(
    options: CreateOptions,
    limits: ReadLimits,
    allowed_tool: Option<ToolId>,
    preserve_file: Option<usize>,
) -> Option<usize> {
    create_with_rename_options(
        options,
        limits,
        allowed_tool,
        RenameOptions {
            preserve_files: [preserve_file, None],
            ..RenameOptions::default()
        },
    )
}

/// Binds a rename directory and an optional preserved file for a single-rename goal.
pub fn create_with_rename_options(
    options: CreateOptions,
    limits: ReadLimits,
    allowed_tool: Option<ToolId>,
    rename: RenameOptions,
) -> Option<usize> {
    create_with_file_options(
        options,
        limits,
        allowed_tool,
        FileOptions {
            read_directory: None,
            rename,
        },
    )
}

/// Binds the owner's read and rename policies to the resolved objects at goal creation.
pub fn create_with_file_options(
    options: CreateOptions,
    limits: ReadLimits,
    allowed_tool: Option<ToolId>,
    files: FileOptions,
) -> Option<usize> {
    create_with_timeout(options, limits, allowed_tool, files, None)
}

/// An optional positive timeout in milliseconds applies to both execution and pending publication.
pub fn create_with_timeout(
    options: CreateOptions,
    limits: ReadLimits,
    allowed_tool: Option<ToolId>,
    files: FileOptions,
    timeout_ms: Option<usize>,
) -> Option<usize> {
    create_with_policy(
        CreatePolicy {
            options,
            read_limits: limits,
            allowed_tools: [allowed_tool, None],
            required_reviewer: None,
            agent_digest: None,
            rename_limit: 1,
            durable: false,
            allow_https_probe: false,
            allow_mcp_init: false,
            allow_mcp_list: false,
            allow_mcp_call: false,
            allow_mcp_read: false,
            allow_native_model_plan: false,
            model_token_limit: None,
            https_peer: Default::default(),
            https_tx_limit: None,
            https_rx_limit: None,
            cpu_limit_ms: None,
            helper_cpu_limit_ms: None,
            writable_page_limit: None,
            helper_writable_page_limit: None,
            egress: EgressPolicy::Scoped,
        },
        files,
        timeout_ms,
    )
}

/// Binds rename approval, resource limits and optional file scopes when the goal is created.
pub fn create_with_policy(
    policy: CreatePolicy,
    files: FileOptions,
    timeout_ms: Option<usize>,
) -> Option<usize> {
    let mut buffer: EncodedGoalCreate = [[0; 8]; _];
    let request = GoalCreateRequest {
        policy,
        files,
        timeout_ms,
    }
    .encode(&mut buffer)?;
    let bytes = request.as_flattened();
    syscall_result(syscall(
        SYS_GOAL_CREATE,
        bytes.as_ptr().expose_provenance(),
        bytes.len(),
        0,
    ))
}

/// Attaches one file from the caller's handle table to a ready goal.
pub fn grant_file(goal: usize, fd: usize) -> bool {
    grant_file_with_recipient(goal, fd, None)
}

/// Attaches a read-only directory to a ready goal.
pub fn grant_directory(goal: usize, fd: usize) -> bool {
    syscall(
        SYS_GOAL_GRANT_FILE,
        goal,
        fd,
        clv_abi::goal::GRANT_DIRECTORY,
    ) == 0
}

/// Attaches two read-only files or confined directories to a ready goal.
pub fn grant_read_pair(goal: usize, first: usize, second: usize) -> bool {
    ecall(
        SYS_GOAL_GRANT_FILE,
        goal,
        first,
        clv_abi::goal::GRANT_READ_PAIR,
        second,
        0,
    )
    .0 == 0
}

/// Gives the direct agent permission to stage a rename of this writable RamFS file.
/// On a two-rename goal, a second call adds another file in grant order.
pub fn grant_file_for_rename(goal: usize, fd: usize) -> bool {
    syscall(SYS_GOAL_GRANT_FILE_FOR_RENAME, goal, fd, 0) == 0
}

/// Gives the direct agent rename staging permission for one exact basename.
pub fn grant_file_for_rename_to(goal: usize, fd: usize, destination: &[u8]) -> bool {
    !destination.is_empty()
        && with_stack_bytes::<PATH_MAX_BYTES>(destination, |address, length| {
            ecall(SYS_GOAL_GRANT_FILE_FOR_RENAME, goal, fd, address, length, 0).0
        }) == Some(0)
}

/// Gives the agent a bound rename and permission to delegate a read to one exact helper.
pub fn grant_file_for_rename_and_delegate(
    goal: usize,
    fd: usize,
    helper: Program,
    request: RenameDelegation<'_>,
) -> bool {
    let mut buffer = [0; RENAME_DELEGATION_MAX_BYTES];
    let Some(bytes) = request.encode(&mut buffer) else {
        return false;
    };
    ecall(
        SYS_GOAL_GRANT_FILE_FOR_RENAME,
        goal,
        fd,
        bytes.as_ptr().expose_provenance(),
        bytes.len(),
        helper as usize + 1,
    )
    .0 == 0
}

/// Also lets the goal's agent pass read access to its helper.
pub fn grant_delegable_file(goal: usize, fd: usize) -> bool {
    grant_file_with_recipient(goal, fd, Some(FileRecipient::Any))
}

/// Attaches a file and sets which helpers the direct agent may pass it to.
pub fn grant_file_with_recipient(goal: usize, fd: usize, recipient: Option<FileRecipient>) -> bool {
    let (call, selector) = match recipient {
        None => (SYS_GOAL_GRANT_FILE, 0),
        Some(FileRecipient::Any) => (SYS_GOAL_GRANT_DELEGABLE_FILE, 0),
        Some(FileRecipient::Program(program)) => (SYS_GOAL_GRANT_FILE_TO, program as usize),
    };
    syscall(call, goal, fd, selector) == 0
}

/// Attaches a file for delegation to one program with this exact launch argument.
pub fn grant_file_to_with_arg(goal: usize, fd: usize, program: Program, argument: &[u8]) -> bool {
    with_stack_bytes::<MESSAGE_MAX_BYTES>(argument, |address, length| {
        ecall(
            SYS_GOAL_GRANT_FILE_TO_WITH_ARG,
            goal,
            fd,
            program as usize,
            address,
            length,
        )
        .0
    }) == Some(0)
}

/// Closes all derived handles and discards any pending rename staged through the grant.
pub fn revoke_file(goal: usize) -> bool {
    revoke_file_with_outcome(goal).is_some()
}

/// On success, reports whether this revocation discarded a grant-staged rename.
pub fn revoke_file_with_outcome(goal: usize) -> Option<bool> {
    revoke_file_with_changes(goal).map(|(discarded, _)| discarded)
}

/// Reports whether revocation discarded a proposal and whether it was a replacement.
pub fn revoke_file_with_changes(goal: usize) -> Option<(bool, bool)> {
    revoke_file_with_flags(goal)
        .map(|(discarded, flags)| (discarded, flags & DISCARDED_REPLACEMENT != 0))
}

/// Reports whether revocation discarded a batch and which content changes it held.
pub fn revoke_file_with_flags(goal: usize) -> Option<(bool, usize)> {
    match ecall(SYS_GOAL_REVOKE_FILE, goal, 0, 0, 0, 0) {
        (0, 0, ..) => Some((false, 0)),
        (0, 1, flags, _) => Some((true, flags)),
        _ => None,
    }
}

/// Retains the file behind the owner's descriptor and stages a same-directory rename.
pub fn stage_rename(goal: usize, fd: usize, new_name: &[u8]) -> bool {
    super::fs::submit_rename(new_name, |address, length| {
        ecall(SYS_GOAL_STAGE_RENAME, goal, fd, address, length, 0).0
    })
}

/// Stages exact replacement bytes for an existing file without changing its published contents.
pub fn stage_replacement(goal: usize, fd: usize, contents: &[u8]) -> bool {
    super::ecall6(
        SYS_GOAL_STAGE_RENAME,
        goal,
        fd,
        contents.as_ptr().expose_provenance(),
        0,
        STAGE_FILE_REPLACEMENT,
        contents.len(),
    )
    .0 == 0
}

/// Stages a new file at a path relative to the approved publication directory.
pub fn stage_creation(goal: usize, path: &[u8], contents: &[u8]) -> bool {
    submit_creation(goal, path, contents, STAGE_FILE_CREATION)
}

/// Stages removal of a file under a goal that requires supervisor review.
pub fn stage_deletion(goal: usize, fd: usize) -> bool {
    ecall(SYS_GOAL_STAGE_RENAME, goal, fd, 0, 0, STAGE_FILE_DELETION).0 == 0
}

/// Authorizes the direct agent to stage one exact new file at a scoped relative path.
pub fn grant_file_creation(goal: usize, path: &[u8], contents: &[u8]) -> bool {
    submit_creation(goal, path, contents, GRANT_FILE_CREATION)
}

fn submit_creation(goal: usize, path: &[u8], contents: &[u8], mode: usize) -> bool {
    super::ecall6(
        SYS_GOAL_STAGE_RENAME,
        goal,
        path.as_ptr().expose_provenance(),
        path.len(),
        contents.as_ptr().expose_provenance(),
        mode,
        contents.len(),
    )
    .0 == 0
}

/// Gives the direct agent staging authority for these exact replacement bytes.
pub fn grant_file_for_replacement(goal: usize, fd: usize, contents: &[u8]) -> bool {
    ecall(
        SYS_GOAL_GRANT_FILE_FOR_RENAME,
        goal,
        fd,
        contents.as_ptr().expose_provenance(),
        contents.len(),
        GRANT_FILE_REPLACEMENT,
    )
    .0 == 0
}

/// Allows the direct agent to propose up to `maximum` bytes on the current RamFS revision.
pub fn grant_file_for_limited_replacement(goal: usize, fd: usize, maximum: usize) -> bool {
    ecall(
        SYS_GOAL_GRANT_FILE_FOR_RENAME,
        goal,
        fd,
        0,
        maximum,
        GRANT_FILE_REPLACEMENT_LIMIT,
    )
    .0 == 0
}

/// Gives the direct agent deletion authority for this file on the current RamFS revision.
pub fn grant_file_for_deletion(goal: usize, fd: usize) -> bool {
    ecall(
        SYS_GOAL_GRANT_FILE_FOR_RENAME,
        goal,
        fd,
        0,
        0,
        GRANT_FILE_DELETION,
    )
    .0 == 0
}

/// Copies the full staged diff. A requested review can approve the whole batch.
pub fn rename_diff(
    goal: usize,
    review: bool,
    buffer: &mut [u8],
) -> Option<(RenameBatchDiff<'_>, TimedRenameReview)> {
    let (bytes, entries, review) = read_file_diff(goal, review, buffer)?;
    Some((decode_rename_batch(bytes, entries)?, review))
}

/// Copies the full diff, including the proposed bytes of a content replacement.
pub fn file_diff(
    goal: usize,
    review: bool,
    buffer: &mut [u8],
) -> Option<(FileChangeBatch<'_>, TimedRenameReview)> {
    let (bytes, entries, review) = read_file_diff(goal, review, buffer)?;
    Some((decode_file_changes(bytes, entries)?, review))
}

pub struct FileBatchDigest {
    pub hash: [u8; SHA256_BYTES],
    pub entries: usize,
    pub base_revision: u64,
}

/// Identifies an ordered staged batch at its captured base revision.
pub fn file_batch_digest(goal: usize) -> Option<FileBatchDigest> {
    let mut hash = [0; SHA256_BYTES];
    let (length, entries, base, _) = ecall(
        SYS_GOAL_RENAME_DIFF,
        goal,
        hash.as_mut_ptr().expose_provenance(),
        hash.len(),
        FILE_BATCH_DIGEST,
        0,
    );
    (length == hash.len()).then_some(FileBatchDigest {
        hash,
        entries,
        base_revision: base as u64,
    })
}

fn read_file_diff(
    goal: usize,
    review: bool,
    buffer: &mut [u8],
) -> Option<(&[u8], usize, TimedRenameReview)> {
    let (length, entries, token, status) = ecall(
        SYS_GOAL_RENAME_DIFF,
        goal,
        buffer.as_mut_ptr().expose_provenance(),
        buffer.len(),
        usize::from(review),
        0,
    );
    Some((
        buffer.get(..length)?,
        entries,
        TimedRenameReview::from_registers(token, status)?,
    ))
}

/// Gives one echo launch authority to review this completed goal's pending rename.
pub fn launch_rename_reviewer(goal: usize) -> Option<usize> {
    launch_rename_reviewer_with_program(goal, Program::Echo)
}

/// Starts the supervisor program allowed by the goal's publication policy.
pub fn launch_rename_reviewer_with_program(goal: usize, program: Program) -> Option<usize> {
    syscall_result(syscall(
        SYS_GOAL_LAUNCH_RENAME_REVIEWER,
        goal,
        program as usize,
        0,
    ))
}

/// Reads the assigned batch and its SHA-256 digest without sending a review decision.
pub fn preview_granted_file_changes(
    buffer: &mut [u8],
) -> Option<(FileChangeBatch<'_>, FileBatchDigest)> {
    let (length, entries, base, _) = ecall(
        SYS_GOAL_REVIEW_BATCH_GRANTED,
        buffer.as_mut_ptr().expose_provenance(),
        buffer.len(),
        PREVIEW_GRANTED_BATCH,
        0,
        0,
    );
    let (hash, bytes) = buffer.get(..length)?.split_first_chunk::<SHA256_BYTES>()?;
    let changes = decode_file_changes(bytes, entries)?;
    Some((
        changes,
        FileBatchDigest {
            hash: *hash,
            entries,
            base_revision: base as u64,
        },
    ))
}

/// Reads the original bytes and captured base revision of a previewed existing file.
pub fn read_granted_original(entry: usize, output: &mut [u8]) -> Option<(&[u8], u64)> {
    let (length, base, _, _) = ecall(
        SYS_GOAL_REVIEW_BATCH_GRANTED,
        entry,
        output.as_mut_ptr().expose_provenance(),
        READ_GRANTED_ORIGINAL,
        output.len(),
        0,
    );
    Some((output.get(..length)?, base as u64))
}

/// Requests approval of the previewed digest and queues the checked verdict for the owner.
pub fn approve_granted_file_changes(
    digest: &[u8; SHA256_BYTES],
) -> Option<Result<(), PublicationError>> {
    submit_granted_review(digest, APPROVE_GRANTED_BATCH)
}

/// Declines the previewed batch and queues the attributable rejection for the owner.
pub fn reject_granted_file_changes(digest: &[u8; SHA256_BYTES]) -> bool {
    matches!(
        submit_granted_review(digest, REJECT_GRANTED_BATCH),
        Some(Err(PublicationError::ReviewerRejected))
    )
}

fn submit_granted_review(
    digest: &[u8; SHA256_BYTES],
    mode: usize,
) -> Option<Result<(), PublicationError>> {
    let (result, _, status, _) = ecall(
        SYS_GOAL_REVIEW_BATCH_GRANTED,
        digest.as_ptr().expose_provenance(),
        digest.len(),
        mode,
        0,
        0,
    );
    if result == 0 {
        review_verdict(status)
    } else {
        None
    }
}

/// Delivers the whole batch and its verdict to the bound reviewer.
pub fn review_batch_granted(
    buffer: &mut [u8],
) -> Option<(RenameBatchDiff<'_>, Result<(), PublicationError>)> {
    let (bytes, entries, verdict) = read_granted_diff(buffer)?;
    Some((decode_rename_batch(bytes, entries)?, verdict))
}

pub fn review_file_changes_granted(
    buffer: &mut [u8],
) -> Option<(FileChangeBatch<'_>, Result<(), PublicationError>)> {
    let (bytes, entries, verdict) = read_granted_diff(buffer)?;
    Some((decode_file_changes(bytes, entries)?, verdict))
}

fn read_granted_diff(buffer: &mut [u8]) -> Option<(&[u8], usize, Result<(), PublicationError>)> {
    let (length, entries, status, _) = ecall(
        SYS_GOAL_REVIEW_BATCH_GRANTED,
        buffer.as_mut_ptr().expose_provenance(),
        buffer.len(),
        0,
        0,
        0,
    );
    Some((buffer.get(..length)?, entries, review_verdict(status)?))
}

fn review_verdict(status: usize) -> Option<Result<(), PublicationError>> {
    if status == 1 {
        Some(Ok(()))
    } else {
        Some(Err(PublicationError::from_register(status)?))
    }
}

pub fn commit(goal: usize, token: ReviewToken) -> Option<CommitResult> {
    CommitResult::from_register(syscall(SYS_GOAL_COMMIT, goal, token.get(), 0))
}

pub fn commit_with_receipt(goal: usize, token: ReviewToken) -> Option<CommitOutcome> {
    let (result, _, generation, checksum) = ecall(SYS_GOAL_COMMIT, goal, token.get(), 0, 0, 0);
    CommitOutcome::from_registers(result, generation, checksum)
}

/// Commits a reviewed batch only if it matches the supplied digest.
pub fn commit_with_digest(
    goal: usize,
    token: ReviewToken,
    digest: &[u8; SHA256_BYTES],
) -> Option<CommitOutcome> {
    let (result, _, generation, checksum) = ecall(
        SYS_GOAL_COMMIT,
        goal,
        token.get(),
        digest.as_ptr().expose_provenance(),
        digest.len(),
        COMMIT_EXPECTED_DIGEST,
    );
    CommitOutcome::from_registers(result, generation, checksum)
}

/// Lets the owner discard the goal's pending rename and invalidate its review token.
pub fn discard(goal: usize) -> Option<DiscardResult> {
    discard_with_changes(goal).map(|(result, _)| result)
}

/// Reports the discard result and whether the discarded proposal was a replacement.
pub fn discard_with_changes(goal: usize) -> Option<(DiscardResult, bool)> {
    discard_with_flags(goal).map(|(result, flags)| (result, flags & DISCARDED_REPLACEMENT != 0))
}

/// Reports the discard result and which content changes the batch held.
pub fn discard_with_flags(goal: usize) -> Option<(DiscardResult, usize)> {
    let (result, flags, ..) = ecall(SYS_GOAL_DISCARD, goal, 0, 0, 0, 0);
    match result {
        n if n == DiscardResult::Discarded as usize => Some((DiscardResult::Discarded, flags)),
        n if n == DiscardResult::Empty as usize => Some((DiscardResult::Empty, 0)),
        _ => None,
    }
}

pub fn budget(goal: usize) -> Option<ReplyBudget> {
    reply_budget(goal, GoalBudgetScope::Open)
}

pub fn reply_budget(goal: usize, scope: GoalBudgetScope) -> Option<ReplyBudget> {
    let (flags, available, reserved, spent) = ecall(SYS_GOAL_BUDGET, goal, 0, scope as usize, 0, 0);
    ReplyBudget::from_registers(flags, available, reserved, spent)
}

pub fn https_tx_budget(goal: usize, scope: GoalBudgetScope) -> Option<HttpsTxBudget> {
    let (flags, remaining, sent, _) =
        ecall(SYS_GOAL_BUDGET, goal, HTTPS_TX_BUDGET, scope as usize, 0, 0);
    HttpsTxBudget::from_registers(flags, remaining, sent)
}

pub fn https_rx_budget(goal: usize, scope: GoalBudgetScope) -> Option<HttpsRxBudget> {
    let (flags, remaining, received, _) =
        ecall(SYS_GOAL_BUDGET, goal, HTTPS_RX_BUDGET, scope as usize, 0, 0);
    HttpsRxBudget::from_registers(flags, remaining, received)
}

pub fn model_token_budget(
    goal: usize,
    scope: GoalBudgetScope,
) -> Option<(ModelTokenBudget, Option<usize>)> {
    let (flags, prompt, generated, limit) = ecall(
        SYS_GOAL_BUDGET,
        goal,
        MODEL_TOKEN_BUDGET,
        scope as usize,
        0,
        0,
    );
    let state =
        ModelTokenBudget::from_registers(flags & !MODEL_TOKEN_LIMIT_CONFIGURED, prompt, generated)?;
    Some((
        state,
        (flags & MODEL_TOKEN_LIMIT_CONFIGURED != 0).then_some(limit),
    ))
}

/// Reads CPU balances for the whole goal and its delegated helpers, respectively.
pub fn cpu_budget(goal: usize, scope: GoalBudgetScope) -> Option<(CpuTimeBudget, CpuTimeBudget)> {
    let (used_ms, limit_ms, helper_used_ms, helper_limit_ms) =
        ecall(SYS_GOAL_BUDGET, goal, CPU_TIME_USAGE, scope as usize, 0, 0);
    Some((
        CpuTimeBudget {
            used_ms: syscall_result(used_ms)?,
            limit_ms: (limit_ms != 0).then_some(limit_ms),
        },
        CpuTimeBudget {
            used_ms: helper_used_ms,
            limit_ms: (helper_limit_ms != 0).then_some(helper_limit_ms),
        },
    ))
}

/// Reads exact CPU balances for the whole goal and its delegated helpers, respectively.
pub fn cpu_budget_ns(goal: usize, scope: GoalBudgetScope) -> Option<(CpuTimeNanos, CpuTimeNanos)> {
    let (used_ns, limit_ns, helper_used_ns, helper_limit_ns) = ecall(
        SYS_GOAL_BUDGET,
        goal,
        CPU_TIME_USAGE,
        scope as usize,
        CPU_TIME_NANOSECONDS,
        0,
    );
    Some((
        CpuTimeNanos {
            used_ns: syscall_result(used_ns)?,
            limit_ns: (limit_ns != 0).then_some(limit_ns),
        },
        CpuTimeNanos {
            used_ns: helper_used_ns,
            limit_ns: (helper_limit_ns != 0).then_some(helper_limit_ns),
        },
    ))
}

/// Counts writable stack and data pages of live goal members and the helper subset.
pub fn writable_pages(goal: usize, scope: GoalBudgetScope) -> Option<WritablePages> {
    read_writable_pages(goal, scope, 0)
}

/// Reads the configured helper ceiling in writable user pages.
pub fn helper_writable_page_limit(goal: usize, scope: GoalBudgetScope) -> Option<usize> {
    read_writable_pages(goal, scope, WRITABLE_HELPER_LIMIT)?.limit
}

fn read_writable_pages(
    goal: usize,
    scope: GoalBudgetScope,
    selector: usize,
) -> Option<WritablePages> {
    let (version, total, helpers, limit) = ecall(
        SYS_GOAL_BUDGET,
        goal,
        WRITABLE_PAGE_USAGE,
        scope as usize,
        selector,
        0,
    );
    WritablePages::from_registers(version, total, helpers, limit)
}

/// Reads RamFS balances for the whole goal and its delegated helpers, respectively.
pub fn read_budget(goal: usize, scope: GoalBudgetScope) -> Option<(ReadBudget, ReadBudget)> {
    let read = |allowance: ReadLimitScope| {
        let (flags, limit, spent, _) = ecall(
            SYS_GOAL_BUDGET,
            goal,
            READ_BYTES_BUDGET,
            scope as usize,
            allowance as usize,
            0,
        );
        ReadBudget::from_registers(flags, limit, spent)
    };
    Some((read(ReadLimitScope::Goal)?, read(ReadLimitScope::Helper)?))
}

/// Reads the limit and current count of replacement and creation bytes staged by a goal.
pub fn replacement_budget(goal: usize, scope: GoalBudgetScope) -> Option<ReplacementBudget> {
    let (flags, limit, staged, _) = ecall(
        SYS_GOAL_BUDGET,
        goal,
        REPLACEMENT_BYTES_BUDGET,
        scope as usize,
        0,
        0,
    );
    ReplacementBudget::from_registers(flags, limit, staged)
}

pub struct AuditSnapshot<Record = DelegationRecord> {
    pub entries: [Option<Record>; AUDIT_CAPACITY],
    pub overwritten: usize,
}

/// Reads the retained decisions in launch-attempt order without consuming them.
pub fn audit(goal: usize) -> Option<AuditSnapshot> {
    let (records, _) = snapshot(SYS_GOAL_AUDIT, goal, 0, |record| {
        DelegationRecordWithTool::decode(record).map(|record| record.delegation.decision)
    })?;
    Some(records)
}

/// Reads the same retained decisions together with the caller authenticated at delegation.
pub fn audit_with_caller(goal: usize) -> Option<AuditSnapshot<DelegationRecordWithCaller>> {
    let (records, _) = snapshot(SYS_GOAL_AUDIT, goal, 0, |record| {
        DelegationRecordWithTool::decode(record).map(|record| record.delegation)
    })?;
    Some(records)
}

/// Reads the delegation history into the caller's buffer for decoding in place.
/// Accepts the boot shell's open or most recently closed goal handle.
pub fn audit_with_tool(
    goal: usize,
    records: &mut [EncodedRecordWithTool; AUDIT_CAPACITY],
) -> Option<(&[EncodedRecordWithTool], usize)> {
    let (rows, overwritten, _) = audit_rows(SYS_GOAL_AUDIT, goal, 0, records)?;
    Some((rows, overwritten))
}

/// Reads the goal's retained egress denials in attempt order.
pub fn egress_audit_rows(
    goal: usize,
    records: &mut [EncodedEgressRecord; AUDIT_CAPACITY],
) -> Option<(&[EncodedEgressRecord], usize)> {
    let (rows, overwritten, _) = egress_audit_rows_with_total(goal, None, records)?;
    Some((rows, overwritten))
}

/// Reads retained egress rows with the total denials for one operation or for all operations.
pub fn egress_audit_rows_with_total(
    goal: usize,
    operation: Option<EgressOperation>,
    records: &mut [EncodedEgressRecord; AUDIT_CAPACITY],
) -> Option<(&[EncodedEgressRecord], usize, usize)> {
    let (rows, overwritten, total, _) = audit_rows_with_selector(
        SYS_GOAL_AUDIT,
        goal,
        GOAL_AUDIT_EGRESS,
        operation.map_or(0, |operation| operation as usize),
        records,
    )?;
    Some((rows, overwritten, total))
}

/// Reads applied reflex actions in execution order.
pub fn reflex_audit_rows(
    goal: usize,
    records: &mut [EncodedReflexRecord; AUDIT_CAPACITY],
) -> Option<(&[EncodedReflexRecord], usize)> {
    let (rows, overwritten, _) = audit_rows(SYS_GOAL_AUDIT, goal, GOAL_AUDIT_REFLEXES, records)?;
    Some((rows, overwritten))
}

/// Reads shell-issued file grant decisions from the open or last closed goal.
pub fn file_grant_audit_rows(
    goal: usize,
    records: &mut [EncodedFileGrantDecision; AUDIT_CAPACITY],
) -> Option<(&[EncodedFileGrantDecision], usize)> {
    let (rows, overwritten, _) = audit_rows(SYS_GOAL_AUDIT, goal, GOAL_AUDIT_FILE_GRANTS, records)?;
    Some((rows, overwritten))
}

/// Reads terminal HTTPS exchange outcomes from the open or last closed goal.
pub fn https_audit_rows(
    goal: usize,
    records: &mut [EncodedHttpsAuditRecord; AUDIT_CAPACITY],
) -> Option<(&[EncodedHttpsAuditRecord], usize)> {
    let (rows, overwritten, _) = audit_rows(SYS_GOAL_AUDIT, goal, GOAL_AUDIT_HTTPS, records)?;
    Some((rows, overwritten))
}

/// Reads terminal HTTPS exchange outcomes and their Ethernet byte counts.
pub fn https_audit_with_traffic(
    goal: usize,
    records: &mut [EncodedHttpsAuditWithTraffic; AUDIT_CAPACITY],
) -> Option<(&[EncodedHttpsAuditWithTraffic], usize)> {
    let (rows, overwritten, _, _) = audit_rows_with_selector(
        SYS_GOAL_AUDIT,
        goal,
        GOAL_AUDIT_HTTPS,
        HTTPS_AUDIT_WITH_TRAFFIC,
        records,
    )?;
    Some((rows, overwritten))
}

/// Reads terminal HTTPS exchange outcomes, Ethernet byte counts and elapsed time.
pub fn https_audit_with_timing(
    goal: usize,
    records: &mut [EncodedHttpsAuditWithTiming; AUDIT_CAPACITY],
) -> Option<(&[EncodedHttpsAuditWithTiming], usize)> {
    let (rows, overwritten, _, _) = audit_rows_with_selector(
        SYS_GOAL_AUDIT,
        goal,
        GOAL_AUDIT_HTTPS,
        HTTPS_AUDIT_WITH_TIMING,
        records,
    )?;
    Some((rows, overwritten))
}

/// Reads terminal HTTPS exchange metadata and verified result fingerprints.
pub fn https_audit_with_result(
    goal: usize,
    records: &mut [EncodedHttpsAuditWithResult; AUDIT_CAPACITY],
) -> Option<(&[EncodedHttpsAuditWithResult], usize)> {
    let (rows, overwritten, _, _) = audit_rows_with_selector(
        SYS_GOAL_AUDIT,
        goal,
        GOAL_AUDIT_HTTPS,
        HTTPS_AUDIT_WITH_RESULT,
        records,
    )?;
    Some((rows, overwritten))
}

/// Reads fingerprints and whether the originating agent collected the terminal result.
pub fn https_audit_with_collection(
    goal: usize,
    records: &mut [EncodedHttpsAuditWithCollection; AUDIT_CAPACITY],
) -> Option<(&[EncodedHttpsAuditWithCollection], usize)> {
    let (rows, overwritten, _, _) = audit_rows_with_selector(
        SYS_GOAL_AUDIT,
        goal,
        GOAL_AUDIT_HTTPS,
        HTTPS_AUDIT_WITH_COLLECTION,
        records,
    )?;
    Some((rows, overwritten))
}

/// Reads local HTTPS admission denials from the open or last closed goal.
pub fn https_denial_rows(
    goal: usize,
    records: &mut [clv_abi::net::EncodedHttpsDenial; AUDIT_CAPACITY],
) -> Option<(&[clv_abi::net::EncodedHttpsDenial], usize)> {
    let (rows, overwritten, _) = https_denial_rows_with_total(goal, None, records)?;
    Some((rows, overwritten))
}

/// Reads the retained rows and the exact denial count for the selected operation.
pub fn https_denial_rows_with_total(
    goal: usize,
    operation: Option<HttpsRequest>,
    records: &mut [clv_abi::net::EncodedHttpsDenial; AUDIT_CAPACITY],
) -> Option<(&[clv_abi::net::EncodedHttpsDenial], usize, usize)> {
    let selector = operation.map_or(0, |operation| operation as usize + 1);
    let (rows, overwritten, total, _) = audit_rows_with_selector(
        SYS_GOAL_AUDIT,
        goal,
        GOAL_AUDIT_HTTPS_DENIALS,
        selector,
        records,
    )?;
    Some((rows, overwritten, total))
}

/// Reads admitted Wasm launches from the open or last closed goal.
pub fn wasm_audit_rows(
    goal: usize,
    records: &mut [clv_abi::wasm::EncodedLaunchAudit; AUDIT_CAPACITY],
) -> Option<(&[clv_abi::wasm::EncodedLaunchAudit], usize)> {
    let (rows, overwritten, _, _) = audit_rows_with_selector(
        SYS_GOAL_AUDIT,
        goal,
        clv_abi::wasm::GOAL_AUDIT_WASM,
        0,
        records,
    )?;
    Some((rows, overwritten))
}

/// Reads admitted Wasm launches with their WASI stdin binding.
pub fn wasm_audit_with_stdin(
    goal: usize,
    records: &mut [clv_abi::wasm::EncodedLaunchAuditWithStdin; AUDIT_CAPACITY],
) -> Option<(&[clv_abi::wasm::EncodedLaunchAuditWithStdin], usize)> {
    let (rows, overwritten, _, _) = audit_rows_with_selector(
        SYS_GOAL_AUDIT,
        goal,
        clv_abi::wasm::GOAL_AUDIT_WASM,
        clv_abi::wasm::WASM_AUDIT_WITH_STDIN,
        records,
    )?;
    Some((rows, overwritten))
}

pub fn wasm_audit_with_imports(
    goal: usize,
    records: &mut [clv_abi::wasm::EncodedLaunchAuditWithImports; AUDIT_CAPACITY],
) -> Option<(&[clv_abi::wasm::EncodedLaunchAuditWithImports], usize)> {
    let (rows, overwritten, _, _) = audit_rows_with_selector(
        SYS_GOAL_AUDIT,
        goal,
        clv_abi::wasm::GOAL_AUDIT_WASM,
        clv_abi::wasm::WASM_AUDIT_WITH_IMPORTS,
        records,
    )?;
    Some((rows, overwritten))
}

/// Reads the goal members' reply-budget decisions in send-attempt order.
pub fn reply_audit(goal: usize) -> Option<AuditSnapshot<ReplyRecord>> {
    Some(snapshot(SYS_GOAL_REPLY_AUDIT, goal, 0, ReplyRecord::decode)?.0)
}

pub fn reply_audit_rows(
    goal: usize,
    records: &mut [EncodedReplyRecord; AUDIT_CAPACITY],
) -> Option<(&[EncodedReplyRecord], usize)> {
    let (rows, overwritten, _) = reply_audit_rows_with_total(goal, records)?;
    Some((rows, overwritten))
}

/// Reads retained reply decisions and the goal's total denied charges.
pub fn reply_audit_rows_with_total(
    goal: usize,
    records: &mut [EncodedReplyRecord; AUDIT_CAPACITY],
) -> Option<(&[EncodedReplyRecord], usize, usize)> {
    audit_rows(SYS_GOAL_REPLY_AUDIT, goal, 0, records)
}

/// Reads shell and agent rename staging decisions for an open or most recently closed goal.
pub fn rename_audit_rows(
    goal: usize,
    records: &mut [EncodedRenameRecord; AUDIT_CAPACITY],
) -> Option<(&[EncodedRenameRecord], usize)> {
    let (rows, overwritten, _) = audit_rows(SYS_GOAL_RENAME_AUDIT, goal, 0, records)?;
    Some((rows, overwritten))
}

/// Reads shell and agent replacement staging decisions without any file contents.
pub fn replacement_audit_rows(
    goal: usize,
    records: &mut [EncodedReplacementRecord; AUDIT_CAPACITY],
) -> Option<(&[EncodedReplacementRecord], usize)> {
    let (rows, overwritten, _) = audit_rows(
        SYS_GOAL_RENAME_AUDIT,
        goal,
        GOAL_AUDIT_REPLACEMENTS,
        records,
    )?;
    Some((rows, overwritten))
}

/// Reads shell and agent deletion staging decisions for an open or most recently closed goal.
pub fn deletion_audit_rows(
    goal: usize,
    records: &mut [EncodedDeletionRecord; AUDIT_CAPACITY],
) -> Option<(&[EncodedDeletionRecord], usize)> {
    let (rows, overwritten, _) =
        audit_rows(SYS_GOAL_RENAME_AUDIT, goal, GOAL_AUDIT_DELETIONS, records)?;
    Some((rows, overwritten))
}

/// Reads rejected file staging calls in order for the open or most recently closed goal.
pub fn file_stage_denial_audit_rows(
    goal: usize,
    records: &mut [EncodedDenialEvent; AUDIT_CAPACITY],
) -> Option<(&[EncodedDenialEvent], usize)> {
    let (rows, overwritten, _) = audit_rows(
        SYS_GOAL_RENAME_AUDIT,
        goal,
        GOAL_AUDIT_FILE_STAGE_DENIALS,
        records,
    )?;
    Some((rows, overwritten))
}

/// Reads a commit or owner-initiated discard (oldest first) and returns the retained and overwritten counts.
/// Index zero also succeeds for an empty history, leaving the buffer untouched.
pub fn publication_audit_row(
    goal: usize,
    index: usize,
    record: &mut EncodedPublicationRecord,
) -> Option<(usize, usize)> {
    read_publication_counts(goal, index, PublicationAuditView::Explicit, record)
}

/// Includes a rename discarded by cancellation among the last four publication decisions.
pub fn publication_audit_row_with_cancellation(
    goal: usize,
    index: usize,
    record: &mut EncodedPublicationRecord,
) -> Option<(usize, usize)> {
    read_publication_counts(goal, index, PublicationAuditView::WithCancellation, record)
}

/// Reads a publication decision, including a rename discarded by file grant revocation.
pub fn publication_decision_row(
    goal: usize,
    index: usize,
    record: &mut EncodedPublicationRecord,
) -> Option<(usize, usize)> {
    read_publication_counts(goal, index, PublicationAuditView::Decisions, record)
}

/// Includes the terminal discard of a rename when a timed goal expires.
pub fn publication_decision_row_with_expiry(
    goal: usize,
    index: usize,
    record: &mut EncodedPublicationRecord,
) -> Option<(usize, usize)> {
    read_publication_counts(goal, index, PublicationAuditView::WithExpiry, record)
}

/// Reads an indexed publication decision and its reviewer for an open or most recently closed goal.
pub fn publication_decision_row_with_reviewer(
    goal: usize,
    index: usize,
    include_expiry: bool,
    record: &mut EncodedPublicationRecord,
) -> Option<(usize, usize, Option<PublicationReviewer>)> {
    let view = if include_expiry {
        PublicationAuditView::WithExpiry
    } else {
        PublicationAuditView::Decisions
    };
    read_publication_row(goal, index, view as usize, record)
}

/// Reads a publication decision, its original stager and its reviewer when present.
pub fn publication_decision_row_with_stager(
    goal: usize,
    index: usize,
    view: PublicationAuditView,
    record: &mut EncodedPublicationRecordWithStager,
) -> Option<(usize, usize, Option<PublicationReviewer>)> {
    read_publication_row(
        goal,
        index,
        view as usize | PUBLICATION_AUDIT_WITH_STAGER,
        record,
    )
}

/// Reads a publication decision together with its stager and the digest of the affected batch.
pub fn publication_decision_row_with_digest(
    goal: usize,
    index: usize,
    view: PublicationAuditView,
    record: &mut EncodedPublicationRecordWithDigest,
) -> Option<(usize, usize, Option<PublicationReviewer>)> {
    read_publication_row(
        goal,
        index,
        view as usize | PUBLICATION_AUDIT_WITH_DIGEST,
        record,
    )
}

fn read_publication_counts(
    goal: usize,
    index: usize,
    view: PublicationAuditView,
    record: &mut EncodedPublicationRecord,
) -> Option<(usize, usize)> {
    let (count, overwritten, _) = read_publication_row(goal, index, view as usize, record)?;
    Some((count, overwritten))
}

fn read_publication_row(
    goal: usize,
    index: usize,
    selector: usize,
    record: &mut [[u8; 8]],
) -> Option<(usize, usize, Option<PublicationReviewer>)> {
    let (count, overwritten, reviewer, audited_goal) = ecall(
        SYS_GOAL_PUBLICATION_DECISIONS_WITH_REVIEWER,
        goal,
        record.as_mut_ptr().expose_provenance(),
        size_of_val(record),
        index,
        selector,
    );
    (count <= AUDIT_CAPACITY && audited_goal == goal).then(|| {
        (
            count,
            overwritten,
            PublicationReviewer::from_register(reviewer),
        )
    })
}

/// Returns the retained RamFS budget decisions and the total bytes delivered over the goal's lifetime.
pub fn read_audit(goal: usize) -> Option<(AuditSnapshot<ReadRecord>, usize)> {
    snapshot(
        SYS_GOAL_READ_AUDIT,
        goal,
        ReadAuditView::Budget as usize,
        |record| ReadRecordWithLimit::decode(record).map(|entry| entry.read),
    )
}

/// Includes the scope of each read's effective allowance in the same snapshot.
pub fn read_audit_with_limit(goal: usize) -> Option<(AuditSnapshot<ReadRecordWithLimit>, usize)> {
    snapshot(
        SYS_GOAL_READ_AUDIT,
        goal,
        ReadAuditView::Budget as usize,
        ReadRecordWithLimit::decode,
    )
}

pub fn read_audit_rows_with_limit(
    goal: usize,
    records: &mut [EncodedReadRecordWithLimit; AUDIT_CAPACITY],
) -> Option<(&[EncodedReadRecordWithLimit], usize, usize)> {
    audit_rows(
        SYS_GOAL_READ_AUDIT,
        goal,
        ReadAuditView::Budget as usize,
        records,
    )
}

/// Includes directory-scope denials alongside byte-budget decisions in read-attempt order.
pub fn read_decision_rows(
    goal: usize,
    records: &mut [EncodedReadDecision; AUDIT_CAPACITY],
) -> Option<(&[EncodedReadDecision], usize, usize)> {
    audit_rows(
        SYS_GOAL_READ_AUDIT,
        goal,
        ReadAuditView::Decisions as usize,
        records,
    )
}

/// Reads retained decisions and the exact denial count for a read watch selector.
pub fn read_denial_rows_with_total(
    goal: usize,
    selector: GoalMonitorKind,
    records: &mut [EncodedReadDecision; AUDIT_CAPACITY],
) -> Option<(&[EncodedReadDecision], usize, usize)> {
    let view = match selector {
        GoalMonitorKind::ReadDenial => ReadAuditView::Decisions,
        kind if kind.is_read_budget_watch() => ReadAuditView::Budget,
        _ => return None,
    };
    let (rows, overwritten, _, denials) = audit_rows_with_selector(
        SYS_GOAL_READ_AUDIT,
        goal,
        view as usize,
        selector.register(),
        records,
    )?;
    Some((rows, overwritten, denials))
}

fn snapshot<Record: Copy, const WORDS: usize>(
    number: usize,
    goal: usize,
    view: usize,
    decode: impl Fn(&[[u8; 8]; WORDS]) -> Option<Record>,
) -> Option<(AuditSnapshot<Record>, usize)> {
    let mut records = [[[0; 8]; WORDS]; AUDIT_CAPACITY];
    let (rows, overwritten, total) = audit_rows(number, goal, view, &mut records)?;
    let mut entries = [None; AUDIT_CAPACITY];
    for (entry, record) in entries.iter_mut().zip(rows) {
        *entry = Some(decode(record)?);
    }
    Some((
        AuditSnapshot {
            entries,
            overwritten,
        },
        total,
    ))
}

fn audit_rows<Record>(
    number: usize,
    goal: usize,
    view: usize,
    records: &mut [Record; AUDIT_CAPACITY],
) -> Option<(&[Record], usize, usize)> {
    let (rows, overwritten, total, _) = audit_rows_with_selector(number, goal, view, 0, records)?;
    Some((rows, overwritten, total))
}

fn audit_rows_with_selector<Record>(
    number: usize,
    goal: usize,
    view: usize,
    selector: usize,
    records: &mut [Record; AUDIT_CAPACITY],
) -> Option<(&[Record], usize, usize, usize)> {
    let (count, overwritten, value, extra) = ecall(
        number,
        goal,
        records.as_mut_ptr().expose_provenance(),
        core::mem::size_of_val(records),
        view,
        selector,
    );
    Some((records.get(..count)?, overwritten, value, extra))
}

/// Starts one ordinary child and returns its launch handle.
pub fn run(goal: usize, program: usize) -> Option<usize> {
    syscall_result(syscall(SYS_GOAL_RUN, goal, program, 0))
}

pub fn run_with_reply_budget(goal: usize, program: usize, bytes: usize) -> Option<usize> {
    syscall_result(syscall(
        SYS_GOAL_RUN_WITH_REPLY_BUDGET,
        goal,
        program,
        bytes,
    ))
}

pub fn status(goal: usize) -> Option<GoalStatus> {
    status_with_deadline(goal).map(|(status, _)| status)
}

/// Starts a shell-owned child with a one-use observation grant for this open goal.
pub fn launch_observer(goal: usize, program: Program) -> Option<usize> {
    syscall_result(syscall(SYS_GOAL_LAUNCH_OBSERVER, goal, program as usize, 0))
}

/// Starts an isolated echo monitor for one terminal snapshot of this goal.
pub fn launch_finish_monitor(goal: usize) -> Option<usize> {
    launch_goal_monitor(
        goal,
        GoalMonitorKind::Finish,
        0,
        DenialAction::Notify,
        false,
    )
}

/// Starts a replacement finish monitor while the original terminal goal remains eligible.
pub fn restart_finish_monitor(goal: usize) -> Option<usize> {
    syscall_result(syscall(SYS_GOAL_MONITOR, goal, 0, RESTART_FINISH_MONITOR))
}

/// Starts an isolated echo monitor for the disposition of a rename transaction.
pub fn launch_publication_monitor(goal: usize) -> Option<usize> {
    launch_goal_monitor(
        goal,
        GoalMonitorKind::Publication,
        0,
        DenialAction::Notify,
        false,
    )
}

/// Arms the monitor for out-of-scope reads by goal members.
pub fn launch_read_denial_watch(goal: usize) -> Option<usize> {
    launch_read_denial_watch_after(goal, 0)
}

pub fn launch_read_denial_watch_after(goal: usize, threshold: usize) -> Option<usize> {
    launch_goal_monitor(
        goal,
        GoalMonitorKind::ReadDenial,
        threshold,
        DenialAction::Notify,
        false,
    )
}

/// Arms the monitor for goal or helper read-budget denials.
pub fn launch_read_budget_denial_watch_after(goal: usize, threshold: usize) -> Option<usize> {
    launch_read_budget_denial_watch_with_action(goal, threshold, DenialAction::Notify)
}

/// Arms a budget watch with the selected one-shot action.
pub fn launch_read_budget_denial_watch_with_action(
    goal: usize,
    threshold: usize,
    action: DenialAction,
) -> Option<usize> {
    launch_goal_monitor(
        goal,
        GoalMonitorKind::ReadBudgetDenial,
        threshold,
        action,
        false,
    )
}

/// Arms a goal monitor. Denial watches can allow one replacement after a fault.
pub fn launch_goal_monitor(
    goal: usize,
    kind: GoalMonitorKind,
    threshold: usize,
    action: DenialAction,
    restart_once: bool,
) -> Option<usize> {
    launch_goal_monitor_with_options(
        goal,
        kind,
        threshold,
        action,
        GoalMonitorOptions {
            restart_once,
            timeout_ms: None,
        },
    )
}

/// Arms a monitor with optional restart and timeout for a denial watch.
pub fn launch_goal_monitor_with_options(
    goal: usize,
    kind: GoalMonitorKind,
    threshold: usize,
    action: DenialAction,
    options: GoalMonitorOptions,
) -> Option<usize> {
    syscall_result(
        ecall6(
            SYS_GOAL_MONITOR,
            goal,
            kind.register(),
            0,
            threshold,
            action as usize,
            options.register()?,
        )
        .0,
    )
}

/// Replaces a faulted denial watch after the owner consumes its status.
pub fn restart_denial_watch(handle: usize) -> Option<usize> {
    syscall_result(syscall(SYS_GOAL_MONITOR, handle, 0, RESTART_DENIAL_WATCH))
}

pub fn disarm_denial_watch(handle: usize) -> bool {
    syscall(SYS_GOAL_MONITOR, handle, 0, DISARM_DENIAL_WATCH) == 0
}

/// Counts actual monitor wakeups and delivered snapshots for this owner's watch.
pub fn denial_watch_metrics(handle: usize) -> Option<DenialWatchMetrics> {
    let (wakeups, samples, _, _) = ecall(SYS_GOAL_MONITOR, handle, 0, DENIAL_WATCH_METRICS, 0, 0);
    DenialWatchMetrics::from_registers(wakeups, samples)
}

/// Inspects the owner's denial watch by its monitor launch handle.
pub fn denial_watch_status(handle: usize) -> Option<DenialWatchStatus> {
    let (goal, denials, rule, phase) =
        ecall(SYS_GOAL_MONITOR, handle, 0, DENIAL_WATCH_STATUS, 0, 0);
    DenialWatchStatus::from_registers(syscall_result(goal)?, denials, rule, phase)
}

/// Ends the watch after collecting both the alert and the monitor exit status.
pub fn take_denial_suppressed(handle: usize) -> Option<usize> {
    syscall_result(syscall(
        SYS_GOAL_MONITOR,
        handle,
        0,
        TAKE_DENIAL_WATCH_SUPPRESSED,
    ))
}

/// Ends the watch and retrieves any preview captured when the alert was sent.
pub fn take_denial_outcome(handle: usize) -> Option<DenialOutcome> {
    let (suppressed, descriptors, rename, _) = ecall(
        SYS_GOAL_MONITOR,
        handle,
        0,
        TAKE_DENIAL_WATCH_SUPPRESSED,
        0,
        0,
    );
    Some(DenialOutcome {
        suppressed: syscall_result(suppressed)?,
        would_revoke_descriptors: descriptors,
        would_discard_rename: match rename {
            0 => false,
            1 => true,
            _ => return None,
        },
    })
}

/// Waits for the authenticated count when the monitor reaches its threshold.
pub fn wait_denial_snapshot() -> Option<DenialSnapshot> {
    let mut bytes = [0; size_of::<EncodedDenialSnapshot>()];
    let length = syscall(
        SYS_GOAL_MONITOR,
        bytes.as_mut_ptr().expose_provenance(),
        bytes.len(),
        WAIT_DENIAL_WATCH_UPDATE,
    );
    DenialSnapshot::decode(bytes.get(..length)?)
}

pub use {
    DenialAction as ReadDenialAction, DenialOutcome as ReadDenialOutcome,
    DenialWatchPhase as ReadDenialWatchPhase, DenialWatchStatus as ReadDenialWatchStatus,
    denial_watch_status as read_denial_watch_status,
    disarm_denial_watch as disarm_read_denial_watch,
    restart_denial_watch as restart_read_denial_watch,
    take_denial_outcome as take_read_denial_outcome,
    take_denial_suppressed as take_read_denial_suppressed,
    wait_denial_snapshot as wait_read_denial_snapshot,
};

/// Takes one snapshot and queues the same kernel-generated record for the parent.
pub fn observe() -> Option<GoalObservation> {
    let mut bytes = [0; size_of::<EncodedGoalObservation>()];
    GoalObservation::decode(observe_record(&mut bytes)?)
}

/// Collects the publication snapshot and queues the same record for the parent.
pub fn observe_publication() -> Option<PublicationObservation> {
    let mut bytes = [0; size_of::<EncodedPublicationObservation>()];
    PublicationObservation::decode(observe_record(&mut bytes)?)
}

fn observe_record(bytes: &mut [u8]) -> Option<&[u8]> {
    let count = syscall(
        SYS_GOAL_OBSERVE,
        bytes.as_mut_ptr().expose_provenance(),
        bytes.len(),
        0,
    );
    bytes.get(..count)
}

/// Reads member completion and the independent goal deadline in a single syscall.
pub fn status_with_deadline(goal: usize) -> Option<(GoalStatus, GoalDeadline)> {
    let (state, child, value, deadline) = ecall(SYS_GOAL_STATUS, goal, 0, 0, 0, 0);
    Some((
        GoalStatus::from_registers(state, child, value)?,
        GoalDeadline::from_register(deadline),
    ))
}

/// Reads the owner-selected external egress policy from the open goal.
pub fn guest_only(goal: usize) -> Option<bool> {
    match syscall(SYS_GOAL_STATUS, goal, GOAL_STATUS_GUEST_ONLY, 0) {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

/// Reads the egress policy chosen when the goal was created.
pub fn egress_policy(goal: usize) -> Option<EgressPolicy> {
    EgressPolicy::from_raw(syscall(SYS_GOAL_STATUS, goal, GOAL_STATUS_EGRESS, 0))
}

/// Reads the selected peer and the unused HTTPS grants for an open goal.
pub fn https_status(goal: usize) -> Option<(HttpsPeer, u8)> {
    let (peer, grants, _) = https_status_with_timeout(goal)?;
    Some((peer, grants))
}

/// Includes the peer's configured exchange timeout in milliseconds.
pub fn https_status_with_timeout(goal: usize) -> Option<(HttpsPeer, u8, usize)> {
    let (peer, grants, timeout_ms, _) = ecall(SYS_GOAL_STATUS, goal, GOAL_STATUS_HTTPS, 0, 0, 0);
    let peer = HttpsPeer::from_selector(peer as u64)?;
    let grants = (grants < 1 << HttpsRequest::ALL.len()).then_some(grants as u8)?;
    Some((peer, grants, timeout_ms))
}

/// Reads the selected peer's build-configured TLS policy fingerprint.
pub fn https_fingerprint(goal: usize) -> Option<[u8; SHA256_BYTES]> {
    let mut digest = [0; SHA256_BYTES];
    let (length, _, _, _) = ecall(
        SYS_GOAL_STATUS,
        goal,
        GOAL_STATUS_HTTPS_FINGERPRINT,
        digest.as_mut_ptr().expose_provenance(),
        digest.len(),
        0,
    );
    (length == digest.len()).then_some(digest)
}

pub fn durable_rename_status() -> Option<RenameJournalStatus> {
    let (format, writable, generation, checksum) =
        ecall(SYS_GOAL_STATUS, 0, GOAL_STATUS_DURABLE, 0, 0, 0);
    RenameJournalStatus::from_registers(format, writable, generation, checksum)
}

/// Reads the write condition and recovery warning of the attached RamFS journal.
pub fn durable_rename_health() -> Option<clv_abi::goal::JournalHealth> {
    let (writes, invalid_slot, generation, checksum) = ecall(
        SYS_GOAL_STATUS,
        0,
        clv_abi::goal::GOAL_STATUS_DURABLE_HEALTH,
        0,
        0,
        0,
    );
    clv_abi::goal::JournalHealth::from_registers(writes, invalid_slot, generation, checksum)
}

/// Reads the last unconfirmed RamFS journal append and its failure cause.
pub fn durable_rename_failure() -> Option<clv_abi::goal::JournalFailure> {
    let (cause, generation, checksum, _) = ecall(
        SYS_GOAL_STATUS,
        0,
        clv_abi::goal::GOAL_STATUS_DURABLE_FAILURE,
        0,
        0,
        0,
    );
    clv_abi::goal::JournalFailure::from_registers(cause, generation, checksum)
}

/// Reads the latest confirmed journal receipt and the digest stored with it.
pub fn durable_batch_digest() -> Option<(CommitReceipt, [u8; SHA256_BYTES])> {
    durable_batch_with_revision().map(|(receipt, digest, _)| (receipt, digest))
}

/// Reads the confirmed receipt, digest and optional committed RamFS revision.
pub fn durable_batch_with_revision() -> Option<(CommitReceipt, [u8; SHA256_BYTES], Option<u64>)> {
    let mut digest = [0; SHA256_BYTES];
    let (length, generation, checksum, revision) = ecall(
        SYS_GOAL_STATUS,
        0,
        GOAL_STATUS_DURABLE_DIGEST,
        digest.as_mut_ptr().expose_provenance(),
        digest.len(),
        0,
    );
    if length != digest.len() {
        return None;
    }
    let receipt = CommitReceipt {
        generation: core::num::NonZeroU64::new(generation as u64)?,
        checksum: checksum.try_into().ok()?,
    };
    Some((receipt, digest, (revision != 0).then_some(revision as u64)))
}

pub fn close(goal: usize) -> Option<CloseResult> {
    match syscall(SYS_GOAL_CLOSE, goal, 0, 0) {
        n if n == CloseResult::Closed as usize => Some(CloseResult::Closed),
        n if n == CloseResult::Busy as usize => Some(CloseResult::Busy),
        _ => None,
    }
}

/// Cancels a ready goal or stops all its live children before returning.
pub fn cancel(goal: usize) -> Option<CancelResult> {
    cancel_with_outcome(goal).map(|outcome| outcome.execution)
}

/// Reports the execution status and whether this cancellation removed a staged rename.
pub fn cancel_with_outcome(goal: usize) -> Option<CancelOutcome> {
    try_cancel_with_outcome(goal).ok()
}

/// Cancels the goal and reports journal errors for a live checkpoint.
pub fn try_cancel_with_outcome(goal: usize) -> Result<CancelOutcome, CheckpointCancelError> {
    let (execution, rename_discarded, reason, flags) = ecall(SYS_GOAL_CANCEL, goal, 0, 0, 0, 0);
    CancelOutcome::from_registers(execution, rename_discarded)
        .map(|mut outcome| {
            if outcome.rename_discarded {
                outcome.replacement_discarded = flags & DISCARDED_REPLACEMENT != 0;
                outcome.creation_discarded = flags & DISCARDED_CREATION != 0;
                outcome.deletion_discarded = flags & DISCARDED_DELETION != 0;
            }
            outcome
        })
        .ok_or_else(|| CheckpointCancelError::from_raw(reason))
}

/// Cancels the paused local or pending host checkpoint recovered on this boot.
pub fn cancel_recovered_checkpoint() -> Result<(), CheckpointCancelError> {
    let (result, _, reason, _) = ecall(SYS_GOAL_CANCEL, 0, GOAL_CANCEL_CHECKPOINT, 0, 0, 0);
    if result == CancelResult::Cancelled as usize {
        Ok(())
    } else {
        Err(CheckpointCancelError::from_raw(reason))
    }
}
