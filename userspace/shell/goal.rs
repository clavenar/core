mod audit;
mod options;

use super::color;
use super::command::{GoalFlag, Subcommand};
use clv::goal::{
    self, CancelResult, CheckpointCancelError, CloseResult, CommitResult, DenialAction,
    DenialWatchPhase, DenialWatchStatus, DiscardResult, FileChange, FileRecipient, GoalBudgetScope,
    GoalCancelReason, GoalDeadline, GoalMonitorKind, GoalObservation, GoalStatus, PublicationError,
    ReadBudget, RenameJournalFormat, RenameReviewReceipt, ReplyBudget, ReviewToken,
    TimedRenameReview,
};
use clv::{ReceiveError, agent, print};
use clv_abi::agent::{NO_DEFINITION, SHA256_BYTES};
use clv_abi::audit::{
    AUDIT_CAPACITY, DenialAlert, DenialDetail, DenialEvent, DenialReason, EgressOperation,
    EgressRecord, PublicationObservation, ReadDecision, ReplyRecord,
};
use clv_abi::budget::{MODEL_TOKEN_RESERVATION, ModelTokenBudget};
use clv_abi::goal::{
    DISCARDED_CREATION, DISCARDED_DELETION, DISCARDED_REPLACEMENT, FILE_REPLACEMENT_MAX_BYTES,
    FileChangeCounts,
};
use clv_abi::net::HttpsRequest;
use clv_abi::{CompletionKind, OPEN_READ, Program};
pub(super) use options::{GoalCommand, GoalOptions};

use super::{
    ConsoleLine, HEX_DIGITS,
    children::{Children, ReviewFailure},
    files::OpenHandle,
    help::{self, Entry},
    hex, number, print_handle, print_line, split_literal, split_word,
};

pub(super) struct CurrentGoal {
    pub(super) handle: usize,
    agent: Option<usize>,
    review: Option<ReviewToken>,
    reviewed_changes: FileChangeCounts,
    required_reviewer: Option<Program>,
    has_read_scope: bool,
}

#[derive(Clone, Copy)]
pub(super) struct ReplayTarget {
    handle: usize,
    has_read_scope: bool,
}

impl CurrentGoal {
    pub(super) fn replay_target(&self) -> ReplayTarget {
        ReplayTarget {
            handle: self.handle,
            has_read_scope: self.has_read_scope,
        }
    }
}

fn with_current(current: &mut Option<CurrentGoal>, action: impl FnOnce(&mut CurrentGoal)) {
    match current {
        Some(goal) => action(goal),
        None => print(b"no current goal\r\n"),
    }
}

pub(super) fn command(
    arguments: &[u8],
    current: &mut Option<CurrentGoal>,
    children: &mut Children,
) {
    let handle = current.as_ref().map(|goal| goal.handle);
    let (name, args) = split_word(arguments);
    match (Subcommand::parse(name), args) {
        (Subcommand::Create, arguments) => create(arguments, current),
        (Subcommand::McpToken, b"") => Entry::McpToken.usage(),
        (Subcommand::McpToken, token) => with_current(current, |goal| {
            print(if clv::net::set_mcp_token(goal.handle, token) {
                b"MCP token set\r\n"
            } else {
                b"cannot set MCP token\r\n"
            });
        }),
        (Subcommand::GrantFile, arguments) => grant_file(handle, arguments),
        (Subcommand::GrantCreate, arguments) => {
            with_current(current, |goal| grant_creation(goal.handle, arguments))
        }
        (Subcommand::StageRename, arguments) => stage_rename(handle, arguments),
        (Subcommand::StageWrite, arguments) => {
            with_current(current, |goal| stage_contents(goal, arguments, false))
        }
        (Subcommand::StageCreate, arguments) => {
            with_current(current, |goal| stage_contents(goal, arguments, true))
        }
        (Subcommand::StageDelete, arguments) => {
            with_current(current, |goal| stage_delete(goal, arguments))
        }
        (Subcommand::Diff, b"--digest") => {
            with_current(current, |goal| show_diff_digest(goal.handle))
        }
        (Subcommand::Diff, arguments) => {
            let reviewer = match split_word(arguments) {
                (b"", b"") => None,
                (b"--via", name) => match options::reviewer_program(name) {
                    Some(program) => Some((children, program)),
                    None => return Entry::GoalDiff.usage(),
                },
                _ => return Entry::GoalDiff.usage(),
            };
            with_current(current, |goal| show_diff(goal, reviewer));
        }
        (Subcommand::Commit, b"") => with_current(current, |goal| commit(goal, None)),
        (Subcommand::Commit, arguments) => {
            let (b"--digest", digest) = split_word(arguments) else {
                return Entry::GoalActions.usage();
            };
            let Some(digest) = parse_digest(digest) else {
                return print(b"expected a 64-digit SHA-256 digest\r\n");
            };
            with_current(current, |goal| commit(goal, Some(&digest)));
        }
        (Subcommand::Discard, b"") => with_current(current, discard),
        (Subcommand::RevokeFile, b"") => with_current(current, revoke_file),
        (Subcommand::Cancel, b"") => with_current(current, cancel),
        (Subcommand::Cancel, b"--checkpoint") => cancel_recovered_checkpoint(),
        (Subcommand::Run, arguments) => children.run_in_goal(handle, arguments),
        (Subcommand::Observe, arguments) => children.observe_goal(current.as_ref(), arguments),
        (Subcommand::Audit, arguments) => audit::show(
            handle,
            children.last_closed_goal().map(|goal| goal.handle),
            arguments,
        ),
        (Subcommand::Budget, b"") => show_budget(handle, GoalBudgetScope::Open),
        (Subcommand::Budget, b"--cpu-ns") => show_cpu_ns(handle, GoalBudgetScope::Open),
        (Subcommand::Budget, b"--last-closed --cpu-ns" | b"--cpu-ns --last-closed") => show_cpu_ns(
            children.last_closed_goal().map(|goal| goal.handle),
            GoalBudgetScope::LastClosed,
        ),
        (Subcommand::Budget, b"--last-closed") => show_budget(
            children.last_closed_goal().map(|goal| goal.handle),
            GoalBudgetScope::LastClosed,
        ),
        (Subcommand::Status, b"") => with_current(current, |goal| show_status(goal.handle)),
        (Subcommand::Status, b"--https") => {
            with_current(current, |goal| show_https_status(goal.handle))
        }
        (Subcommand::Status, b"--durable") => show_durable_status(),
        (Subcommand::Close, b"") => match handle.and_then(goal::close) {
            Some(CloseResult::Closed) => {
                if let Some(goal) = current.take() {
                    children.remember_closed_goal(&goal);
                }
                print(b"goal closed\r\n");
            }
            Some(CloseResult::Busy) => print(b"goal busy\r\n"),
            None => print(b"no current goal\r\n"),
        },
        _ => {
            print(b"usage: goal <subcommand>\r\n");
            help::goals();
        }
    }
}

pub(super) fn has_mcp_token(line: &[u8]) -> bool {
    let (command, rest) = split_word(line.trim_ascii_start());
    let (name, token) = split_word(rest);
    command == b"goal"
        && matches!(Subcommand::parse(name), Subcommand::McpToken)
        && !token.is_empty()
}

enum FileTarget<'a> {
    Recipient(Option<FileRecipient>),
    Directory,
    WithArgument(Program, &'a [u8]),
    StageRename(Option<&'a [u8]>),
    StageReplacement(&'a [u8]),
    StageDeletion,
    ProposeReplacement(usize),
    RenameAndDelegate(Program, goal::RenameDelegation<'a>),
}

fn grant_bytes<'a>(literal: &'a [u8], options: &[u8], buffer: &'a mut [u8]) -> Option<&'a [u8]> {
    match (options, literal) {
        (b"", _) => Some(literal),
        (b"--hex", b"") => Some(b""),
        (b"--hex", _) => super::decode_hex(literal, buffer),
        _ => None,
    }
}

fn grant_options<'a>(
    arguments: &'a [u8],
    buffer: &'a mut [u8],
) -> Option<(FileTarget<'a>, &'a [u8])> {
    let (word, rest) = split_word(arguments);
    let (target, path) = match GoalFlag::parse(word) {
        GoalFlag::Directory => {
            let (path, b"") = split_literal(rest)? else {
                return None;
            };
            (FileTarget::Directory, path)
        }
        GoalFlag::StageRename => {
            let (option, after_option) = split_word(rest);
            let (destination, rest) = if matches!(GoalFlag::parse(option), GoalFlag::Destination) {
                let (destination, rest) = split_literal(after_option)?;
                (Some(destination), rest)
            } else {
                (None, rest)
            };
            let (option, after_option) = split_word(rest);
            let (target, path) = if let Some(destination) = destination
                && matches!(GoalFlag::parse(option), GoalFlag::DelegateTo)
            {
                let (helper, rest) = split_word(after_option);
                let program = Program::named(helper)?;
                let (option, rest) = split_word(rest);
                if !matches!(GoalFlag::parse(option), GoalFlag::Argument) {
                    return None;
                }
                let (argument, path) = split_literal(rest)?;
                let delegation = goal::RenameDelegation {
                    destination,
                    argument,
                };
                (FileTarget::RenameAndDelegate(program, delegation), path)
            } else {
                (FileTarget::StageRename(destination), rest)
            };
            let (path, b"") = split_literal(path)? else {
                return None;
            };
            (target, path)
        }
        GoalFlag::StageWrite => {
            let (literal, rest) = split_literal(rest)?;
            let (path, options) = split_literal(rest)?;
            let contents = grant_bytes(literal, options, buffer)?;
            (FileTarget::StageReplacement(contents), path)
        }
        GoalFlag::StageDelete => {
            let (path, b"") = split_literal(rest)? else {
                return None;
            };
            (FileTarget::StageDeletion, path)
        }
        GoalFlag::StageWriteLimit => {
            let (limit, rest) = split_word(rest);
            let (path, b"") = split_literal(rest)? else {
                return None;
            };
            (FileTarget::ProposeReplacement(number(limit)?), path)
        }
        GoalFlag::Delegable => (FileTarget::Recipient(Some(FileRecipient::Any)), rest),
        GoalFlag::DelegateTo => {
            let (name, path) = split_word(rest);
            let program = Program::named(name)?;
            let (option, rest) = split_word(path);
            if matches!(GoalFlag::parse(option), GoalFlag::Argument) {
                let (argument, path) = split_literal(rest)?;
                (FileTarget::WithArgument(program, argument), path)
            } else {
                (
                    FileTarget::Recipient(Some(FileRecipient::Program(program))),
                    path,
                )
            }
        }
        _ => (FileTarget::Recipient(None), arguments),
    };
    (!path.is_empty() && !matches!(GoalFlag::parse(split_word(path).0), GoalFlag::Argument))
        .then_some((target, path))
}

fn grant_file(goal: Option<usize>, arguments: &[u8]) {
    let granted = if let (b"--read-pair", paths) = split_word(arguments) {
        grant_read_pair(goal, paths)
    } else {
        grant_one_file(goal, arguments)
    };
    if let Some(granted) = granted {
        print(if granted {
            b"file granted\r\n"
        } else {
            b"cannot grant file\r\n"
        });
    }
}

fn grant_read_pair(goal: Option<usize>, paths: &[u8]) -> Option<bool> {
    if let Some((first, rest)) = split_literal(paths)
        && let Some((second, b"")) = split_literal(rest)
        && !first.is_empty()
        && !second.is_empty()
    {
        return with_goal_file(goal, first, |goal, first| {
            with_goal_file(Some(goal), second, |goal, second| {
                goal::grant_read_pair(goal, first, second)
            })
        })
        .flatten();
    }
    Entry::GrantFile.usage();
    None
}

fn grant_one_file(goal: Option<usize>, arguments: &[u8]) -> Option<bool> {
    let mut buffer = [0; FILE_REPLACEMENT_MAX_BYTES];
    let Some((target, path)) = grant_options(arguments, &mut buffer) else {
        Entry::GrantFile.usage();
        return None;
    };
    with_goal_file(goal, path, |goal, fd| match target {
        FileTarget::Recipient(recipient) => goal::grant_file_with_recipient(goal, fd, recipient),
        FileTarget::Directory => goal::grant_directory(goal, fd),
        FileTarget::StageRename(None) => goal::grant_file_for_rename(goal, fd),
        FileTarget::StageRename(Some(destination)) => {
            goal::grant_file_for_rename_to(goal, fd, destination)
        }
        FileTarget::StageReplacement(contents) => {
            goal::grant_file_for_replacement(goal, fd, contents)
        }
        FileTarget::StageDeletion => goal::grant_file_for_deletion(goal, fd),
        FileTarget::ProposeReplacement(maximum) => {
            goal::grant_file_for_limited_replacement(goal, fd, maximum)
        }
        FileTarget::RenameAndDelegate(program, request) => {
            goal::grant_file_for_rename_and_delegate(goal, fd, program, request)
        }
        FileTarget::WithArgument(program, literal) => {
            goal::grant_file_to_with_arg(goal, fd, program, literal)
        }
    })
}

fn with_goal_file<T>(
    goal: Option<usize>,
    path: &[u8],
    operation: impl FnOnce(usize, usize) -> T,
) -> Option<T> {
    let Some(goal) = goal else {
        print(b"no current goal\r\n");
        return None;
    };
    let Some(file) = OpenHandle::open(path, OPEN_READ) else {
        print(b"cannot open path\r\n");
        return None;
    };
    Some(operation(goal, file.id()))
}

fn revoke_file(goal: &mut CurrentGoal) {
    let Some((rename_discarded, flags)) = goal::revoke_file_with_flags(goal.handle) else {
        return print(b"cannot revoke file\r\n");
    };
    print(b"file revoked\r\n");
    if rename_discarded {
        goal.review = None;
        print(staged_discard_message(
            flags & (DISCARDED_CREATION | DISCARDED_DELETION) != 0,
            flags & DISCARDED_REPLACEMENT != 0,
        ));
    }
}

fn stage_rename(goal: Option<usize>, arguments: &[u8]) {
    let Some((path, rest)) = split_literal(arguments) else {
        return Entry::StageRename.usage();
    };
    let Some((name, b"")) = split_literal(rest) else {
        return Entry::StageRename.usage();
    };
    if let Some(staged) = with_goal_file(goal, path, |goal, fd| goal::stage_rename(goal, fd, name))
    {
        print(if staged {
            b"rename staged\r\n"
        } else {
            b"cannot stage rename\r\n"
        });
    }
}

fn stage_contents(current: &mut CurrentGoal, arguments: &[u8], create: bool) {
    let entry = if create {
        Entry::StageCreate
    } else {
        Entry::StageWrite
    };
    let mut buffer = [0; FILE_REPLACEMENT_MAX_BYTES];
    let Some((path, contents)) = file_and_contents(arguments, &mut buffer) else {
        return entry.usage();
    };
    let staged = if create {
        goal::stage_creation(current.handle, path, contents)
    } else {
        let Some(staged) = with_goal_file(Some(current.handle), path, |goal, fd| {
            goal::stage_replacement(goal, fd, contents)
        }) else {
            return;
        };
        staged
    };
    if staged {
        current.review = None;
    }
    print(match (create, staged) {
        (true, true) => b"creation staged\r\n",
        (true, false) => b"cannot stage creation\r\n",
        (false, true) => b"replacement staged\r\n",
        (false, false) => b"cannot stage replacement\r\n",
    });
}

fn stage_delete(current: &mut CurrentGoal, arguments: &[u8]) {
    let Some((path, b"")) = split_literal(arguments) else {
        return Entry::StageDelete.usage();
    };
    let Some(staged) = with_goal_file(Some(current.handle), path, goal::stage_deletion) else {
        return;
    };
    if staged {
        current.review = None;
    }
    print(if staged {
        b"deletion staged\r\n"
    } else {
        b"cannot stage deletion\r\n"
    });
}

fn grant_creation(goal: usize, arguments: &[u8]) {
    let mut buffer = [0; FILE_REPLACEMENT_MAX_BYTES];
    let Some((path, contents)) = file_and_contents(arguments, &mut buffer) else {
        return Entry::GrantCreate.usage();
    };
    print(if goal::grant_file_creation(goal, path, contents) {
        b"creation granted\r\n"
    } else {
        b"cannot grant creation\r\n"
    });
}

fn file_and_contents<'a>(
    arguments: &'a [u8],
    buffer: &'a mut [u8],
) -> Option<(&'a [u8], &'a [u8])> {
    let (path, rest) = split_literal(arguments)?;
    let (literal, options) = split_literal(rest)?;
    Some((path, grant_bytes(literal, options, buffer)?))
}

#[inline(never)]
fn show_diff(goal: &mut CurrentGoal, reviewer: Option<(&mut Children, Program)>) {
    let mut buffer = [0; clv_abi::goal::FILE_CHANGE_BATCH_MAX_BYTES];
    if goal.required_reviewer.is_none() {
        goal.review = None;
    }
    let Some((changes, mut review)) = goal::file_diff(goal.handle, reviewer.is_none(), &mut buffer)
    else {
        return print(b"cannot read goal diff\r\n");
    };
    goal.reviewed_changes =
        FileChangeCounts::count(changes.iter().flatten().map(|change| change.change.kind()));
    if changes[0].is_none() {
        goal.review = None;
        return print(b"no staged changes\r\n");
    }
    for change in changes.into_iter().flatten() {
        match change.change {
            FileChange::Rename(name) => print_line(&[b"rename ", change.source, b" -> ", name]),
            FileChange::Delete => print_line(&[b"delete ", change.source]),
            FileChange::Replace(contents) | FileChange::Create(contents) => {
                let mut line = ConsoleLine::new();
                line.write(if matches!(change.change, FileChange::Create(_)) {
                    b"create "
                } else {
                    b"replace "
                });
                line.write(change.source);
                line.write(b" with ");
                line.quoted(contents);
                line.finish(&[]);
            }
        }
    }
    if let Some((children, program)) = reviewer {
        let receipt = match children.review_rename(goal.handle, program) {
            Ok(receipt) => receipt,
            Err(ReviewFailure::TimedOut) => return print(b"external review timed out\r\n"),
            Err(ReviewFailure::Unavailable) => {
                return print_line(&[b"cannot review rename via ", program.name().as_bytes()]);
            }
        };
        print_reviewer(&receipt);
        review = receipt.review;
    }
    goal.review = match review {
        TimedRenameReview::Ready(approved) => Some(approved.token),
        TimedRenameReview::SupervisorRequired if goal.review.is_some() => {
            return print(b"supervisor review required (previous receipt retained)\r\n");
        }
        _ => None,
    };
    print_review(review, goal.required_reviewer.unwrap_or(Program::Echo));
}

fn show_diff_digest(goal: usize) {
    let Some(digest) = goal::file_batch_digest(goal) else {
        return print(b"no staged changes\r\n");
    };
    print_line(&[
        b"file batch base=",
        decimal(digest.base_revision as usize, &mut [0; DIGITS]),
        b" entries=",
        decimal(digest.entries, &mut [0; DIGITS]),
        b" sha256=",
        &hex_digest(&digest.hash),
    ]);
}

pub(super) fn print_reviewer(receipt: &RenameReviewReceipt) {
    print_line(&[
        b"reviewed by supervisor=",
        &hex(receipt.reviewer),
        b" goal=",
        &hex(receipt.goal),
        b" base=",
        decimal(receipt.base_revision as usize, &mut [0; DIGITS]),
    ]);
}

pub(super) fn print_review(review: TimedRenameReview, program: Program) {
    match review {
        TimedRenameReview::Preview => print(b"preview only\r\n"),
        TimedRenameReview::SupervisorRequired => print_required_review(program),
        TimedRenameReview::Ready(review) => print_review_deadline(review.deadline_ns),
        TimedRenameReview::Blocked(reason) => print(match reason {
            PublicationError::Conflict => b"conflict\r\n",
            PublicationError::PostconditionFailed => b"postcondition failed\r\n",
            PublicationError::Unavailable => b"review unavailable\r\n",
            PublicationError::ReviewerRejected => b"review rejected by supervisor\r\n",
        }),
    }
}

fn print_required_review(program: Program) {
    print_line(&[
        b"supervisor review required (use goal diff --via ",
        program.name().as_bytes(),
        b")",
    ]);
}

fn print_review_deadline(deadline_ns: u64) {
    let deadline = core::time::Duration::from_nanos(deadline_ns);
    // decimal writes from the right. Keep all nine fractional digits.
    let mut fraction = [b'0'; DIGITS];
    decimal(deadline.subsec_nanos() as usize, &mut fraction);
    print_line(&[
        b"ready to commit (guest deadline ",
        decimal(deadline.as_secs() as usize, &mut [0; DIGITS]),
        b".",
        &fraction[DIGITS - 9..],
        b" s)",
    ]);
}

fn commit(goal: &mut CurrentGoal, digest: Option<&[u8; SHA256_BYTES]>) {
    let token = goal.review.take();
    let outcome = token.and_then(|token| match digest {
        Some(digest) => goal::commit_with_digest(goal.handle, token, digest),
        None => goal::commit_with_receipt(goal.handle, token),
    });
    match outcome.map(|outcome| outcome.result) {
        Some(CommitResult::Committed) => color::print_line(
            color::GREEN,
            match goal.reviewed_changes {
                FileChangeCounts {
                    renames: 0,
                    replacements: 0,
                    creations: 1,
                    deletions: 0,
                } => b"creation committed",
                FileChangeCounts {
                    replacements: 0,
                    creations: 0,
                    deletions: 0,
                    ..
                } => b"rename committed",
                FileChangeCounts {
                    renames: 0,
                    replacements: 1,
                    creations: 0,
                    deletions: 0,
                } => b"replacement committed",
                FileChangeCounts {
                    renames: 0,
                    replacements: 0,
                    creations: 0,
                    deletions: 1,
                } => b"deletion committed",
                _ => b"file changes committed",
            },
        ),
        Some(CommitResult::Conflict) => color::print_line(color::RED, b"commit conflict"),
        Some(CommitResult::ReviewExpired) => color::print_line(color::YELLOW, b"review expired"),
        Some(CommitResult::PostconditionFailed) => print(b"postcondition failed\r\n"),
        Some(CommitResult::StorageFailed) => {
            color::print_line(color::RED, b"durable commit storage failed")
        }
        Some(CommitResult::StorageOutcomeUnknown) => {
            color::print_line(color::YELLOW, b"durable commit outcome unknown")
        }
        Some(CommitResult::DigestMismatch) => {
            goal.review = token;
            color::print_line(color::RED, b"batch digest mismatch");
        }
        None => {
            if matches!(
                goal::status_with_deadline(goal.handle),
                Some((_, GoalDeadline::Expired))
            ) {
                color::print_line(color::YELLOW, b"goal deadline expired");
            } else if token.is_none() {
                match goal.required_reviewer {
                    Some(program) => print_required_review(program),
                    None => print(b"goal commit requires a passing goal diff after completion\r\n"),
                }
            } else {
                print(b"cannot commit goal\r\n");
            }
        }
    }
    if let Some(receipt) = outcome.and_then(|outcome| outcome.receipt) {
        print_line(&[
            b"durable commit generation=",
            &hex(receipt.generation.get() as usize),
            b" checksum=",
            &hex(receipt.checksum as usize),
        ]);
    }
}

fn discard(goal: &mut CurrentGoal) {
    let Some((result, flags)) = goal::discard_with_flags(goal.handle) else {
        return print(b"cannot discard goal changes\r\n");
    };
    goal.review = None;
    print(match result {
        DiscardResult::Discarded if flags & (DISCARDED_CREATION | DISCARDED_DELETION) != 0 => {
            b"file changes discarded\r\n"
        }
        DiscardResult::Discarded if flags & DISCARDED_REPLACEMENT != 0 => {
            b"replacement discarded\r\n"
        }
        DiscardResult::Discarded => b"rename discarded\r\n",
        DiscardResult::Empty => b"no staged changes\r\n",
    });
}

fn cancel(goal: &mut CurrentGoal) {
    let outcome = match goal::try_cancel_with_outcome(goal.handle) {
        Ok(outcome) => outcome,
        Err(error) => return print(cancel_error_message(error, b"no current goal\r\n")),
    };
    goal.review = None;
    print(match outcome.execution {
        CancelResult::Cancelled => b"goal cancelled\r\n",
        CancelResult::AlreadyFinished => b"goal already finished\r\n",
    });
    if outcome.rename_discarded {
        print(staged_discard_message(
            outcome.creation_discarded || outcome.deletion_discarded,
            outcome.replacement_discarded,
        ));
    }
}

fn staged_discard_message(file_changes: bool, replacement: bool) -> &'static [u8] {
    if file_changes {
        b"staged file changes discarded\r\n"
    } else if replacement {
        b"staged replacement discarded\r\n"
    } else {
        b"staged rename discarded\r\n"
    }
}

fn cancel_recovered_checkpoint() {
    print(match goal::cancel_recovered_checkpoint() {
        Ok(()) => b"agent checkpoint cancelled\r\n",
        Err(error) => cancel_error_message(error, b"no pending checkpoint\r\n"),
    });
}

fn cancel_error_message(error: CheckpointCancelError, unavailable: &'static [u8]) -> &'static [u8] {
    match error {
        CheckpointCancelError::Unavailable => unavailable,
        CheckpointCancelError::GoalOpen => {
            b"close the current goal before cancelling a checkpoint\r\n"
        }
        CheckpointCancelError::WritesUnavailable => b"checkpoint journal writes unavailable\r\n",
        CheckpointCancelError::Unconfirmed => b"checkpoint cancellation unconfirmed\r\n",
    }
}

fn create(arguments: &[u8], current: &mut Option<CurrentGoal>) {
    let Some((options, b"")) = GoalOptions::parse(arguments, GoalCommand::Create) else {
        return Entry::GoalCreate.usage();
    };
    match create_goal(&options) {
        Some((handle, required_reviewer)) => {
            *current = Some(CurrentGoal {
                handle,
                agent: None,
                review: None,
                reviewed_changes: FileChangeCounts::default(),
                required_reviewer,
                has_read_scope: options.read_under.is_some(),
            });
            print_handle(b"goal created ", handle);
        }
        None if current.is_some() => print(b"goal already open\r\n"),
        None if options.durable => print(b"cannot create durable goal\r\n"),
        None => print(b"cannot create goal\r\n"),
    }
}

fn create_goal(options: &GoalOptions<'_>) -> Option<(usize, Option<Program>)> {
    let policy = goal::CreatePolicy {
        options: goal::CreateOptions {
            child_limit: options.children.unwrap_or(1),
            reply_limit: options.reply_bytes,
            allowed_helper: options.allowed_helper,
        },
        read_limits: options.read_limits,
        allowed_tools: options.allowed_tools,
        required_reviewer: options.required_reviewer,
        agent_digest: options.agent_digest,
        rename_limit: options.rename_limit.unwrap_or(1),
        durable: options.durable,
        allow_https_probe: options.allow_https_probe,
        allow_mcp_init: options.allow_mcp_init,
        allow_mcp_list: options.allow_mcp_list,
        allow_mcp_call: options.allow_mcp_call,
        allow_mcp_read: options.allow_mcp_read,
        allow_native_model_plan: options.allow_native_model_plan,
        model_token_limit: options.model_tokens,
        https_peer: options.https_peer.unwrap_or_default(),
        https_tx_limit: options.https_tx_bytes,
        https_rx_limit: options.https_rx_bytes,
        cpu_limit_ms: options.cpu_limit_ms,
        helper_cpu_limit_ms: options.helper_cpu_limit_ms,
        writable_page_limit: options.writable_page_limit,
        helper_writable_page_limit: options.helper_writable_page_limit,
        egress: options.egress,
    };
    // Keep the policy descriptors open through goal creation.
    let read_directory = open_policy_handle(options.read_under)?;
    let rename_directory = open_policy_handle(options.rename_under)?;
    let [first_file, second_file] = options.preserve_files;
    let preserve_files = [
        open_policy_handle(first_file)?,
        open_policy_handle(second_file)?,
    ];
    let required_reviewer = policy.publication_reviewer();
    let handle = goal::create_with_policy(
        policy,
        goal::FileOptions {
            read_directory: read_directory.as_ref().map(OpenHandle::id),
            rename: goal::RenameOptions {
                directory: rename_directory.as_ref().map(OpenHandle::id),
                preserve_files: preserve_files
                    .each_ref()
                    .map(|file| file.as_ref().map(OpenHandle::id)),
                required_text: options.required_text,
                replacement_limit: options.replacement_bytes,
                reviewer_digest: options.reviewer_digest,
            },
        },
        options.timeout_ms,
    )?;
    Some((handle, required_reviewer))
}

// An omitted path leaves its policy unset. An unreadable supplied path fails goal creation.
fn open_policy_handle(path: Option<&[u8]>) -> Option<Option<OpenHandle>> {
    match path {
        Some(path) => OpenHandle::open(path, OPEN_READ).map(Some),
        None => Some(None),
    }
}

pub(super) const DIGITS: usize = usize::MAX.ilog10() as usize + 1;

pub(super) fn decimal(mut value: usize, buf: &mut [u8; DIGITS]) -> &[u8] {
    let mut start = buf.len();
    loop {
        start -= 1;
        buf[start] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            return &buf[start..];
        }
    }
}

pub(super) fn recv_checkpoint(program: Program, show_protected: bool) {
    let mut buffer = [0; clv_abi::MESSAGE_MAX_BYTES];
    let reply = match agent::receive_checkpoint_reply_for(&mut buffer, show_protected, program) {
        Ok(reply) => reply,
        Err(ReceiveError::Protected) => {
            return print_line(&[
                b"protected checkpoint reply. Use recv --show-protected --checkpoint ",
                program.name().as_bytes(),
                b".",
            ]);
        }
        Err(ReceiveError::Unavailable) => return print(b"no completed checkpoint reply\r\n"),
    };
    super::children::display_reply(0, reply.kind, reply.bytes);
    let mut calls_buffer = [0; DIGITS];
    let (host_label, calls): (&[u8], &[u8]) = reply.host_calls.map_or((&[], &[]), |calls| {
        (b" host_calls=", decimal(calls, &mut calls_buffer))
    });
    print_line(&[
        b"read_bytes=",
        decimal(reply.read_spent, &mut [0; DIGITS]),
        b" reply_bytes=",
        decimal(reply.reply_spent, &mut [0; DIGITS]),
        host_label,
        calls,
    ]);
}

fn amount(value: Option<usize>, buf: &mut [u8; DIGITS]) -> &[u8] {
    match value {
        Some(value) => decimal(value, buf),
        None => b"unlimited",
    }
}

fn print_budget(budget: ReplyBudget) {
    let mut line = ConsoleLine::new();
    write_budget(&mut line, budget);
    line.finish(&[]);
}

fn show_cpu_ns(handle: Option<usize>, scope: GoalBudgetScope) {
    let Some((cpu, helpers)) = handle.and_then(|handle| goal::cpu_budget_ns(handle, scope)) else {
        return match scope {
            GoalBudgetScope::Open => print(b"no current goal\r\n"),
            GoalBudgetScope::LastClosed => print(b"no closed goal to inspect\r\n"),
        };
    };
    print_line(&[
        b"cpu_ns=",
        decimal(cpu.used_ns, &mut [0; DIGITS]),
        b" cpu_limit_ns=",
        amount(cpu.limit_ns, &mut [0; DIGITS]),
        b" helper_cpu_ns=",
        decimal(helpers.used_ns, &mut [0; DIGITS]),
        b" helper_cpu_limit_ns=",
        amount(helpers.limit_ns, &mut [0; DIGITS]),
    ]);
}

fn show_budget(handle: Option<usize>, scope: GoalBudgetScope) {
    let Some((handle, replies)) =
        handle.and_then(|handle| Some((handle, goal::reply_budget(handle, scope)?)))
    else {
        return match scope {
            GoalBudgetScope::Open => print(b"no current goal\r\n"),
            GoalBudgetScope::LastClosed => print(b"no closed goal to inspect\r\n"),
        };
    };
    if scope == GoalBudgetScope::LastClosed {
        print_handle(b"goal=", handle);
    }
    print_budget(replies);
    if let Some(https) = goal::https_tx_budget(handle, scope) {
        print_line(&[
            b"https_tx_sent=",
            decimal(https.sent, &mut [0; DIGITS]),
            b" https_tx_remaining=",
            amount(https.remaining, &mut [0; DIGITS]),
        ]);
    }
    if let Some(https) = goal::https_rx_budget(handle, scope) {
        print_line(&[
            b"https_rx_received=",
            decimal(https.received, &mut [0; DIGITS]),
            b" https_rx_remaining=",
            amount(https.remaining, &mut [0; DIGITS]),
        ]);
    }
    if let Some((tokens, limit)) = goal::model_token_budget(handle, scope) {
        let (state, available, reserved, spent): (&[u8], _, _, _) = match tokens {
            ModelTokenBudget::Available => {
                (b"available", limit.unwrap_or(MODEL_TOKEN_RESERVATION), 0, 0)
            }
            ModelTokenBudget::Reserved => (b"reserved", 0, MODEL_TOKEN_RESERVATION, 0),
            ModelTokenBudget::Released => (b"released", 0, 0, 0),
            ModelTokenBudget::Measured { prompt, generated } => (
                b"measured",
                0,
                0,
                usize::from(prompt) + usize::from(generated),
            ),
        };
        print_line(&[
            b"model_tokens=",
            state,
            b" available=",
            decimal(available, &mut [0; DIGITS]),
            b" reserved=",
            decimal(reserved, &mut [0; DIGITS]),
            b" spent=",
            decimal(spent, &mut [0; DIGITS]),
        ]);
        if let ModelTokenBudget::Measured { prompt, generated } = tokens {
            print_line(&[
                b"model_prompt_tokens=",
                decimal(prompt.into(), &mut [0; DIGITS]),
                b" generated_tokens=",
                decimal(generated.into(), &mut [0; DIGITS]),
            ]);
        }
    }
    if let Some((cpu, helpers)) = goal::cpu_budget(handle, scope) {
        print_line(&[b"cpu_ms=", decimal(cpu.used_ms, &mut [0; DIGITS])]);
        print_line(&[
            b"cpu_limit_ms=",
            amount(cpu.limit_ms, &mut [0; DIGITS]),
            b" cpu_remaining_ms=",
            amount(cpu.remaining_ms(), &mut [0; DIGITS]),
        ]);
        print_line(&[
            b"helper_cpu_ms=",
            decimal(helpers.used_ms, &mut [0; DIGITS]),
            b" helper_cpu_limit_ms=",
            amount(helpers.limit_ms, &mut [0; DIGITS]),
            b" helper_cpu_remaining_ms=",
            amount(helpers.remaining_ms(), &mut [0; DIGITS]),
        ]);
    }
    if let Some(pages) = goal::writable_pages(handle, scope) {
        print_line(&[
            b"writable_pages=",
            decimal(pages.total, &mut [0; DIGITS]),
            b" helper_writable_pages=",
            decimal(pages.helpers, &mut [0; DIGITS]),
        ]);
        if let Some(limit) = pages.limit {
            print_line(&[b"writable_page_limit=", decimal(limit, &mut [0; DIGITS])]);
        }
    }
    if let Some(limit) = goal::helper_writable_page_limit(handle, scope) {
        print_line(&[
            b"helper_writable_page_limit=",
            decimal(limit, &mut [0; DIGITS]),
        ]);
    }
    if let Some((read, helpers)) = goal::read_budget(handle, scope) {
        print_read_budget(b"", read);
        print_read_budget(b"helper_", helpers);
    }
    if let Some(replacement) = goal::replacement_budget(handle, scope) {
        print_line(&[
            b"replacement_staged_bytes=",
            decimal(replacement.staged, &mut [0; DIGITS]),
            b" replacement_limit_bytes=",
            amount(replacement.limit, &mut [0; DIGITS]),
            b" replacement_remaining_bytes=",
            amount(replacement.remaining(), &mut [0; DIGITS]),
        ]);
    }
}

fn print_read_budget(prefix: &[u8], budget: ReadBudget) {
    print_line(&[
        prefix,
        b"read_bytes=",
        decimal(budget.spent, &mut [0; DIGITS]),
        b" ",
        prefix,
        b"read_limit_bytes=",
        amount(budget.limit, &mut [0; DIGITS]),
        b" ",
        prefix,
        b"read_remaining_bytes=",
        amount(budget.remaining(), &mut [0; DIGITS]),
    ]);
}

fn write_budget(line: &mut ConsoleLine, budget: ReplyBudget) {
    let mut digits = [0; DIGITS];
    line.write(b"available=");
    line.write(amount(budget.available, &mut digits));
    line.write(b" reserved=");
    line.write(amount(budget.reserved, &mut digits));
    line.write(b" spent=");
    line.write(decimal(budget.spent, &mut digits));
}

fn show_status(handle: usize) {
    let Some((status, deadline)) = goal::status_with_deadline(handle) else {
        return print(b"no current goal\r\n");
    };
    print_status(status);
    if deadline != GoalDeadline::Unlimited {
        print_deadline(deadline);
    }
    if let Some(policy) = goal::egress_policy(handle)
        && policy != goal::EgressPolicy::Scoped
    {
        let mut line = ConsoleLine::new();
        line.write(b"egress=");
        line.write(policy.name());
        line.finish(&[]);
    }
}

fn show_https_status(handle: usize) {
    let Some((peer, grants, timeout_ms)) = goal::https_status_with_timeout(handle) else {
        return print(b"no current goal\r\n");
    };
    let mut line = ConsoleLine::new();
    line.write(b"https_peer=");
    line.write(peer.name());
    line.write(b" grants=");
    let mut separator: &[u8] = b"";
    for operation in HttpsRequest::ALL {
        if grants & operation.grant_bit() != 0 {
            line.write(separator);
            line.write(EgressOperation::from(operation).name());
            separator = b",";
        }
    }
    let empty: &[u8] = if grants == 0 { b"none" } else { b"" };
    line.finish(&[empty]);
    print_line(&[b"https_timeout_ms=", decimal(timeout_ms, &mut [0; DIGITS])]);
    if let Some(digest) = goal::https_fingerprint(handle) {
        print_line(&[b"https_peer_policy_sha256=", &hex_digest(&digest)]);
    }
}

fn print_journal_health(
    label: &[u8],
    health: clv_abi::goal::JournalHealth,
    read_failure: fn() -> Option<clv_abi::goal::JournalFailure>,
) {
    use clv_abi::goal::{JournalFailureCause, JournalWriteState};
    let state: &[u8] = match health.writes {
        JournalWriteState::Ready => b"writable",
        JournalWriteState::ReadOnly => b"read-only",
        JournalWriteState::FlushUnavailable => b"flush-unavailable",
        JournalWriteState::ReadError => b"read-error",
        JournalWriteState::GenerationExhausted => b"generation-exhausted",
        JournalWriteState::RevisionExhausted => b"revision-exhausted",
        JournalWriteState::Unconfirmed => b"outcome-unknown",
        JournalWriteState::Failed => b"write-failed",
    };
    let mut line = ConsoleLine::new();
    line.write(label);
    line.write(state);
    if let Some(sector) = health.invalid_slot_sector {
        line.write(b" invalid_slot_sector=");
        line.write(&hex(sector.get() as usize));
    }
    if let Some(attempt) = health.attempt {
        line.write(b" attempted_generation=");
        line.write(&hex(attempt.generation.get() as usize));
        line.write(b" attempted_checksum=");
        line.write(&hex(attempt.checksum as usize));
    }
    line.finish(&[]);
    if let Some(attempt) = health.attempt
        && let Some(failure) = read_failure().filter(|failure| failure.attempt == attempt)
    {
        let cause: &[u8] = match failure.cause {
            JournalFailureCause::Device => b"device-unavailable",
            JournalFailureCause::Write => b"write-error",
            JournalFailureCause::Flush => b"flush-error",
            JournalFailureCause::InvalidCompletion => b"invalid-completion",
            JournalFailureCause::AppendTimeout => b"append-timeout",
            JournalFailureCause::FlushTimeout => b"flush-timeout",
        };
        print_line(&[b"attempt_failure=", cause]);
    }
}

fn show_durable_status() {
    let Some(status) = goal::durable_rename_status() else {
        return print(b"durable journal unavailable\r\n");
    };
    let format: &[u8] = match status.format {
        RenameJournalFormat::Single => b"single",
        RenameJournalFormat::Pair => b"pair",
        RenameJournalFormat::Snapshot => b"snapshot",
        RenameJournalFormat::Tree => b"tree",
        RenameJournalFormat::TreeWithDigest => b"tree-digest",
        RenameJournalFormat::TreeWithRevision => b"tree-revision",
        RenameJournalFormat::ExtendedTree => b"extended-tree",
        RenameJournalFormat::FullTree => b"full-tree",
    };
    let writes: &[u8] = if status.writable {
        b"available"
    } else {
        b"unavailable"
    };
    let mut line = ConsoleLine::new();
    line.write(b"durable_format=");
    line.write(format);
    line.write(b" journal_writes=");
    line.write(writes);
    line.write(b" generation=");
    if let Some(receipt) = status.receipt {
        line.write(&hex(receipt.generation.get() as usize));
        line.write(b" checksum=");
        line.write(&hex(receipt.checksum as usize));
        if status.format.records_batch_digest()
            && let Some((_, digest, revision)) =
                goal::durable_batch_with_revision().filter(|(saved, _, _)| *saved == receipt)
        {
            line.write(b" batch_sha256=");
            line.write(&hex_digest(&digest));
            if let Some(revision) = revision {
                line.write(b" revision=");
                line.write(decimal(revision as usize, &mut [0; DIGITS]));
            }
        }
        line.finish(&[]);
    } else {
        line.finish(&[b"none"]);
    }
    if let Some(health) = goal::durable_rename_health() {
        print_journal_health(b"journal_state=", health, goal::durable_rename_failure);
    }
}

fn print_deadline(deadline: GoalDeadline) {
    match deadline {
        GoalDeadline::Unlimited => print(b"deadline=unlimited\r\n"),
        GoalDeadline::At(ns) => {
            print_line(&[b"deadline_ns=", decimal(ns as usize, &mut [0; DIGITS])])
        }
        GoalDeadline::Expired => print(b"deadline=expired\r\n"),
    }
}

// Keep the snapshot and its output buffer out of the callers' fixed stack frames.
#[inline(never)]
pub(super) fn print_observation(bytes: &[u8]) {
    if let Some(snapshot) = GoalObservation::decode(bytes) {
        print_status(snapshot.status);
        print_deadline(snapshot.deadline);
        print_budget(snapshot.budget);
    } else {
        print(b"invalid goal observation\r\n");
    }
}

// Keep the publication report's formatting buffer out of other reply paths.
#[inline(never)]
pub(super) fn print_publication_observation(bytes: &[u8]) {
    let Some(snapshot) = PublicationObservation::decode(bytes) else {
        return print(b"invalid publication observation\r\n");
    };
    let mut reviewer_handle = [0; 18];
    let reviewer = match snapshot.reviewer {
        Some(reviewer) => audit::publication_reviewer_label(reviewer, &mut reviewer_handle),
        None => b"none",
    };
    let mut line = ConsoleLine::new();
    line.write(b"publication goal=");
    line.write(&hex(snapshot.goal));
    line.write(b" outcome=");
    line.write(audit::publication_outcome_label(snapshot.outcome));
    line.write(b" renames=");
    line.write(decimal(snapshot.renames, &mut [0; DIGITS]));
    if snapshot.replacements != 0 {
        line.write(b" replacements=");
        line.write(decimal(snapshot.replacements, &mut [0; DIGITS]));
    }
    if snapshot.creations != 0 {
        line.write(b" creations=");
        line.write(decimal(snapshot.creations, &mut [0; DIGITS]));
    }
    if snapshot.deletions != 0 {
        line.write(b" deletions=");
        line.write(decimal(snapshot.deletions, &mut [0; DIGITS]));
    }
    line.write(b" reviewer=");
    line.write(reviewer);
    line.write(b"\r\n");
    write_budget(&mut line, snapshot.budget);
    line.finish(&[]);
}

fn denial_selector_label(selector: GoalMonitorKind) -> Option<&'static [u8]> {
    Some(match selector {
        GoalMonitorKind::ReadDenial => b" trigger=read-scope",
        GoalMonitorKind::ReadBudgetDenial => b" limit=any",
        GoalMonitorKind::GoalReadBudgetDenial => b" limit=goal",
        GoalMonitorKind::HelperReadBudgetDenial => b" limit=helper",
        GoalMonitorKind::ReplyBudgetDenial => b" trigger=reply-budget",
        GoalMonitorKind::EgressDenial(_) => b" trigger=egress",
        GoalMonitorKind::HttpsDenial(_) => b" trigger=https",
        GoalMonitorKind::FileStageDenial => b" trigger=file-stage",
        GoalMonitorKind::Finish | GoalMonitorKind::Publication => return None,
    })
}

fn denial_operation_fields(selector: GoalMonitorKind) -> (&'static [u8], &'static [u8]) {
    match selector {
        GoalMonitorKind::EgressDenial(Some(operation)) => (b" operation=", operation.name()),
        GoalMonitorKind::HttpsDenial(Some(operation)) => {
            (b" operation=", EgressOperation::from(operation).name())
        }
        _ => (b"", b""),
    }
}

pub(super) fn denial_watch_label(kind: GoalMonitorKind) -> &'static [u8] {
    match kind {
        GoalMonitorKind::ReplyBudgetDenial => b"reply-budget watch",
        GoalMonitorKind::EgressDenial(_) => b"egress-denial watch",
        GoalMonitorKind::HttpsDenial(_) => b"https-denial watch",
        GoalMonitorKind::FileStageDenial => b"file-stage-denial watch",
        _ => b"read-denial watch",
    }
}

#[inline(never)]
pub(super) fn replay_denials(target: ReplayTarget, selector: GoalMonitorKind, threshold: usize) {
    let handle = target.handle;
    match selector {
        GoalMonitorKind::ReplyBudgetDenial => return replay_reply_denials(handle, threshold),
        GoalMonitorKind::EgressDenial(operation) => {
            return replay_egress_denials(handle, operation, threshold);
        }
        GoalMonitorKind::FileStageDenial => return replay_file_stage_denials(handle, threshold),
        GoalMonitorKind::HttpsDenial(operation) => {
            return replay_https_denials(handle, operation, threshold);
        }
        _ => {}
    }
    let unavailable: &[u8] = if selector == GoalMonitorKind::ReadDenial {
        b"cannot read scope audit for replay\r\n"
    } else {
        b"cannot read budget audit for replay\r\n"
    };
    let mut records = [Default::default(); AUDIT_CAPACITY];
    let snapshot = if selector == GoalMonitorKind::ReadDenial && !target.has_read_scope {
        // Without a scope the combined view would return the budget history.
        Some((&[][..], 0, 0))
    } else {
        goal::read_denial_rows_with_total(handle, selector, &mut records)
    };
    let Some((rows, overwritten, total)) = snapshot else {
        return print(unavailable);
    };
    let mut first = None;
    for row in rows {
        let (child, requested, reason) = match ReadDecision::decode(row) {
            Some(ReadDecision::OutsideScope { child, requested }) => {
                (child, requested, DenialReason::OutsideScope)
            }
            Some(ReadDecision::Budget(entry)) if !entry.read.delivered => (
                entry.read.child,
                entry.read.requested,
                DenialReason::Budget(entry.limit),
            ),
            Some(ReadDecision::Budget(_)) => continue,
            None => return print(unavailable),
        };
        if selector.matches_read_denial(reason) {
            first.get_or_insert(DenialDetail::ByteRequest {
                child,
                requested,
                reason,
            });
        }
    }
    print_denial_replay(handle, selector, threshold, total, overwritten, first);
}

fn replay_reply_denials(handle: usize, threshold: usize) {
    let unavailable = b"cannot read reply audit for replay\r\n";
    let mut records = [Default::default(); AUDIT_CAPACITY];
    let Some((rows, overwritten, total)) = goal::reply_audit_rows_with_total(handle, &mut records)
    else {
        return print(unavailable);
    };
    let mut first = None;
    for row in rows {
        let Some(record) = ReplyRecord::decode(row) else {
            return print(unavailable);
        };
        if !record.sent {
            first.get_or_insert(DenialDetail::ByteRequest {
                child: record.child,
                requested: record.bytes,
                reason: DenialReason::ReplyBudget,
            });
        }
    }
    print_denial_replay(
        handle,
        GoalMonitorKind::ReplyBudgetDenial,
        threshold,
        total,
        overwritten,
        first,
    );
}

fn replay_egress_denials(handle: usize, operation: Option<EgressOperation>, threshold: usize) {
    let unavailable = b"cannot read egress audit for replay\r\n";
    let mut records = [Default::default(); AUDIT_CAPACITY];
    let Some((rows, overwritten, total)) =
        goal::egress_audit_rows_with_total(handle, operation, &mut records)
    else {
        return print(unavailable);
    };
    let selector = GoalMonitorKind::EgressDenial(operation);
    let mut first = None;
    for row in rows {
        let Some(record) = EgressRecord::decode(row) else {
            return print(unavailable);
        };
        let event = DenialEvent {
            goal: handle,
            detail: DenialDetail::Egress(record),
        };
        if selector.matches_event(event) {
            first.get_or_insert(event.detail);
        }
    }
    print_denial_replay(handle, selector, threshold, total, overwritten, first);
}

fn replay_file_stage_denials(handle: usize, threshold: usize) {
    let unavailable = b"cannot read file staging audit for replay\r\n";
    let selector = GoalMonitorKind::FileStageDenial;
    let mut records = [Default::default(); AUDIT_CAPACITY];
    let Some((rows, overwritten)) = goal::file_stage_denial_audit_rows(handle, &mut records) else {
        return print(unavailable);
    };
    let first = if let Some(record) = rows.first() {
        let Some(event) = DenialEvent::decode(record.as_flattened())
            .filter(|event| event.goal == handle && selector.matches_event(*event))
        else {
            return print(unavailable);
        };
        Some(event.detail)
    } else {
        None
    };
    print_denial_replay(
        handle,
        selector,
        threshold,
        rows.len().saturating_add(overwritten),
        overwritten,
        first,
    );
}

fn replay_https_denials(handle: usize, operation: Option<HttpsRequest>, threshold: usize) {
    let unavailable = b"cannot read HTTPS admission audit for replay\r\n";
    let mut records = [Default::default(); AUDIT_CAPACITY];
    let Some((rows, overwritten, total)) =
        goal::https_denial_rows_with_total(handle, operation, &mut records)
    else {
        return print(unavailable);
    };
    let mut first = None;
    for record in rows {
        let Some(denial) = clv_abi::net::HttpsDenial::decode(record) else {
            return print(unavailable);
        };
        if operation.is_none_or(|operation| operation == denial.operation) {
            first = Some(DenialDetail::Https(denial));
            break;
        }
    }
    print_denial_replay(
        handle,
        GoalMonitorKind::HttpsDenial(operation),
        threshold,
        total,
        overwritten,
        first,
    );
}

fn print_denial_replay(
    handle: usize,
    selector: GoalMonitorKind,
    threshold: usize,
    matches: usize,
    overwritten: usize,
    first: Option<DenialDetail>,
) {
    let Some(label) = denial_selector_label(selector) else {
        return print(b"invalid replay selector\r\n");
    };
    let heading: &[u8] = match selector {
        GoalMonitorKind::ReadDenial => b"read-scope replay goal=",
        GoalMonitorKind::ReplyBudgetDenial => b"reply-budget replay goal=",
        GoalMonitorKind::EgressDenial(_) => b"egress-denial replay goal=",
        GoalMonitorKind::HttpsDenial(_) => b"https-denial replay goal=",
        GoalMonitorKind::FileStageDenial => b"file-stage-denial replay goal=",
        _ => b"read-budget replay goal=",
    };
    let result: &[u8] = if matches >= threshold {
        b"would-trigger"
    } else {
        b"below-threshold"
    };
    let mut line = ConsoleLine::new();
    line.write(heading);
    line.write(&hex(handle));
    line.write(label);
    let (operation_field, operation) = denial_operation_fields(selector);
    line.write(operation_field);
    line.write(operation);
    line.write(b" matches=");
    line.write(decimal(matches, &mut [0; DIGITS]));
    line.write(b" threshold=");
    line.write(decimal(threshold, &mut [0; DIGITS]));
    line.write(b" overwritten=");
    line.write(decimal(overwritten, &mut [0; DIGITS]));
    line.finish(&[b" result=", result]);
    if let Some(first) = first {
        let mut line = ConsoleLine::new();
        line.write(b"first retained match ");
        audit::write_denial_detail(&mut line, first);
        line.finish(&[]);
    }
}

#[inline(never)]
pub(super) fn print_denial_watch_status(status: DenialWatchStatus) {
    let phase: &[u8] = match status.phase {
        DenialWatchPhase::Armed => b"armed",
        DenialWatchPhase::RetryPending => b"retry-pending",
        DenialWatchPhase::AlertQueued => b"alert-queued",
        DenialWatchPhase::Expired => b"expired",
    };
    let Some(selector) = denial_selector_label(status.rule.selector) else {
        return print(b"no read-denial watch\r\n");
    };
    let (operation_field, operation) = denial_operation_fields(status.rule.selector);
    let action = match status.rule.action {
        DenialAction::Notify => b" action=notify",
        action => audit::denial_action_label(action),
    };
    print_line(&[
        denial_watch_label(status.rule.selector),
        b" goal=",
        &hex(status.goal),
        b" state=",
        phase,
        selector,
        operation_field,
        operation,
        b" denials=",
        decimal(status.denials as usize, &mut [0; DIGITS]),
        b"/",
        decimal(usize::from(status.rule.threshold), &mut [0; DIGITS]),
        action,
    ]);
}

#[inline(never)]
pub(super) fn print_denial_alert(handle: usize, bytes: &[u8]) {
    let (Some(alert), Some(outcome)) = (
        DenialAlert::decode(bytes),
        goal::take_denial_outcome(handle),
    ) else {
        return print(b"denial alert unavailable\r\n");
    };
    let event = alert.first;
    let heading: &[u8] = match event.detail {
        DenialDetail::ByteRequest {
            reason: DenialReason::ReplyBudget,
            ..
        } => b"reply-budget alert goal=",
        DenialDetail::ByteRequest { .. } => b"read-denial alert goal=",
        DenialDetail::Egress(_) => b"egress-denial alert goal=",
        DenialDetail::Https(_) => b"https-denial alert goal=",
        DenialDetail::FileStage { .. } => b"file-stage-denial alert goal=",
    };
    let mut line = ConsoleLine::new();
    line.write(heading);
    line.write(&hex(event.goal));
    line.write(b" ");
    audit::write_denial_detail(&mut line, event.detail);
    line.write(b" suppressed=");
    line.write(decimal(outcome.suppressed, &mut [0; DIGITS]));
    line.write(audit::denial_action_label(alert.action));
    if alert.action == DenialAction::PreviewRevokeFile {
        line.write(b" would_revoke_descriptors=");
        line.write(decimal(outcome.would_revoke_descriptors, &mut [0; DIGITS]));
        line.write(if outcome.would_discard_rename {
            b" would_discard_rename=yes"
        } else {
            b" would_discard_rename=no"
        });
    }
    line.finish(&[]);
}

pub(super) fn print_resume_receipt(bytes: &[u8]) {
    if let Some(receipt) = agent::ResumeReceipt::decode(bytes) {
        print_handles(
            b"resumed by supervisor=",
            receipt.supervisor,
            b" goal=",
            receipt.goal,
        );
        print_handles(b"agent=", receipt.agent, b" child=", receipt.child);
    } else {
        print(b"cannot resume agent via echo\r\n");
    }
}

pub(super) fn agent_command(
    arguments: &[u8],
    current: &mut Option<CurrentGoal>,
    children: &mut Children,
) {
    let agent_handle = current.as_ref().and_then(|goal| goal.agent);
    let (name, args) = split_word(arguments);
    match (Subcommand::parse(name), args) {
        (Subcommand::Delegate, arguments) => children.delegate(agent_handle, arguments),
        (Subcommand::Run, arguments) => {
            let Some(goal) = current else {
                return print(b"no current goal\r\n");
            };
            if let Some(launch) = children.run_agent(goal.handle, arguments) {
                goal.agent = Some(launch.agent);
                print_handles(b"agent=", launch.agent, b" child=", launch.child);
            }
        }
        (Subcommand::Status, b"") if current.is_none() => print_checkpoint_status(),
        (Subcommand::Status, b"") => print_agent_status(agent_handle),
        (Subcommand::Resume, args) if split_word(args) == (b"--via", b"echo") => match agent_handle
        {
            Some(agent) => children.resume_via_echo(agent),
            None => print(b"no current agent\r\n"),
        },
        (Subcommand::Resume, b"") if current.is_none() => {
            let (handle, launch) = match children.resume_checkpoint() {
                Ok(resumed) => resumed,
                Err(agent::CheckpointResumeError::OutcomeUnknown) => {
                    return print(b"host checkpoint outcome unknown\r\n");
                }
                Err(agent::CheckpointResumeError::NativeOutcomeUnknown) => {
                    return print(
                        if agent::checkpoint_native()
                            .is_some_and(|saved| saved.operation == HttpsRequest::ModelPlan)
                        {
                            b"native model checkpoint outcome unknown\r\n"
                        } else {
                            b"native MCP checkpoint outcome unknown\r\n"
                        },
                    );
                }
                Err(agent::CheckpointResumeError::JournalWritesUnavailable) => {
                    return print(b"checkpoint journal writes unavailable\r\n");
                }
                Err(agent::CheckpointResumeError::ProgramDigestMismatch) => {
                    return print(b"checkpoint program digest mismatch\r\n");
                }
                Err(_) => return print(b"no current agent\r\n"),
            };
            *current = Some(CurrentGoal {
                handle,
                agent: Some(launch.agent),
                review: None,
                reviewed_changes: FileChangeCounts::default(),
                required_reviewer: None,
                // Resumed checkpoints carry the read budget without a directory scope.
                has_read_scope: false,
            });
            print(b"agent checkpoint resumed\r\n");
            print_handles(b"agent=", launch.agent, b" child=", launch.child);
        }
        (action @ (Subcommand::Suspend | Subcommand::Resume), b"") => {
            let suspending = matches!(action, Subcommand::Suspend);
            let Some(handle) = agent_handle else {
                return print(b"no current agent\r\n");
            };
            let result = if suspending {
                agent::suspend(handle).ok_or(agent::CheckpointResumeError::Unavailable)
            } else {
                agent::resume(handle)
            };
            match result {
                Ok(agent::ControlResult::Applied) if suspending => print(b"agent suspended\r\n"),
                Ok(agent::ControlResult::Applied) => print(b"agent resumed\r\n"),
                Ok(agent::ControlResult::AlreadyFinished) => print(b"agent already finished\r\n"),
                Err(agent::CheckpointResumeError::OutcomeUnknown) => {
                    print(b"host checkpoint outcome unknown\r\n")
                }
                Err(agent::CheckpointResumeError::JournalWritesUnavailable) => {
                    print(b"checkpoint journal writes unavailable\r\n")
                }
                Err(_) => print(b"no current agent\r\n"),
            }
        }
        _ => {
            print(b"usage: agent <subcommand>\r\n");
            help::agents();
        }
    }
}

fn print_handles(label: &[u8], handle: usize, related_label: &[u8], related: usize) {
    print_line(&[label, &hex(handle), related_label, &hex(related)]);
}

fn print_checkpoint_status() {
    use agent::CheckpointState::{
        Cancelled, Completed, Consumed, HostCancelled, HostCompleted, HostPending, NativeCancelled,
        NativeCompleted, NativeFailed, NativePending, Paused,
    };

    let checkpoint = agent::checkpoint_status();
    if let Some(status) = &checkpoint {
        let state: &[u8] = match status.state {
            Paused => b"paused",
            Completed => b"completed",
            Cancelled => b"cancelled",
            Consumed => b"consumed",
            HostPending => b"host-pending",
            HostCompleted => b"host-completed",
            HostCancelled => b"host-cancelled",
            NativePending => b"native-pending",
            NativeCompleted => b"native-completed",
            NativeFailed => b"native-failed",
            NativeCancelled => b"native-cancelled",
        };
        let policy: &[u8] = match status.egress {
            Some(goal::EgressPolicy::GuestOnly) => b" egress=guest-only",
            Some(goal::EgressPolicy::Scoped) => b" egress=grant-controlled",
            Some(goal::EgressPolicy::Offline) => b" egress=offline",
            Some(goal::EgressPolicy::Confidential) => b" egress=confidential",
            Some(goal::EgressPolicy::Secret) => b" egress=secret",
            Some(goal::EgressPolicy::Internal) => b" egress=internal",
            None => b"",
        };
        let writes: &[u8] = if status.writable {
            b"available"
        } else {
            b"unavailable"
        };
        print_line(&[b"checkpoint=", state, policy, b" journal_writes=", writes]);
        print_line(&[b"checkpoint_generation=", &hex(status.generation as usize)]);
    } else {
        print(b"no current agent\r\n");
    }
    if let Some(health) = agent::checkpoint_health() {
        print_journal_health(
            b"checkpoint_journal_state=",
            health,
            agent::checkpoint_failure,
        );
    }
    let Some(status) = checkpoint else {
        return;
    };
    if let Some(executable) =
        agent::checkpoint_executable().filter(|saved| saved.generation == status.generation)
    {
        print_line(&[
            b"checkpoint_program=",
            executable.program.name().as_bytes(),
            b" elf_sha256=",
            &hex_digest(&executable.digest),
            b" boot_image_matches=",
            if executable.boot_image_matches {
                b"yes"
            } else {
                b"no"
            },
        ]);
    }
    if let Some(native) =
        agent::checkpoint_native().filter(|saved| saved.generation == status.generation)
    {
        print_line(&[
            b"checkpoint_https_peer=",
            native.peer.name(),
            b" policy_sha256=",
            &hex_digest(&native.fingerprint),
            b" peer_policy_matches=",
            if native.peer_policy_matches {
                b"yes"
            } else {
                b"no"
            },
        ]);
        match native.operation {
            HttpsRequest::McpRead => print_line(&[b"checkpoint_https_operation=mcp-read"]),
            HttpsRequest::ModelPlan => {
                print_line(&[b"checkpoint_https_operation=native-model-plan"])
            }
            _ => {}
        }
        if let Some(failure) = native.failure {
            print_line(&[b"checkpoint_https_terminal=", failure.name()]);
        }
        if native.operation == HttpsRequest::ModelPlan
            && let Some((ceiling, generation)) = agent::checkpoint_model_ceiling()
            && generation == status.generation
        {
            print_line(&[
                b"checkpoint_model_token_ceiling=",
                decimal(ceiling, &mut [0; DIGITS]),
            ]);
        }
        if native.operation == HttpsRequest::ModelPlan
            && let Some((usage, generation)) = agent::checkpoint_model_usage()
            && generation == status.generation
        {
            print_line(&[
                b"checkpoint_model_prompt_tokens=",
                decimal(usage.prompt_tokens.into(), &mut [0; DIGITS]),
                b" generated_tokens=",
                decimal(usage.generated_tokens.into(), &mut [0; DIGITS]),
            ]);
        }
        if let Some([tx, rx]) = native.traffic {
            print_line(&[
                b"checkpoint_https_tx_bytes=",
                decimal(tx as usize, &mut [0; DIGITS]),
                b" https_rx_bytes=",
                decimal(rx as usize, &mut [0; DIGITS]),
            ]);
        }
    }
}

fn print_agent_status(agent_handle: Option<usize>) {
    let mut definition = NO_DEFINITION;
    if let Some(handle) = agent_handle
        && let Some((snapshot, pin)) = agent::status_with_definition(handle, &mut definition)
    {
        print_handles(b"agent=", handle, b" goal=", snapshot.goal);
        if let Some(pin) = pin {
            print_line(&[
                b"definition=",
                pin.id.intent.name().as_bytes(),
                b"@",
                decimal(usize::from(pin.id.revision), &mut [0; DIGITS]),
                b" sha256=",
                &hex_digest(pin.sha256),
            ]);
        }
        match snapshot.status {
            GoalStatus::Running { child } if snapshot.suspended => {
                print_handle(b"Suspended child=", child)
            }
            status => print_status(status),
        }
    } else {
        print(b"no current agent\r\n");
    }
}

pub(super) fn hex_digest(hash: &[u8; SHA256_BYTES]) -> [u8; 2 * SHA256_BYTES] {
    let mut text = [0; 2 * SHA256_BYTES];
    for (&byte, pair) in hash.iter().zip(text.chunks_exact_mut(2)) {
        pair[0] = HEX_DIGITS[usize::from(byte >> 4)];
        pair[1] = HEX_DIGITS[usize::from(byte & 15)];
    }
    text
}

pub(super) fn parse_digest(text: &[u8]) -> Option<[u8; SHA256_BYTES]> {
    let mut digest = [0; SHA256_BYTES];
    (super::decode_hex(text, &mut digest)?.len() == SHA256_BYTES).then_some(digest)
}

fn print_status(status: GoalStatus) {
    let (state, child, reason, value): (&[u8], _, &[u8], _) = match status {
        GoalStatus::Ready => return print(b"Ready\r\n"),
        GoalStatus::Running { child } => return print_handle(b"Running child=", child),
        GoalStatus::Completed { child } => (b"Completed child=", child, b" exit=", Some(0)),
        GoalStatus::Failed {
            child,
            kind: CompletionKind::Exited,
            value,
        } => (b"Failed child=", child, b" exit=", value),
        GoalStatus::Failed {
            child,
            kind: CompletionKind::Faulted,
            value,
        } => (b"Failed child=", child, b" scause=", value),
        GoalStatus::Cancelled { child, reason } => {
            match child {
                Some(child) => print_handle(b"Cancelled child=", child),
                None => print(b"Cancelled\r\n"),
            }
            let reason: &[u8] = match reason {
                GoalCancelReason::Unspecified => return,
                GoalCancelReason::Requested => b"requested",
                GoalCancelReason::Deadline => b"deadline",
                GoalCancelReason::CpuBudget => b"cpu-budget",
            };
            return print_line(&[b"reason=", reason]);
        }
        GoalStatus::Failed {
            child,
            kind: CompletionKind::Cancelled,
            ..
        } => {
            return print_handle(b"Cancelled child=", child);
        }
    };
    let value = value.map(hex);
    let detail: &[u8] = value.as_ref().map_or(b"<protected>", |value| value);
    print_line(&[state, &hex(child), reason, detail]);
}
