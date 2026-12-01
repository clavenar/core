mod network;

use clv_abi::agent::{
    AGENT_STATUS_CHECKPOINT, AGENT_STATUS_CHECKPOINT_EXECUTABLE, AGENT_STATUS_CHECKPOINT_NATIVE,
    AgentLaunch, AgentLaunchError, CURRENT_AGENT, CheckpointResumeError, NO_DEFINITION,
    RECV_CHECKPOINT, RECV_PROTECTED, RECV_SHOW_PROTECTED, RESUME_WAIT_FOR_RECEIPT, RUN_CHECKPOINT,
    RUN_HTTPS_PROBE, RUN_MCP_CALL, RUN_MCP_INIT, RUN_MCP_LIST, RUN_PLAN_DEFINITION,
    RUN_PLAN_INTENT, RUN_PROPOSE_REPLACEMENT, RUN_READ_FILE, RUN_REPLY_LIMIT, RUN_STAGE_CREATION,
    RUN_STAGE_DELETION, RUN_STAGE_GRANTED_FILE_PAIR, RUN_STAGE_RENAME, RUN_STAGE_RENAME_PAIR,
    RUN_STAGE_REPLACEMENT, RUN_SUSPENDED, RUN_WASM, RUN_WASM_FILE, RUN_WASM_FILE_METERED,
    RUN_WASM_FILE_WITH_ARGS, RUN_WASM_METERED, RUN_WASM_WITH_ARGS, SHA256_BYTES,
    decode_granted_file_pair, decode_rename_pair,
};
use clv_abi::audit::{
    DelegationDenial, EgressOperation, EncodedDenialSnapshot, EncodedPublicationRecord,
    EncodedPublicationRecordWithDigest, EncodedPublicationRecordWithStager, GOAL_AUDIT_EGRESS,
    GOAL_AUDIT_FILE_GRANTS, GOAL_AUDIT_HTTPS, GOAL_AUDIT_HTTPS_DENIALS, GOAL_AUDIT_REFLEXES,
    PUBLICATION_AUDIT_WITH_DIGEST, PUBLICATION_AUDIT_WITH_STAGER, PublicationAuditView,
    ReadAuditView, ReadLimitScope,
};
use clv_abi::bridge::{BridgeFailure, MAX_FRAME_BYTES, POLL, SUBMIT, SUBMIT_TOOL, WAIT_FOR_REPLY};
use clv_abi::budget::{
    CPU_TIME_NANOSECONDS, CPU_TIME_USAGE, GoalBudgetScope, HTTPS_RX_BUDGET, HTTPS_TX_BUDGET,
    READ_BYTES_BUDGET, REPLACEMENT_BYTES_BUDGET,
};
use clv_abi::goal::{
    APPROVE_GRANTED_BATCH, COMMIT_EXPECTED_DIGEST, CancelResult, DENIAL_WATCH_STATUS,
    DISARM_DENIAL_WATCH, DISCARDED_CREATION, DISCARDED_DELETION, DISCARDED_REPLACEMENT,
    DenialAction, EncodedGoalCreate, FILE_BATCH_DIGEST, FileChange, FileRecipient,
    GOAL_CANCEL_CHECKPOINT, GOAL_STATUS_DURABLE, GOAL_STATUS_DURABLE_DIGEST,
    GOAL_STATUS_GUEST_ONLY, GOAL_STATUS_HTTPS, GOAL_STATUS_HTTPS_FINGERPRINT, GRANT_FILE_CREATION,
    GRANT_FILE_DELETION, GRANT_FILE_REPLACEMENT, GRANT_FILE_REPLACEMENT_LIMIT, GoalCreateRequest,
    GoalMonitorKind, GoalMonitorOptions, PREVIEW_GRANTED_BATCH, PREVIEW_GRANTED_DELETION,
    PREVIEW_GRANTED_RENAME, PREVIEW_GRANTED_REPLACEMENT, READ_GRANTED_ORIGINAL,
    REJECT_GRANTED_BATCH, RENAME_DELEGATION_MAX_BYTES, RENAME_DIFF_HEADER_BYTES,
    RESTART_DENIAL_WATCH, RESTART_FINISH_MONITOR, RenameDelegation, ReviewToken,
    STAGE_FILE_CREATION, STAGE_FILE_DELETION, STAGE_FILE_REPLACEMENT, STAGE_GRANTED_CREATION,
    STAGE_GRANTED_DELETION, STAGE_GRANTED_FILE_PAIR, STAGE_GRANTED_RENAME,
    STAGE_GRANTED_REPLACEMENT, STAGE_PROPOSED_REPLACEMENT, TAKE_DENIAL_WATCH_SUPPRESSED,
    WAIT_DENIAL_WATCH_UPDATE,
};
use clv_abi::tool::{FILE_TOOL_MCP, FILE_TOOL_STDIO, ToolId};
use clv_abi::wasm::READ_VERIFY_WASI_STDIN;
use clv_abi::{
    ABI_VERSION, ChildEvent, FileReadError, NO_CHILD_HANDLE, NO_DIRECTORY_GRANT, OPEN_READ,
    OPEN_WRITE_GUEST_ONLY, OPEN_WRITE_TRUNCATE, PATH_MAX_BYTES, PROBE_ABI_VERSION, PROBE_VALUE,
    PROGRAM_HELLO, PipeStream, Program, READ_CONSOLE_WAIT, READ_SHOW_PROTECTED, READ_VERIFY_SHA256,
    ReplyKind, RequestKind, SPAWN_STDIO, SYS_AGENT_DELEGATE, SYS_AGENT_DELEGATE_WITH_FILE,
    SYS_AGENT_DELEGATE_WITH_FILE_ARG, SYS_AGENT_INVOKE_FILE_TOOL, SYS_AGENT_LAUNCH_SUPERVISOR,
    SYS_AGENT_RESUME, SYS_AGENT_RESUME_GRANTED, SYS_AGENT_RUN, SYS_AGENT_RUN_SUSPENDED,
    SYS_AGENT_RUN_WITH_REPLY_BUDGET, SYS_AGENT_RUN_WITH_REQUEST, SYS_AGENT_STAGE_RENAME,
    SYS_AGENT_STATUS, SYS_AGENT_STATUS_WITH_DEFINITION, SYS_AGENT_SUSPEND, SYS_CHDIR, SYS_CLOSE,
    SYS_EVENT_WAIT, SYS_EXIT, SYS_GETCWD, SYS_GOAL_AUDIT, SYS_GOAL_BUDGET, SYS_GOAL_CANCEL,
    SYS_GOAL_CLOSE, SYS_GOAL_COMMIT, SYS_GOAL_CREATE, SYS_GOAL_DISCARD,
    SYS_GOAL_GRANT_DELEGABLE_FILE, SYS_GOAL_GRANT_FILE, SYS_GOAL_GRANT_FILE_FOR_RENAME,
    SYS_GOAL_GRANT_FILE_TO, SYS_GOAL_GRANT_FILE_TO_WITH_ARG, SYS_GOAL_LAUNCH_OBSERVER,
    SYS_GOAL_LAUNCH_RENAME_REVIEWER, SYS_GOAL_MONITOR, SYS_GOAL_OBSERVE,
    SYS_GOAL_PUBLICATION_DECISIONS_WITH_REVIEWER, SYS_GOAL_READ_AUDIT, SYS_GOAL_RENAME_AUDIT,
    SYS_GOAL_RENAME_DIFF, SYS_GOAL_REPLY_AUDIT, SYS_GOAL_REVIEW_BATCH_GRANTED,
    SYS_GOAL_REVOKE_FILE, SYS_GOAL_RUN, SYS_GOAL_RUN_WITH_REPLY_BUDGET, SYS_GOAL_STAGE_RENAME,
    SYS_GOAL_STATUS, SYS_HOST_BRIDGE, SYS_MESSAGE_RECV, SYS_MESSAGE_SEND, SYS_MKDIR, SYS_NET_FRAME,
    SYS_OPEN, SYS_OPEN_AT, SYS_PIPE_CLOSE, SYS_PIPE_READ, SYS_PIPE_WRITE, SYS_PROBE, SYS_READ,
    SYS_READ_CONSOLE, SYS_READDIR, SYS_REPLY_RECV, SYS_REPLY_SEND, SYS_REQUEST_RECV, SYS_RMDIR,
    SYS_SPAWN, SYS_SPAWN_AT, SYS_SPAWN_AT_WITH_MESSAGE, SYS_SPAWN_REQUEST, SYS_SPAWN_WITH_FILE,
    SYS_SPAWN_WITH_FILE_ARG, SYS_SPAWN_WITH_FILE_PIPE, SYS_SPAWN_WITH_MESSAGE, SYS_TIMER_FIRED,
    SYS_UNLINK, SYS_WAIT, SYS_WRITE, SYS_WRITE_CONSOLE, SYSCALL_ERROR, WAIT_SHOW_PROTECTED,
};
use core::task::Poll;
use sha2::{Digest, Sha256};

use crate::arch::riscv64::trap::TrapFrame;
use crate::console::write_task;
use crate::drivers::uart;
use crate::drivers::virtio::net::{self, NetError, Nic};
use crate::fs::ramfs::{
    FileGrantMode, GrantArgument, GrantReplacement, OpenMode, RamFs, ReadSource, StagedFileChange,
    StagedFileChanges, TaskFs, WRITABLE_FILE_CAPACITY,
};
use crate::ipc::pipe::PipeResult;
use crate::ipc::{Message, MessageKind};
use crate::memory::usercopy::UserMemory;
use crate::scheduler::{
    AgentControlOutcome, AgentRunOptions, DelegationTarget, LaunchScope, Mailbox, ReceiveResult,
    Scheduler, WaitResult,
};

const REG_A0: usize = 10;
const REG_A1: usize = 11;
const REG_A2: usize = 12;
const REG_A3: usize = 13;
const REG_A4: usize = 14;
const REG_A5: usize = 15;
const REG_A7: usize = 17;

pub(crate) enum Outcome {
    Resume { deadline_ns: Option<u64> },
    Exit(usize),
    Wait,
    RestartNetd(NetError),
}

pub(crate) fn dispatch(
    scheduler: &mut Scheduler,
    fs: &mut RamFs,
    nic: &mut Option<Nic>,
    frame: &mut TrapFrame,
) -> Outcome {
    let a0 = frame.registers[REG_A0];
    let a1 = frame.registers[REG_A1];
    let a2 = frame.registers[REG_A2];
    let a3 = frame.registers[REG_A3];
    let number = frame.registers[REG_A7];
    let memory = scheduler.address_space().memory;
    let mut deadline_ns = None;
    frame.registers[REG_A0] = match number {
        SYS_PROBE if a0 == PROBE_ABI_VERSION => {
            frame.registers[REG_A1] = ABI_VERSION.major;
            frame.registers[REG_A2] = ABI_VERSION.minor;
            frame.registers[REG_A3] = ABI_VERSION.patch;
            PROBE_ABI_VERSION
        }
        SYS_PROBE => {
            if scheduler.current_guest_only_launch().is_none() {
                write_task(scheduler.current_id());
                uart::write(b" user probe\r\n");
            }
            PROBE_VALUE
        }
        SYS_EXIT => return Outcome::Exit(a0),
        SYS_WRITE_CONSOLE => {
            if scheduler.record_console_write_denial() {
                SYSCALL_ERROR
            } else {
                write_console(memory, a0, a1)
            }
        }
        SYS_TIMER_FIRED => usize::from(scheduler.timer_fired()),
        SYS_NET_FRAME => match network::dispatch(scheduler, fs, nic.as_mut(), frame) {
            Ok(WaitResult::Blocked) => return Outcome::Wait,
            Ok(WaitResult::Ready(length)) => length,
            Ok(WaitResult::Unavailable) => SYSCALL_ERROR,
            Err(error) if error.requires_restart() => return Outcome::RestartNetd(error),
            Err(error) => {
                net::retire(nic, error);
                SYSCALL_ERROR
            }
        },
        SYS_READ_CONSOLE if scheduler.is_shell() && matches!(a0, 0 | READ_CONSOLE_WAIT) => {
            match uart::read_byte() {
                Some(byte) => usize::from(byte),
                None if a0 == READ_CONSOLE_WAIT => {
                    scheduler.wait_for_console(frame);
                    // The UART asserts RX even if a byte arrived after the empty check.
                    uart::set_receive_interrupt(true);
                    return Outcome::Wait;
                }
                None => SYSCALL_ERROR,
            }
        }
        SYS_OPEN => open_file(scheduler, fs, memory, a0, a1, a2).unwrap_or(SYSCALL_ERROR),
        SYS_OPEN_AT => with_user_path(memory, a1, a2, |path| {
            let allow_protected = scheduler.can_access_protected_names();
            scheduler.task_fs().open_at(fs, a0, path, allow_protected)
        })
        .unwrap_or(SYSCALL_ERROR),
        SYS_READ | SYS_READDIR
            if a3 & !(READ_SHOW_PROTECTED | READ_VERIFY_SHA256 | READ_VERIFY_WASI_STDIN) == 0
                && (a3 & READ_SHOW_PROTECTED == 0 || scheduler.is_shell())
                && (a3 & READ_VERIFY_SHA256 == 0 || number == SYS_READ)
                && (a3 & READ_VERIFY_WASI_STDIN == 0 || a3 & READ_VERIFY_SHA256 != 0)
                && memory.can_write(a1, a2) =>
        {
            let verify = a3 & READ_VERIFY_SHA256 != 0;
            let wasi_stdin = a3 & READ_VERIFY_WASI_STDIN != 0;
            let mut expected = [0; SHA256_BYTES];
            if verify
                && (!memory.copy_from_user(frame.registers[REG_A4], &mut expected)
                    || wasi_stdin && !scheduler.matches_wasi_stdin_pin(&expected))
            {
                SYSCALL_ERROR
            } else {
                let source = match (number, verify) {
                    (SYS_READDIR, _) => ReadSource::Directory,
                    (_, true) => ReadSource::VerifiedFile,
                    _ => ReadSource::File,
                };
                let delivery = scheduler.read_ramfs(
                    fs,
                    source,
                    a0,
                    a2,
                    a3 & READ_SHOW_PROTECTED != 0,
                    |bytes| {
                        if verify {
                            let actual: [u8; SHA256_BYTES] = Sha256::digest(bytes).into();
                            if actual != expected {
                                return Err(FileReadError::DigestMismatch);
                            }
                        }
                        memory
                            .copy_to_user(bytes, a1, a2)
                            .then_some(())
                            .ok_or(FileReadError::Unavailable)
                    },
                );
                if verify && let Ok(bytes) = delivery {
                    scheduler.record_verified_wasm_input(&expected, bytes, wasi_stdin);
                }
                delivery.unwrap_or_else(|error| error as usize)
            }
        }
        SYS_CLOSE => scheduler.task_fs().close(fs, a0).unwrap_or(SYSCALL_ERROR),
        SYS_WRITE => {
            write_file(scheduler.task_fs(), fs, memory, a0, a1, a2).unwrap_or(SYSCALL_ERROR)
        }
        SYS_UNLINK => with_user_path(memory, a0, a1, |path| scheduler.task_fs().unlink(fs, path))
            .unwrap_or(SYSCALL_ERROR),
        SYS_MKDIR => with_user_path(memory, a0, a1, |path| scheduler.task_fs().mkdir(fs, path))
            .unwrap_or(SYSCALL_ERROR),
        SYS_CHDIR => with_user_path(memory, a0, a1, |path| scheduler.task_fs().chdir(fs, path))
            .unwrap_or(SYSCALL_ERROR),
        SYS_GETCWD => scheduler
            .task_fs()
            .getcwd(fs, |path| memory.copy_to_user(path, a0, a1))
            .unwrap_or(SYSCALL_ERROR),
        SYS_RMDIR => with_user_path(memory, a0, a1, |path| scheduler.rmdir(fs, path))
            .unwrap_or(SYSCALL_ERROR),
        SYS_SPAWN => match a1 {
            0 => Some(LaunchScope::Plain),
            SPAWN_STDIO => Some(LaunchScope::Stdio),
            _ => None,
        }
        .and_then(|scope| scheduler.spawn(fs, a0, scope, None))
        .unwrap_or(SYSCALL_ERROR),
        SYS_SPAWN_AT => scheduler
            .spawn(fs, a0, LaunchScope::Directory(a1), None)
            .unwrap_or(SYSCALL_ERROR),
        SYS_SPAWN_WITH_FILE => scheduler
            .spawn(fs, a0, LaunchScope::File(a1), None)
            .unwrap_or(SYSCALL_ERROR),
        SYS_SPAWN_WITH_FILE_ARG => spawn_with_request(
            scheduler,
            fs,
            a0,
            LaunchScope::File(a1),
            RequestKind::Argument,
            a2,
            a3,
        )
        .unwrap_or(SYSCALL_ERROR),
        SYS_SPAWN_WITH_FILE_PIPE => scheduler
            .spawn(fs, a0, LaunchScope::FileWithPipe(a1), None)
            .unwrap_or(SYSCALL_ERROR),
        SYS_GOAL_CREATE => read_goal_create_request(memory, a0, a1)
            .and_then(|request| {
                scheduler.create_goal(request.policy, request.files, request.timeout_ms, fs)
            })
            .map_or(SYSCALL_ERROR, |handle| {
                deadline_ns = scheduler.goal_deadline_ns();
                handle
            }),
        SYS_GOAL_RUN | SYS_GOAL_RUN_WITH_REPLY_BUDGET => {
            let scope = LaunchScope::Goal {
                handle: a0,
                reply_bytes: (number == SYS_GOAL_RUN_WITH_REPLY_BUDGET).then_some(a2),
            };
            scheduler
                .spawn(fs, a1, scope, None)
                .unwrap_or(SYSCALL_ERROR)
        }
        SYS_GOAL_LAUNCH_OBSERVER => spawn_with_request(
            scheduler,
            fs,
            a1,
            LaunchScope::GoalObserver(a0),
            RequestKind::ObserveGoal,
            0,
            0,
        )
        .unwrap_or(SYSCALL_ERROR),
        SYS_GOAL_MONITOR => match a2 {
            0 => GoalMonitorKind::from_register(a1).and_then(|kind| {
                let action = DenialAction::from_register(frame.registers[REG_A4])?;
                let options = GoalMonitorOptions::from_register(frame.registers[REG_A5]);
                scheduler.launch_goal_monitor(a0, kind, a3, action, options)
            }),
            RESTART_FINISH_MONITOR if a1 == 0 && a3 == 0 => scheduler.restart_finish_monitor(a0),
            RESTART_DENIAL_WATCH if a1 == 0 && a3 == 0 => scheduler.restart_denial_watch(a0),
            DISARM_DENIAL_WATCH if a1 == 0 => scheduler.disarm_denial_watch(a0, fs),
            TAKE_DENIAL_WATCH_SUPPRESSED if a1 == 0 => {
                scheduler.take_denial_outcome(a0).map(|outcome| {
                    frame.registers[REG_A1] = outcome.would_revoke_descriptors;
                    frame.registers[REG_A2] = usize::from(outcome.would_discard_rename);
                    outcome.suppressed
                })
            }
            WAIT_DENIAL_WATCH_UPDATE
                if a1 >= size_of::<EncodedDenialSnapshot>() && memory.can_write(a0, a1) =>
            {
                match scheduler
                    .wait_denial_snapshot(frame, |bytes| memory.copy_to_user(bytes, a0, a1))
                {
                    WaitResult::Blocked => return Outcome::Wait,
                    WaitResult::Ready(length) => Some(length),
                    WaitResult::Unavailable => None,
                }
            }
            DENIAL_WATCH_STATUS if a1 == 0 && a3 == 0 => {
                scheduler.denial_watch_status(a0).map(|status| {
                    let (goal, denials, rule, phase) = status.registers();
                    frame.registers[REG_A1] = denials;
                    frame.registers[REG_A2] = rule;
                    frame.registers[REG_A3] = phase;
                    goal
                })
            }
            _ => None,
        }
        .unwrap_or(SYSCALL_ERROR),
        SYS_GOAL_LAUNCH_RENAME_REVIEWER => spawn_with_request(
            scheduler,
            fs,
            if a1 == 0 { Program::Echo as usize } else { a1 },
            LaunchScope::RenameReviewer(a0),
            RequestKind::ReviewRename,
            0,
            0,
        )
        .unwrap_or(SYSCALL_ERROR),
        SYS_GOAL_REVIEW_BATCH_GRANTED if a2 == PREVIEW_GRANTED_BATCH => scheduler
            .preview_granted_rename(|changes, digest| {
                if !memory.can_write(a0, a1) {
                    return None;
                }
                let address = a0.checked_add(digest.len())?;
                let capacity = a1.checked_sub(digest.len())?;
                let (length, entries) = copy_rename_diff(memory, address, capacity, Some(changes))?;
                memory.copy_to_user(digest, a0, digest.len());
                Some((digest.len() + length, entries))
            })
            .map_or(SYSCALL_ERROR, |(count, entries, base)| {
                frame.registers[REG_A1] = entries;
                frame.registers[REG_A2] = base as usize;
                count
            }),
        SYS_GOAL_REVIEW_BATCH_GRANTED if a2 == READ_GRANTED_ORIGINAL => scheduler
            .read_granted_original(fs, a0, |bytes| memory.copy_to_user(bytes, a1, a3))
            .map_or(SYSCALL_ERROR, |(count, base)| {
                frame.registers[REG_A1] = base as usize;
                count
            }),
        SYS_GOAL_REVIEW_BATCH_GRANTED
            if matches!(a2, 0 | APPROVE_GRANTED_BATCH | REJECT_GRANTED_BATCH) =>
        {
            let mut digest = [0; SHA256_BYTES];
            let explicit = a2 != 0;
            if explicit && (a1 != digest.len() || !memory.copy_from_user(a0, &mut digest)) {
                SYSCALL_ERROR
            } else {
                scheduler
                    .review_granted_rename(
                        fs,
                        explicit.then_some((&digest, a2 == APPROVE_GRANTED_BATCH)),
                        |changes| {
                            if explicit {
                                Some((0, 0))
                            } else {
                                copy_rename_diff(memory, a0, a1, Some(changes))
                            }
                        },
                    )
                    .map_or(SYSCALL_ERROR, |(count, entries, verdict)| {
                        frame.registers[REG_A1] = entries;
                        frame.registers[REG_A2] =
                            verdict.map_or_else(|reason| reason as usize, |()| 1);
                        count
                    })
            }
        }
        SYS_GOAL_OBSERVE => scheduler
            .observe_goal(|bytes| memory.copy_to_user(bytes, a0, a1))
            .unwrap_or(SYSCALL_ERROR),
        SYS_GOAL_STAGE_RENAME
            if a2 == 0
                && a3 == 0
                && frame.registers[REG_A4] == STAGE_FILE_DELETION
                && frame.registers[REG_A5] == 0 =>
        {
            scheduler
                .stage_goal_deletion(a0, fs, a1)
                .unwrap_or(SYSCALL_ERROR)
        }
        SYS_GOAL_STAGE_RENAME if a3 == 0 && frame.registers[REG_A4] == STAGE_FILE_REPLACEMENT => {
            scheduler
                .stage_goal_replacement(a0, fs, a1, frame.registers[REG_A5], |contents| {
                    memory.copy_from_user(a2, contents)
                })
                .unwrap_or(SYSCALL_ERROR)
        }
        SYS_GOAL_STAGE_RENAME
            if matches!(
                frame.registers[REG_A4],
                STAGE_FILE_CREATION | GRANT_FILE_CREATION
            ) =>
        {
            let copy = |name: &mut [u8], contents: &mut [u8]| {
                memory.copy_from_user(a1, name)
                    && (contents.is_empty() || memory.copy_from_user(a3, contents))
            };
            let length = frame.registers[REG_A5];
            if frame.registers[REG_A4] == GRANT_FILE_CREATION {
                scheduler.grant_goal_creation(a0, fs, a2, length, copy)
            } else {
                scheduler.stage_goal_creation(a0, fs, a2, length, copy)
            }
            .unwrap_or(SYSCALL_ERROR)
        }
        SYS_GOAL_STAGE_RENAME if frame.registers[REG_A4] == 0 => scheduler
            .stage_goal_rename(a0, fs, a1, a3, |name| memory.copy_from_user(a2, name))
            .unwrap_or(SYSCALL_ERROR),
        SYS_AGENT_STAGE_RENAME
            if matches!(a3, PREVIEW_GRANTED_RENAME | PREVIEW_GRANTED_REPLACEMENT) =>
        {
            scheduler
                .agent_file_change_preview(a0)
                .and_then(|(change, base)| match (a3, change) {
                    (PREVIEW_GRANTED_RENAME, FileChange::Rename(bytes))
                    | (PREVIEW_GRANTED_REPLACEMENT, FileChange::Replace(bytes)) => {
                        Some((bytes, base))
                    }
                    _ => None,
                })
                .filter(|(bytes, _)| {
                    bytes.len() <= a2
                        && (bytes.is_empty() || memory.copy_to_user(bytes, a1, bytes.len()))
                })
                .map_or(SYSCALL_ERROR, |(bytes, base)| {
                    frame.registers[REG_A1] = base as usize;
                    bytes.len()
                })
        }
        SYS_AGENT_STAGE_RENAME if a3 == STAGE_GRANTED_FILE_PAIR => u8::try_from(a2)
            .ok()
            .and_then(|mask| decode_granted_file_pair(&[mask]))
            .and_then(|operations| scheduler.stage_agent_file_pair(fs, [a0, a1], operations))
            .unwrap_or(SYSCALL_ERROR),
        SYS_AGENT_STAGE_RENAME if a3 == STAGE_GRANTED_CREATION && a0 == 0 && a1 == 0 && a2 == 0 => {
            scheduler.stage_agent_creation(fs).unwrap_or(SYSCALL_ERROR)
        }
        SYS_AGENT_STAGE_RENAME if a3 == STAGE_GRANTED_DELETION && a1 == 0 && a2 == 0 => scheduler
            .stage_agent_deletion(fs, a0)
            .unwrap_or(SYSCALL_ERROR),
        SYS_AGENT_STAGE_RENAME if a3 == PREVIEW_GRANTED_DELETION && a1 == 0 && a2 == 0 => scheduler
            .agent_file_change_preview(a0)
            .filter(|(change, _)| matches!(change, FileChange::Delete))
            .map_or(SYSCALL_ERROR, |(_, base)| {
                frame.registers[REG_A1] = base as usize;
                0
            }),
        SYS_AGENT_STAGE_RENAME
            if a3 == STAGE_PROPOSED_REPLACEMENT
                || (a3 == STAGE_GRANTED_REPLACEMENT && a1 == 0 && a2 == 0) =>
        {
            scheduler
                .stage_agent_replacement(
                    fs,
                    a0,
                    (a3 == STAGE_PROPOSED_REPLACEMENT).then_some(a2),
                    |contents| memory.copy_from_user(a1, contents),
                )
                .unwrap_or(SYSCALL_ERROR)
        }
        SYS_AGENT_STAGE_RENAME if a3 == 0 || (a3 == STAGE_GRANTED_RENAME && a1 == 0 && a2 == 0) => {
            scheduler
                .stage_agent_rename(fs, a0, (a3 == 0).then_some(a2), |name| {
                    memory.copy_from_user(a1, name)
                })
                .unwrap_or(SYSCALL_ERROR)
        }
        SYS_GOAL_RENAME_DIFF if a3 <= 1 => scheduler
            .read_goal_diff(a0, a3 == 1, fs, |changes| {
                copy_rename_diff(memory, a1, a2, changes)
            })
            .map_or(SYSCALL_ERROR, |(count, entries, review)| {
                frame.registers[REG_A1] = entries;
                (frame.registers[REG_A2], frame.registers[REG_A3]) = review.registers();
                count
            }),
        SYS_GOAL_RENAME_DIFF if a3 == FILE_BATCH_DIGEST => scheduler
            .read_goal_batch_digest(a0, |digest| memory.copy_to_user(digest, a1, a2))
            .map_or(SYSCALL_ERROR, |(entries, base)| {
                frame.registers[REG_A1] = entries;
                frame.registers[REG_A2] = base as usize;
                SHA256_BYTES
            }),
        SYS_GOAL_COMMIT => {
            let mut digest = [0; SHA256_BYTES];
            let require_digest = frame.registers[REG_A4] == COMMIT_EXPECTED_DIGEST;
            let token = ReviewToken::new(a1).filter(|_| {
                !require_digest || (a3 == digest.len() && memory.copy_from_user(a2, &mut digest))
            });
            match token.map_or(WaitResult::Unavailable, |token| {
                scheduler.commit_goal(a0, token, require_digest.then_some(&digest), fs, frame)
            }) {
                WaitResult::Unavailable => SYSCALL_ERROR,
                WaitResult::Blocked => return Outcome::Wait,
                WaitResult::Ready(outcome) => {
                    let (result, generation, checksum) = outcome.registers();
                    frame.registers[REG_A2] = generation;
                    frame.registers[REG_A3] = checksum;
                    result
                }
            }
        }
        SYS_GOAL_DISCARD => {
            scheduler
                .discard_goal_rename(a0, fs)
                .map_or(SYSCALL_ERROR, |(result, flags)| {
                    frame.registers[REG_A1] = flags;
                    result as usize
                })
        }
        SYS_GOAL_BUDGET => GoalBudgetScope::from_register(a2)
            .and_then(|scope| scheduler.goal_budgets(a0, scope))
            .map_or(SYSCALL_ERROR, |budgets| match a1 {
                HTTPS_TX_BUDGET => {
                    let (flags, remaining, sent) = budgets.https_tx.registers();
                    frame.registers[REG_A1] = remaining;
                    frame.registers[REG_A2] = sent;
                    flags
                }
                HTTPS_RX_BUDGET => {
                    let (flags, remaining, received) = budgets.https_rx.registers();
                    frame.registers[REG_A1] = remaining;
                    frame.registers[REG_A2] = received;
                    flags
                }
                CPU_TIME_USAGE => {
                    let divisor = match a3 {
                        0 => core::time::Duration::from_millis(1).as_nanos() as usize,
                        CPU_TIME_NANOSECONDS => 1,
                        _ => return SYSCALL_ERROR,
                    };
                    frame.registers[REG_A1] = budgets.cpu.limit_ns.unwrap_or(0) / divisor;
                    frame.registers[REG_A2] = budgets.helper_cpu.used_ns / divisor;
                    frame.registers[REG_A3] = budgets.helper_cpu.limit_ns.unwrap_or(0) / divisor;
                    budgets.cpu.used_ns / divisor
                }
                READ_BYTES_BUDGET => {
                    let budget = match a3 {
                        scope if scope == ReadLimitScope::Goal as usize => budgets.read,
                        scope if scope == ReadLimitScope::Helper as usize => budgets.helper_read,
                        _ => return SYSCALL_ERROR,
                    };
                    let (flags, limit, spent) = budget.registers();
                    frame.registers[REG_A1] = limit;
                    frame.registers[REG_A2] = spent;
                    flags
                }
                REPLACEMENT_BYTES_BUDGET => {
                    let (flags, limit, staged) = budgets.replacement.registers();
                    frame.registers[REG_A1] = limit;
                    frame.registers[REG_A2] = staged;
                    flags
                }
                _ => {
                    let (flags, available, reserved, spent) = budgets.reply.registers();
                    frame.registers[REG_A1] = available;
                    frame.registers[REG_A2] = reserved;
                    frame.registers[REG_A3] = spent;
                    flags
                }
            }),
        SYS_GOAL_AUDIT => {
            let copy = |bytes: &[u8]| memory.copy_to_user(bytes, a1, a2);
            let snapshot = match a3 {
                0 => scheduler.goal_delegation_audit(a0, copy),
                GOAL_AUDIT_EGRESS => {
                    let operation = match frame.registers[REG_A4] {
                        0 => Some(None),
                        code => EgressOperation::from_code(code as u64).map(Some),
                    };
                    operation
                        .and_then(|operation| scheduler.goal_egress_audit(a0, operation, copy))
                        .map(|(count, overwritten, total)| {
                            frame.registers[REG_A2] = total;
                            (count, overwritten)
                        })
                }
                GOAL_AUDIT_REFLEXES => scheduler.goal_reflex_audit(a0, copy),
                GOAL_AUDIT_HTTPS => scheduler.goal_https_audit(a0, frame.registers[REG_A4], copy),
                GOAL_AUDIT_HTTPS_DENIALS => {
                    let operation = match frame.registers[REG_A4] {
                        0 => Some(None),
                        code => clv_abi::net::HttpsRequest::from_raw(code - 1).map(Some),
                    };
                    operation
                        .and_then(|operation| scheduler.goal_https_denials(a0, operation, copy))
                        .map(|(count, overwritten, total)| {
                            frame.registers[REG_A2] = total;
                            (count, overwritten)
                        })
                }
                GOAL_AUDIT_FILE_GRANTS if frame.registers[REG_A4] == 0 => {
                    scheduler.goal_file_grant_audit(a0, copy)
                }
                clv_abi::wasm::GOAL_AUDIT_WASM => {
                    scheduler.goal_wasm_audit(a0, frame.registers[REG_A4], copy)
                }
                _ => None,
            };
            write_audit_result(frame, snapshot)
        }
        SYS_GOAL_REPLY_AUDIT => scheduler
            .goal_reply_audit(a0, |bytes| memory.copy_to_user(bytes, a1, a2))
            .map_or(SYSCALL_ERROR, |(count, overwritten, denials)| {
                frame.registers[REG_A1] = overwritten;
                frame.registers[REG_A2] = denials;
                count
            }),
        SYS_GOAL_RENAME_AUDIT => write_audit_result(
            frame,
            scheduler.goal_staging_audit(a0, a3, |bytes| memory.copy_to_user(bytes, a1, a2)),
        ),
        SYS_GOAL_PUBLICATION_DECISIONS_WITH_REVIEWER => {
            let selector = frame.registers[REG_A4];
            let record_bytes = if selector & PUBLICATION_AUDIT_WITH_DIGEST != 0 {
                size_of::<EncodedPublicationRecordWithDigest>()
            } else if selector & PUBLICATION_AUDIT_WITH_STAGER != 0 {
                size_of::<EncodedPublicationRecordWithStager>()
            } else {
                size_of::<EncodedPublicationRecord>()
            };
            PublicationAuditView::from_register(
                selector & !(PUBLICATION_AUDIT_WITH_STAGER | PUBLICATION_AUDIT_WITH_DIGEST),
            )
            .and_then(|view| {
                scheduler.goal_publication_audit(a0, a3, view, record_bytes, |bytes| {
                    memory.copy_to_user(bytes, a1, a2)
                })
            })
            .map_or(SYSCALL_ERROR, |(count, overwritten, reviewer)| {
                frame.registers[REG_A1] = overwritten;
                frame.registers[REG_A2] = reviewer;
                frame.registers[REG_A3] = a0;
                count
            })
        }
        SYS_GOAL_READ_AUDIT => ReadAuditView::from_register(a3)
            .and_then(|view| {
                let selector = match frame.registers[REG_A4] {
                    0 => None,
                    code => Some(
                        GoalMonitorKind::from_register(code)
                            .filter(|kind| kind.is_read_denial_watch())?,
                    ),
                };
                scheduler.goal_read_audit(a0, view, selector, |bytes| {
                    memory.copy_to_user(bytes, a1, a2)
                })
            })
            .map_or(SYSCALL_ERROR, |(count, overwritten, spent, denials)| {
                frame.registers[REG_A1] = overwritten;
                frame.registers[REG_A2] = spent;
                frame.registers[REG_A3] = denials;
                count
            }),
        SYS_GOAL_GRANT_FILE_FOR_RENAME if frame.registers[REG_A4] == GRANT_FILE_REPLACEMENT => {
            GrantReplacement::copy_from(a3, |contents| {
                contents.is_empty() || memory.copy_from_user(a2, contents)
            })
            .and_then(|contents| {
                scheduler.grant_goal_file(a0, a1, FileGrantMode::StageReplacement(contents), fs)
            })
            .map_or(SYSCALL_ERROR, |()| 0)
        }
        SYS_GOAL_GRANT_FILE_FOR_RENAME
            if frame.registers[REG_A4] == GRANT_FILE_REPLACEMENT_LIMIT && a2 == 0 =>
        {
            fs.limited_replacement_grant(a3)
                .and_then(|mode| scheduler.grant_goal_file(a0, a1, mode, fs))
                .map_or(SYSCALL_ERROR, |()| 0)
        }
        SYS_GOAL_GRANT_FILE_FOR_RENAME
            if frame.registers[REG_A4] == GRANT_FILE_DELETION && a2 == 0 && a3 == 0 =>
        {
            scheduler
                .grant_goal_file(a0, a1, fs.deletion_grant(), fs)
                .map_or(SYSCALL_ERROR, |()| 0)
        }
        SYS_GOAL_GRANT_FILE_FOR_RENAME if frame.registers[REG_A4] != 0 => {
            rename_and_delegate_mode(memory, a2, a3, frame.registers[REG_A4])
                .and_then(|mode| scheduler.grant_goal_file(a0, a1, mode, fs))
                .map_or(SYSCALL_ERROR, |()| 0)
        }
        SYS_GOAL_GRANT_FILE | SYS_GOAL_GRANT_DELEGABLE_FILE | SYS_GOAL_GRANT_FILE_FOR_RENAME => {
            let mode = match number {
                SYS_GOAL_GRANT_DELEGABLE_FILE => Some(FileGrantMode::Delegate {
                    recipient: FileRecipient::Any,
                    argument: None,
                }),
                SYS_GOAL_GRANT_FILE_FOR_RENAME if a3 == 0 => {
                    Some(FileGrantMode::StageRename { destination: None })
                }
                SYS_GOAL_GRANT_FILE_FOR_RENAME => {
                    GrantArgument::copy_from(a3, |name| memory.copy_from_user(a2, name)).map(
                        |name| FileGrantMode::StageRename {
                            destination: Some(name),
                        },
                    )
                }
                SYS_GOAL_GRANT_FILE if a2 == clv_abi::goal::GRANT_DIRECTORY => {
                    Some(FileGrantMode::Directory)
                }
                SYS_GOAL_GRANT_FILE if a2 == 0 => Some(FileGrantMode::Read),
                _ => None,
            };
            mode.and_then(|mode| scheduler.grant_goal_file(a0, a1, mode, fs))
                .map_or(SYSCALL_ERROR, |()| 0)
        }
        SYS_GOAL_GRANT_FILE_TO | SYS_GOAL_GRANT_FILE_TO_WITH_ARG => Program::from_raw(a2)
            .and_then(|program| {
                let argument = if number == SYS_GOAL_GRANT_FILE_TO_WITH_ARG {
                    Some(GrantArgument::copy_from(
                        frame.registers[REG_A4],
                        |bytes| memory.copy_from_user(a3, bytes),
                    )?)
                } else {
                    None
                };
                scheduler.grant_goal_file(
                    a0,
                    a1,
                    FileGrantMode::Delegate {
                        recipient: FileRecipient::Program(program),
                        argument,
                    },
                    fs,
                )
            })
            .map_or(SYSCALL_ERROR, |()| 0),
        SYS_GOAL_REVOKE_FILE => {
            scheduler
                .revoke_goal_file(a0, fs)
                .map_or(SYSCALL_ERROR, |(rename_discarded, flags)| {
                    frame.registers[REG_A1] = usize::from(rename_discarded);
                    frame.registers[REG_A2] = flags;
                    0
                })
        }
        SYS_GOAL_STATUS if a1 == GOAL_STATUS_GUEST_ONLY => scheduler
            .goal_guest_only(a0)
            .map_or(SYSCALL_ERROR, usize::from),
        SYS_GOAL_STATUS if a1 == GOAL_STATUS_HTTPS => {
            scheduler
                .goal_https_status(a0)
                .map_or(SYSCALL_ERROR, |(peer, grants, timeout_ms)| {
                    frame.registers[REG_A1] = usize::from(grants);
                    frame.registers[REG_A2] = timeout_ms;
                    peer as usize
                })
        }
        SYS_GOAL_STATUS if a1 == GOAL_STATUS_HTTPS_FINGERPRINT => scheduler
            .goal_https_fingerprint(a0, |digest| memory.copy_to_user(digest, a2, a3))
            .map_or(SYSCALL_ERROR, |()| SHA256_BYTES),
        SYS_GOAL_STATUS if a1 == GOAL_STATUS_DURABLE => {
            if a0 == 0 {
                scheduler
                    .durable_rename_status()
                    .map_or(SYSCALL_ERROR, |status| {
                        let (format, writable, generation, checksum) = status.registers();
                        frame.registers[REG_A3] = checksum;
                        write_status(frame, (format, writable, generation))
                    })
            } else {
                SYSCALL_ERROR
            }
        }
        SYS_GOAL_STATUS if a1 == GOAL_STATUS_DURABLE_DIGEST => {
            if a0 == 0 {
                scheduler
                    .durable_rename_status()
                    .and_then(|status| {
                        let receipt = status.receipt?;
                        let (digest, revision) = fs.durable_batch()?;
                        memory
                            .copy_to_user(digest, a2, a3)
                            .then_some((receipt, revision))
                    })
                    .map_or(SYSCALL_ERROR, |(receipt, revision)| {
                        frame.registers[REG_A3] =
                            revision.map_or(0, |revision| revision.get() as usize);
                        write_status(
                            frame,
                            (
                                SHA256_BYTES,
                                receipt.generation.get() as usize,
                                receipt.checksum as usize,
                            ),
                        )
                    })
            } else {
                SYSCALL_ERROR
            }
        }
        SYS_GOAL_STATUS => scheduler
            .goal_status(a0)
            .map_or(SYSCALL_ERROR, |(status, deadline)| {
                frame.registers[REG_A3] = deadline.register();
                write_status(frame, status.registers())
            }),
        SYS_GOAL_CLOSE => scheduler
            .close_goal(a0, fs)
            .map_or(SYSCALL_ERROR, |result| result as usize),
        SYS_GOAL_CANCEL if a0 == 0 && a1 == GOAL_CANCEL_CHECKPOINT => {
            match scheduler.cancel_recovered_checkpoint() {
                Ok(Poll::Ready(())) => {
                    frame.registers[REG_A1] = 0;
                    CancelResult::Cancelled as usize
                }
                Ok(Poll::Pending) => {
                    scheduler.wait_for_journal_save(frame);
                    return Outcome::Wait;
                }
                Err(error) => {
                    frame.registers[REG_A2] = error as usize;
                    SYSCALL_ERROR
                }
            }
        }
        SYS_GOAL_CANCEL => match scheduler.cancel_goal(a0, fs) {
            Ok(Poll::Ready(outcome)) => {
                frame.registers[REG_A1] = usize::from(outcome.rename_discarded);
                frame.registers[REG_A3] = usize::from(outcome.replacement_discarded)
                    * DISCARDED_REPLACEMENT
                    | usize::from(outcome.creation_discarded) * DISCARDED_CREATION
                    | usize::from(outcome.deletion_discarded) * DISCARDED_DELETION;
                outcome.execution as usize
            }
            Ok(Poll::Pending) => {
                scheduler.wait_for_journal_save(frame);
                return Outcome::Wait;
            }
            Err(error) => {
                frame.registers[REG_A2] = error as usize;
                SYSCALL_ERROR
            }
        },
        SYS_AGENT_RUN
        | SYS_AGENT_RUN_SUSPENDED
        | SYS_AGENT_RUN_WITH_REPLY_BUDGET
        | SYS_AGENT_RUN_WITH_REQUEST
            if number != SYS_AGENT_RUN_WITH_REPLY_BUDGET || a3 <= 1 =>
        {
            let launch = if number == SYS_AGENT_RUN_WITH_REQUEST {
                run_requested_agent(scheduler, fs, frame)
            } else {
                let with_budget = number == SYS_AGENT_RUN_WITH_REPLY_BUDGET;
                scheduler.run_agent(
                    fs,
                    a0,
                    a1,
                    AgentRunOptions {
                        suspended: number == SYS_AGENT_RUN_SUSPENDED || (with_budget && a3 == 1),
                        reply_bytes: with_budget.then_some(a2),
                        ..Default::default()
                    },
                )
            };
            match launch {
                Ok(Poll::Ready(launch)) => write_agent_launch(frame, Ok(launch)),
                Ok(Poll::Pending) => {
                    scheduler.wait_for_journal_save(frame);
                    return Outcome::Wait;
                }
                Err(reason) => write_agent_launch(frame, Err(reason)),
            }
        }
        SYS_HOST_BRIDGE => {
            let result = match a0 {
                SUBMIT | SUBMIT_TOOL if a1 == 0 && a2 == 0 => {
                    scheduler.submit_host_request(a0 == SUBMIT_TOOL)
                }
                POLL if matches!(a3, 0 | WAIT_FOR_REPLY)
                    && a2 == MAX_FRAME_BYTES
                    && memory.can_write(a1, a2) =>
                {
                    let reply =
                        scheduler.poll_host_reply(|bytes| memory.copy_to_user(bytes, a1, a2));
                    if matches!(reply, Ok(0)) && a3 == WAIT_FOR_REPLY {
                        scheduler.wait_for_host_reply(frame);
                        return Outcome::Wait;
                    }
                    reply
                }
                _ => Err(BridgeFailure::Unavailable),
            };
            result.unwrap_or_else(|reason| {
                frame.registers[REG_A1] = reason as usize;
                SYSCALL_ERROR
            })
        }
        SYS_AGENT_DELEGATE
        | SYS_AGENT_DELEGATE_WITH_FILE
        | SYS_AGENT_DELEGATE_WITH_FILE_ARG
        | SYS_AGENT_INVOKE_FILE_TOOL => {
            let file_tool = number == SYS_AGENT_INVOKE_FILE_TOOL;
            let target = if file_tool {
                DelegationTarget::FileTool(ToolId(a1 as u64))
            } else {
                DelegationTarget::Program {
                    selector: a1,
                    with_file: number != SYS_AGENT_DELEGATE,
                }
            };
            let argument = if file_tool || number == SYS_AGENT_DELEGATE_WITH_FILE_ARG {
                let kind = if file_tool {
                    match frame.registers[REG_A5] {
                        0 => Some(RequestKind::Argument),
                        FILE_TOOL_STDIO => Some(RequestKind::FileToolStdio),
                        FILE_TOOL_MCP => Some(RequestKind::FileToolMcp),
                        _ => None,
                    }
                } else {
                    Some(RequestKind::Argument)
                };
                kind.and_then(|kind| copy_request(scheduler, kind, a3, frame.registers[REG_A4]))
                    .map(Some)
                    .ok_or(DelegationDenial::InvalidArgument)
            } else {
                Ok(None)
            };
            scheduler
                .delegate(fs, a0, target, a2, argument)
                .unwrap_or(SYSCALL_ERROR)
        }
        SYS_AGENT_STATUS if a0 == CURRENT_AGENT && a1 == AGENT_STATUS_CHECKPOINT => scheduler
            .checkpoint_status()
            .map_or(SYSCALL_ERROR, |status| {
                let (state, policy, writable, generation) = status.registers();
                frame.registers[REG_A3] = generation;
                write_status(frame, (state, policy, writable))
            }),
        SYS_AGENT_STATUS if a0 == CURRENT_AGENT && a1 == AGENT_STATUS_CHECKPOINT_EXECUTABLE => {
            scheduler
                .checkpoint_executable(|digest| memory.copy_to_user(digest, a2, a3))
                .map_or(SYSCALL_ERROR, |(program, matches, generation)| {
                    frame.registers[REG_A3] = generation as usize;
                    write_status(
                        frame,
                        (SHA256_BYTES, program as usize, usize::from(matches)),
                    )
                })
        }
        SYS_AGENT_STATUS if a0 == CURRENT_AGENT && a1 == AGENT_STATUS_CHECKPOINT_NATIVE => {
            scheduler
                .checkpoint_native()
                .map_or(SYSCALL_ERROR, |status| {
                    let bytes = status.encode();
                    if !memory.copy_to_user(&bytes, a2, a3) {
                        return SYSCALL_ERROR;
                    }
                    frame.registers[REG_A3] = status.generation as usize;
                    write_status(frame, (bytes.len(), status.peer as usize, status.flags()))
                })
        }
        SYS_AGENT_STATUS | SYS_AGENT_STATUS_WITH_DEFINITION => {
            scheduler
                .agent_status(a0)
                .map_or(SYSCALL_ERROR, |(agent, pin)| {
                    if number == SYS_AGENT_STATUS_WITH_DEFINITION
                        && !memory.copy_to_user(pin.unwrap_or(&NO_DEFINITION), a1, a2)
                    {
                        return SYSCALL_ERROR;
                    }
                    frame.registers[REG_A3] = agent.goal;
                    write_status(frame, agent.registers())
                })
        }
        SYS_AGENT_SUSPEND | SYS_AGENT_RESUME => {
            let result = if number == SYS_AGENT_RESUME && !matches!(a1, 0 | RESUME_WAIT_FOR_RECEIPT)
            {
                Err(CheckpointResumeError::Unavailable)
            } else {
                scheduler.control_agent(fs, a0, number == SYS_AGENT_SUSPEND)
            };
            match result {
                Ok(Poll::Ready(AgentControlOutcome::Control(result))) => result as usize,
                Ok(Poll::Ready(AgentControlOutcome::Recovered {
                    goal,
                    launch,
                    program,
                })) => {
                    frame.registers[REG_A2] = goal;
                    frame.registers[REG_A3] = program as usize;
                    write_agent_launch(frame, Ok(launch))
                }
                Ok(Poll::Pending) => {
                    scheduler.wait_for_journal_save(frame);
                    return Outcome::Wait;
                }
                Err(CheckpointResumeError::Waiting) if a1 == RESUME_WAIT_FOR_RECEIPT => {
                    scheduler.wait_for_host_reply(frame);
                    return Outcome::Wait;
                }
                Err(reason) => {
                    frame.registers[REG_A3] = reason as usize;
                    SYSCALL_ERROR
                }
            }
        }
        SYS_AGENT_LAUNCH_SUPERVISOR => spawn_with_request(
            scheduler,
            fs,
            a1,
            LaunchScope::ResumeSupervisor(a0),
            RequestKind::ResumeAgent,
            0,
            0,
        )
        .unwrap_or(SYSCALL_ERROR),
        SYS_AGENT_RESUME_GRANTED => scheduler
            .resume_granted_agent()
            .map_or(SYSCALL_ERROR, |()| 0),
        SYS_PIPE_READ | SYS_PIPE_WRITE
            if (number == SYS_PIPE_READ && memory.can_write(a1, a2))
                || (number == SYS_PIPE_WRITE && memory.can_read(a1, a2)) =>
        {
            let result = if number == SYS_PIPE_READ {
                scheduler.read_pipe(a0, a2, frame, |bytes| memory.copy_to_user(bytes, a1, a2))
            } else {
                scheduler.write_pipe(a0, a2, frame, |bytes| memory.copy_from_user(a1, bytes))
            };
            match result {
                PipeResult::Ready(count) => count,
                PipeResult::Wait => return Outcome::Wait,
                PipeResult::Error => SYSCALL_ERROR,
            }
        }
        SYS_PIPE_CLOSE => {
            if PipeStream::from_register(a1).is_some_and(|stream| scheduler.close_pipe(a0, stream))
            {
                0
            } else {
                SYSCALL_ERROR
            }
        }
        SYS_SPAWN_WITH_MESSAGE => spawn_with_request(
            scheduler,
            fs,
            a0,
            LaunchScope::Plain,
            RequestKind::Echo,
            a1,
            a2,
        )
        .unwrap_or(SYSCALL_ERROR),
        SYS_SPAWN_AT_WITH_MESSAGE => {
            // The original scoped call supplied a path to hello and raw bytes to echo.
            let kind = if a0 == PROGRAM_HELLO {
                RequestKind::ReadFile
            } else {
                RequestKind::Echo
            };
            spawn_with_request(scheduler, fs, a0, LaunchScope::Directory(a1), kind, a2, a3)
                .unwrap_or(SYSCALL_ERROR)
        }
        SYS_SPAWN_REQUEST => {
            let fd = frame.registers[REG_A4];
            let scope = if fd == NO_DIRECTORY_GRANT {
                LaunchScope::Plain
            } else {
                LaunchScope::Directory(fd)
            };
            RequestKind::from_raw(a1)
                .filter(|kind| {
                    matches!(
                        kind,
                        RequestKind::Echo | RequestKind::ReadFile | RequestKind::Argument
                    )
                })
                .and_then(|kind| spawn_with_request(scheduler, fs, a0, scope, kind, a2, a3))
                .unwrap_or(SYSCALL_ERROR)
        }
        SYS_WAIT if matches!(a1, 0 | WAIT_SHOW_PROTECTED) => {
            match scheduler.wait_child(a0, a1 == WAIT_SHOW_PROTECTED, frame) {
                WaitResult::Unavailable => SYSCALL_ERROR,
                WaitResult::Blocked => return Outcome::Wait,
                WaitResult::Ready(completion) => {
                    let (kind, value, protected) = completion.registers();
                    frame.registers[REG_A1] = value;
                    frame.registers[REG_A2] = protected;
                    kind
                }
            }
        }
        SYS_EVENT_WAIT => match scheduler.wait_event(frame) {
            WaitResult::Unavailable => SYSCALL_ERROR,
            WaitResult::Blocked => return Outcome::Wait,
            WaitResult::Ready(ChildEvent::Completed { handle, kind }) => {
                frame.registers[REG_A1] = kind as usize;
                handle
            }
            WaitResult::Ready(ChildEvent::Empty) => {
                frame.registers[REG_A1] = 0;
                NO_CHILD_HANDLE
            }
        },
        SYS_MESSAGE_SEND => scheduler
            .send_reply(None, a1, |bytes| memory.copy_from_user(a0, bytes))
            .unwrap_or(SYSCALL_ERROR),
        SYS_REPLY_SEND => {
            let copy = |bytes: &mut [u8]| memory.copy_from_user(a0, bytes);
            match ReplyKind::from_raw(a2) {
                Some(ReplyKind::DenialAlert) => {
                    if scheduler.wait_for_file_revocation(frame) {
                        return Outcome::Wait;
                    }
                    scheduler.send_denial_alert(fs, a1, copy)
                }
                Some(
                    ReplyKind::GoalObservation
                    | ReplyKind::PublicationObserved
                    | ReplyKind::AgentResumed
                    | ReplyKind::RenameReviewed,
                )
                | None => None,
                Some(kind) => scheduler.send_reply(Some(kind), a1, copy),
            }
            .unwrap_or(SYSCALL_ERROR)
        }
        SYS_REPLY_RECV
            if a3 & !RECV_SHOW_PROTECTED == RECV_CHECKPOINT && memory.can_write(a0, a1) =>
        {
            let program = if a2 == NO_CHILD_HANDLE {
                Some(None)
            } else {
                Program::from_raw(a2 - 1).map(Some)
            };
            program
                .and_then(|program| scheduler.checkpoint_reply(program))
                .map_or(SYSCALL_ERROR, |(reply, guest_only)| {
                    if guest_only && a3 & RECV_SHOW_PROTECTED == 0 {
                        return RECV_PROTECTED;
                    }
                    if !memory.copy_to_user(reply.bytes, a0, a1) {
                        return SYSCALL_ERROR;
                    }
                    frame.registers[REG_A1] = reply.read_spent;
                    frame.registers[REG_A2] = reply.reply_spent;
                    frame.registers[REG_A3] = reply.metadata();
                    reply.bytes.len()
                })
        }
        SYS_MESSAGE_RECV | SYS_REQUEST_RECV | SYS_REPLY_RECV
            if (a1 > 0 || number == SYS_REPLY_RECV)
                && (number != SYS_REPLY_RECV
                    || a3 == 0
                    || (a3 == RECV_SHOW_PROTECTED && scheduler.is_shell()))
                && memory.can_write(a0, a1) =>
        {
            let legacy = number == SYS_MESSAGE_RECV;
            let mailbox = match number {
                SYS_REQUEST_RECV => Mailbox::LaunchRequest,
                SYS_MESSAGE_RECV if a2 == NO_CHILD_HANDLE => Mailbox::LaunchRequest,
                _ => Mailbox::ChildReply {
                    handle: a2,
                    show_protected: number == SYS_REPLY_RECV && a3 == RECV_SHOW_PROTECTED,
                },
            };
            match scheduler.receive_message(mailbox, legacy, frame, |bytes| {
                memory.copy_to_user(bytes, a0, a1)
            }) {
                ReceiveResult::Error => SYSCALL_ERROR,
                ReceiveResult::Blocked => return Outcome::Wait,
                ReceiveResult::Protected if legacy => SYSCALL_ERROR,
                ReceiveResult::Protected => RECV_PROTECTED,
                ReceiveResult::Ready {
                    length,
                    sender,
                    tag,
                } => {
                    frame.registers[REG_A1] = sender;
                    if !legacy {
                        frame.registers[REG_A2] = tag;
                    }
                    length
                }
            }
        }
        _ => SYSCALL_ERROR,
    };
    // ECALL is a 32-bit instruction, including on cores with compressed code.
    frame.sepc += 4;
    Outcome::Resume { deadline_ns }
}

fn copy_rename_diff(
    memory: UserMemory,
    destination: usize,
    capacity: usize,
    changes: Option<&StagedFileChanges>,
) -> Option<(usize, usize)> {
    let entries = || {
        changes
            .into_iter()
            .flat_map(StagedFileChanges::iter)
            .map(StagedFileChange::diff)
    };
    let length: usize = entries()
        .map(|diff| RENAME_DIFF_HEADER_BYTES + diff.source.len() + diff.payload().len())
        .sum();
    if length > capacity || !memory.can_write(destination, capacity) {
        return None;
    }
    // The entire destination has been checked before the first write.
    let mut address = destination;
    for diff in entries() {
        for bytes in [&diff.header()[..], diff.source, diff.payload()] {
            memory.copy_to_user(bytes, address, bytes.len());
            address += bytes.len();
        }
    }
    Some((length, changes.map_or(0, StagedFileChanges::len)))
}

fn write_audit_result(frame: &mut TrapFrame, snapshot: Option<(usize, usize)>) -> usize {
    snapshot.map_or(SYSCALL_ERROR, |(count, overwritten)| {
        frame.registers[REG_A1] = overwritten;
        count
    })
}

fn write_status(frame: &mut TrapFrame, (state, child, value): (usize, usize, usize)) -> usize {
    frame.registers[REG_A1] = child;
    frame.registers[REG_A2] = value;
    state
}

fn write_agent_launch(
    frame: &mut TrapFrame,
    launch: Result<AgentLaunch, AgentLaunchError>,
) -> usize {
    match launch {
        Ok(launch) => {
            frame.registers[REG_A1] = launch.child;
            launch.agent
        }
        Err(reason) => {
            frame.registers[REG_A1] = reason as usize;
            SYSCALL_ERROR
        }
    }
}

fn run_requested_agent(
    scheduler: &mut Scheduler,
    fs: &mut RamFs,
    frame: &TrapFrame,
) -> Result<Poll<AgentLaunch>, AgentLaunchError> {
    let goal = frame.registers[REG_A0];
    let program = frame.registers[REG_A1];
    let flags = frame.registers[REG_A2];
    let checkpoint = flags & RUN_CHECKPOINT != 0;
    if checkpoint && let Some(saving) = scheduler.collect_checkpoint_launch(goal, fs) {
        // The saved ecall already admitted the child and reserved its budget.
        return Ok(saving);
    }

    let length = frame.registers[REG_A5];
    let hello_or_external = program == PROGRAM_HELLO
        || Program::from_raw(program).is_some_and(|program| program.external_slot().is_some());
    let empty_agent_request = hello_or_external && length == 0;
    let kind = match flags & !(RUN_SUSPENDED | RUN_REPLY_LIMIT | RUN_CHECKPOINT) {
        0 => RequestKind::DelegateWithFile,
        RUN_PLAN_INTENT => RequestKind::PlanIntent,
        RUN_PLAN_DEFINITION => RequestKind::PlanDefinition,
        RUN_STAGE_RENAME => RequestKind::StageRename,
        RUN_STAGE_RENAME_PAIR => RequestKind::StageRenamePair,
        RUN_STAGE_REPLACEMENT if empty_agent_request => RequestKind::StageReplacement,
        RUN_PROPOSE_REPLACEMENT if hello_or_external => RequestKind::ProposeReplacement,
        RUN_STAGE_GRANTED_FILE_PAIR if hello_or_external => RequestKind::StageGrantedFilePair,
        RUN_STAGE_CREATION if empty_agent_request => RequestKind::StageCreation,
        RUN_STAGE_DELETION if empty_agent_request => RequestKind::StageDeletion,
        RUN_READ_FILE if hello_or_external && (1..=clv_abi::PATH_MAX_BYTES).contains(&length) => {
            RequestKind::ReadFile
        }
        RUN_WASM if hello_or_external => RequestKind::Wasm,
        RUN_WASM_FILE if hello_or_external => RequestKind::WasmFile,
        RUN_WASM_WITH_ARGS if hello_or_external => RequestKind::WasmWithArgs,
        RUN_WASM_FILE_WITH_ARGS if hello_or_external => RequestKind::WasmFileWithArgs,
        RUN_WASM_METERED if hello_or_external => RequestKind::WasmMetered,
        RUN_WASM_FILE_METERED if hello_or_external => RequestKind::WasmFileMetered,
        RUN_HTTPS_PROBE if empty_agent_request => RequestKind::HttpsProbe,
        RUN_MCP_INIT if empty_agent_request => RequestKind::McpInit,
        RUN_MCP_LIST if empty_agent_request => RequestKind::McpList,
        RUN_MCP_CALL
            if hello_or_external && (length == 0 || checkpoint && length == size_of::<u64>()) =>
        {
            RequestKind::McpCall
        }
        _ => return Err(AgentLaunchError::Unavailable),
    };
    let address = frame.registers[REG_A4];
    let (replace_checkpoint_generation, request_length) =
        if kind == RequestKind::McpCall && length != 0 {
            let mut bytes = [0; size_of::<u64>()];
            if !scheduler
                .address_space()
                .memory
                .copy_from_user(address, &mut bytes)
            {
                return Err(AgentLaunchError::Unavailable);
            }
            (Some(u64::from_le_bytes(bytes)), 0)
        } else {
            (None, length)
        };
    let request = copy_request(scheduler, kind, address, request_length)
        .filter(|request| match kind {
            RequestKind::StageRenamePair => decode_rename_pair(request.bytes(false)).is_some(),
            RequestKind::WasmWithArgs | RequestKind::WasmFileWithArgs => {
                clv_abi::wasm::Arguments::decode(request.bytes(false)).is_some()
            }
            RequestKind::WasmMetered | RequestKind::WasmFileMetered => {
                clv_abi::wasm::Metered::decode(request.bytes(false)).is_some_and(|(metered, _)| {
                    kind == RequestKind::WasmFileMetered
                        || (metered.expected_sha256.is_none() && metered.stdin_path.is_none())
                })
            }
            _ => true,
        })
        .ok_or(AgentLaunchError::Unavailable)?;
    scheduler.run_agent(
        fs,
        goal,
        program,
        AgentRunOptions {
            suspended: flags & RUN_SUSPENDED != 0,
            reply_bytes: (flags & RUN_REPLY_LIMIT != 0).then_some(frame.registers[REG_A3]),
            request: Some(request),
            checkpoint,
            replace_checkpoint_generation,
        },
    )
}

fn rename_and_delegate_mode(
    memory: UserMemory,
    address: usize,
    length: usize,
    selector: usize,
) -> Option<FileGrantMode> {
    let recipient = Program::from_raw(selector.checked_sub(1)?)?;
    let mut buffer = [0; RENAME_DELEGATION_MAX_BYTES];
    let bytes = buffer.get_mut(..length)?;
    if !memory.copy_from_user(address, bytes) {
        return None;
    }
    let request = RenameDelegation::decode(bytes)?;
    Some(FileGrantMode::StageRenameAndDelegate {
        destination: GrantArgument::from_bytes(request.destination)?,
        recipient,
        argument: GrantArgument::from_bytes(request.argument)?,
    })
}

fn spawn_with_request(
    scheduler: &mut Scheduler,
    fs: &mut RamFs,
    program: usize,
    scope: LaunchScope,
    kind: RequestKind,
    address: usize,
    length: usize,
) -> Option<usize> {
    let request = copy_request(scheduler, kind, address, length)?;
    scheduler.spawn(fs, program, scope, Some(request))
}

fn copy_request(
    scheduler: &Scheduler,
    kind: RequestKind,
    address: usize,
    length: usize,
) -> Option<Message> {
    let memory = scheduler.address_space().memory;
    Message::new(
        scheduler.current_id(),
        MessageKind::Request(kind),
        length,
        |bytes| memory.copy_from_user(address, bytes),
    )
}

fn read_goal_create_request(
    memory: UserMemory,
    address: usize,
    length: usize,
) -> Option<GoalCreateRequest> {
    let mut words: EncodedGoalCreate = [[0; 8]; _];
    let words = words.get_mut(..length / size_of::<[u8; 8]>())?;
    let bytes = words.as_flattened_mut();
    if length != bytes.len() || !memory.copy_from_user(address, bytes) {
        return None;
    }
    GoalCreateRequest::decode(words)
}

fn open_file(
    scheduler: &mut Scheduler,
    fs: &mut RamFs,
    memory: UserMemory,
    address: usize,
    length: usize,
    mode: usize,
) -> Option<usize> {
    let mode = match mode {
        OPEN_READ => OpenMode::Read,
        OPEN_WRITE_TRUNCATE => OpenMode::WriteTruncate { guest_only: false },
        OPEN_WRITE_GUEST_ONLY if scheduler.is_shell() => {
            OpenMode::WriteTruncate { guest_only: true }
        }
        _ => return None,
    };
    with_user_path(memory, address, length, |path| {
        let allow_protected = scheduler.can_access_protected_names();
        scheduler.task_fs().open(fs, path, mode, allow_protected)
    })
}

fn with_user_path(
    memory: UserMemory,
    address: usize,
    length: usize,
    operation: impl FnOnce(&[u8]) -> Option<usize>,
) -> Option<usize> {
    let mut buffer = [0; PATH_MAX_BYTES];
    let path = buffer.get_mut(..length)?;
    if !memory.copy_from_user(address, path) {
        return None;
    }
    operation(path)
}

fn write_file(
    task_fs: &mut TaskFs,
    fs: &mut RamFs,
    memory: UserMemory,
    fd: usize,
    address: usize,
    length: usize,
) -> Option<usize> {
    let mut buffer = [0; WRITABLE_FILE_CAPACITY];
    let bytes = buffer.get_mut(..length)?;
    if !memory.copy_from_user(address, bytes) {
        return None;
    }
    task_fs.write(fs, fd, bytes)
}

fn write_console(memory: UserMemory, address: usize, length: usize) -> usize {
    let mut buffer = [0; clv_abi::CONSOLE_WRITE_MAX_BYTES];
    let Some(bytes) = buffer.get_mut(..length) else {
        return SYSCALL_ERROR;
    };
    if !memory.copy_from_user(address, bytes) {
        return SYSCALL_ERROR;
    }

    uart::write(bytes);
    length
}
