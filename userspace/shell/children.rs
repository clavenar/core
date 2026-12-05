use clv::{ChildCancelReason, ChildReply, ChildStatus, ReceiveError, agent, pipe, print};
use clv_abi::audit::EgressOperation;
use clv_abi::bridge::BridgeFailure;
use clv_abi::goal::{
    DenialAction, DenialWatchMetrics, DenialWatchPhase, GoalMonitorKind, GoalMonitorOptions,
    MAX_DENIAL_THRESHOLD,
};
use clv_abi::net::HttpsRequest;
use clv_abi::{
    ChildEvent, CompletionKind, MESSAGE_MAX_BYTES, NO_CHILD_HANDLE, OPEN_READ, PIPE_CAPACITY,
    PROGRAM_HELLO, PROGRAMS, Program, ReplyKind, RequestKind, SPAWN_READ_HANDLE_LIMIT,
    WaitCompletion,
};

use super::{
    command::GoalFlag,
    decode_hex,
    files::OpenHandle,
    goal::{
        CurrentGoal, DIGITS, GoalCommand, GoalOptions, ReplayTarget, decimal, denial_watch_label,
        print_denial_watch_status, replay_denials,
    },
    help::Entry,
    hex, number, print_handle, print_line, split_literal, split_show_protected, split_word,
};

fn print_denial_watch_metrics(metrics: DenialWatchMetrics) {
    print_line(&[
        b"watch wakeups=",
        decimal(usize::from(metrics.wakeups), &mut [0; DIGITS]),
        b" samples=",
        decimal(usize::from(metrics.samples), &mut [0; DIGITS]),
    ]);
}

pub(super) struct Children {
    handles: [usize; PROGRAMS.len()],
    echo_report_handle: usize,
    monitor: Option<GoalMonitor>,
    last_closed_replay: Option<ReplayTarget>,
}

pub(super) enum ReviewFailure {
    Unavailable,
    TimedOut,
}

struct GoalMonitor {
    handle: usize,
    kind: GoalMonitorKind,
    collected: bool,
    restart: Option<MonitorRestart>,
}

enum MonitorRestart {
    Finish { goal: usize, attempted: bool },
    DenialWatch,
}

struct Helper<'a> {
    program: Program,
    reply_bytes: usize,
    with_file: bool,
    argument: Option<&'a [u8]>,
}

impl<'a> Helper<'a> {
    fn parse(arguments: &'a [u8]) -> Option<Self> {
        let (options, rest) = GoalOptions::parse(arguments, GoalCommand::AgentDelegate)?;
        let (name, args) = split_word(rest);
        let program = Program::named(name)?;
        let argument = match (program, options.with_file, args) {
            (Program::Grep, true, _) => {
                let (pattern, b"") = grep_pattern(args)? else {
                    return None;
                };
                Some(pattern)
            }
            (Program::Grep, false, _) => return None,
            (_, _, b"") => None,
            _ => return None,
        };
        Some(Self {
            program,
            reply_bytes: options.reply_bytes?,
            with_file: options.with_file,
            argument,
        })
    }

    fn file_request(&self) -> Option<agent::FileDelegation<'a>> {
        Some(agent::FileDelegation {
            program: self.program,
            reply_bytes: self.reply_bytes,
            argument: self.argument?,
        })
    }
}

impl Children {
    pub(super) fn new() -> Self {
        Self {
            handles: [NO_CHILD_HANDLE; PROGRAMS.len()],
            echo_report_handle: NO_CHILD_HANDLE,
            monitor: None,
            last_closed_replay: None,
        }
    }

    pub(super) fn remember_closed_goal(&mut self, goal: &CurrentGoal) {
        self.last_closed_replay = Some(goal.replay_target());
    }

    pub(super) fn last_closed_goal(&self) -> Option<ReplayTarget> {
        self.last_closed_replay
    }

    fn collect_reply(&mut self, program: Program, handle: usize) {
        self.handles[program as usize] = handle;
        print_reply(handle, false);
    }

    pub(super) fn run(&mut self, arguments: &[u8]) {
        let (name, directory) = split_word(arguments);
        match Program::named(name) {
            Some(program) if directory.is_empty() => {
                if let Some(handle) = clv::spawn(program as usize, None, None) {
                    self.handles[program as usize] = handle;
                } else {
                    print(name);
                    print(if program.external_slot().is_some() {
                        b" could not start\r\n"
                    } else {
                        b" is already running\r\n"
                    });
                }
            }
            Some(Program::Hello) => {
                if let Some(handle) = spawn_scoped(Program::Hello, directory, |program, fd| {
                    clv::spawn(program, Some(fd), None)
                }) {
                    self.handles[PROGRAM_HELLO] = handle;
                }
            }
            Some(program) if program.external_slot().is_some() => {
                if let Some((handle, _)) = spawn_read_paths(program, directory, false) {
                    self.handles[program as usize] = handle;
                }
            }
            _ => Entry::Run.usage(),
        }
    }

    // Keep goal option parsing off the shell command loop's stack frame.
    #[inline(never)]
    pub(super) fn run_in_goal(&mut self, goal: Option<usize>, arguments: &[u8]) {
        let Some((options, program, b"")) = goal_program(arguments, GoalCommand::Run) else {
            return Entry::GoalRun.usage();
        };
        let Some(goal) = goal else {
            return print(b"no current goal\r\n");
        };
        let result = match options.reply_bytes {
            Some(bytes) => clv::goal::run_with_reply_budget(goal, program as usize, bytes),
            None => clv::goal::run(goal, program as usize),
        };
        if let Some(handle) = result {
            self.handles[program as usize] = handle;
            print_handle(b"goal child=", handle);
        } else {
            print(b"cannot start goal child\r\n");
        }
    }

    // Keep monitor option parsing off the shell command loop's stack frame.
    #[inline(never)]
    pub(super) fn observe_goal(&mut self, goal: Option<&CurrentGoal>, arguments: &[u8]) {
        let monitor = match split_word(arguments) {
            (b"--collect", b"--metrics") => return self.collect_goal_monitor(true),
            (b"--collect", b"") => return self.collect_goal_monitor(false),
            (b"--metrics", b"") => return self.denial_watch_metrics(),
            (b"--status", b"") => return self.denial_watch_status(),
            (b"--disarm", b"") => return self.disarm_denial_watch(),
            (b"--on-finish", arguments) => {
                let restart_once = match split_word(arguments) {
                    (b"echo", b"") => false,
                    (b"echo", b"--restart-once") => true,
                    _ => return Entry::GoalObserve.usage(),
                };
                Some((
                    GoalMonitorKind::Finish,
                    0,
                    DenialAction::Notify,
                    GoalMonitorOptions {
                        restart_once,
                        timeout_ms: None,
                    },
                ))
            }
            (b"--on-publication", b"echo") => Some((
                GoalMonitorKind::Publication,
                0,
                DenialAction::Notify,
                GoalMonitorOptions::default(),
            )),
            (
                trigger @ (b"--on-read-denial"
                | b"--on-read-budget-denial"
                | b"--on-reply-budget-denial"
                | b"--on-egress-denial"
                | b"--on-https-denial"
                | b"--on-file-stage-denial"
                | b"--replay-read-scope"
                | b"--replay-read-budget"
                | b"--replay-reply-budget"
                | b"--replay-egress"
                | b"--replay-https"
                | b"--replay-file-stage"),
                arguments,
            ) => {
                let replay = matches!(
                    trigger,
                    b"--replay-read-scope"
                        | b"--replay-read-budget"
                        | b"--replay-reply-budget"
                        | b"--replay-egress"
                        | b"--replay-https"
                        | b"--replay-file-stage"
                );
                let mut options = if replay {
                    arguments
                } else {
                    let (b"echo", options) = split_word(arguments) else {
                        return Entry::GoalObserve.usage();
                    };
                    options
                };
                let mut kind = match trigger {
                    b"--on-read-denial" | b"--replay-read-scope" => GoalMonitorKind::ReadDenial,
                    b"--on-reply-budget-denial" | b"--replay-reply-budget" => {
                        GoalMonitorKind::ReplyBudgetDenial
                    }
                    b"--on-egress-denial" | b"--replay-egress" => {
                        GoalMonitorKind::EgressDenial(None)
                    }
                    b"--on-file-stage-denial" | b"--replay-file-stage" => {
                        GoalMonitorKind::FileStageDenial
                    }
                    b"--on-https-denial" | b"--replay-https" => GoalMonitorKind::HttpsDenial(None),
                    _ => GoalMonitorKind::ReadBudgetDenial,
                };
                let mut threshold = None;
                let mut last_closed = false;
                let mut action = DenialAction::Notify;
                let mut dry_run = false;
                let mut monitor_options = GoalMonitorOptions::default();
                while !options.is_empty() {
                    let (flag, rest) = split_word(options);
                    options = rest;
                    match flag {
                        b"--after-denials" if threshold.is_none() => {
                            let (digits, rest) = split_word(options);
                            let Some(value) = number(digits)
                                .filter(|value| (1..=MAX_DENIAL_THRESHOLD).contains(value))
                            else {
                                return print(b"--after-denials must be between 1 and 16\r\n");
                            };
                            threshold = Some(value);
                            options = rest;
                        }
                        b"--limit" if kind == GoalMonitorKind::ReadBudgetDenial => {
                            let (limit, rest) = split_word(options);
                            kind = match limit {
                                b"goal" => GoalMonitorKind::GoalReadBudgetDenial,
                                b"helper" => GoalMonitorKind::HelperReadBudgetDenial,
                                _ => return print(b"--limit must be goal or helper\r\n"),
                            };
                            options = rest;
                        }
                        b"--operation" if kind == GoalMonitorKind::EgressDenial(None) => {
                            let (name, rest) = split_word(options);
                            let Some(operation) = EgressOperation::named(name) else {
                                return print(b"unknown egress operation\r\n");
                            };
                            kind = GoalMonitorKind::EgressDenial(Some(operation));
                            options = rest;
                        }
                        b"--operation" if kind == GoalMonitorKind::HttpsDenial(None) => {
                            let (name, rest) = split_word(options);
                            let Some(operation) = HttpsRequest::ALL
                                .into_iter()
                                .find(|&operation| EgressOperation::from(operation).name() == name)
                            else {
                                return print(b"unknown HTTPS operation\r\n");
                            };
                            kind = GoalMonitorKind::HttpsDenial(Some(operation));
                            options = rest;
                        }
                        b"--last-closed" if replay && !last_closed => last_closed = true,
                        _ if replay => return Entry::GoalObserve.usage(),
                        b"--revoke-file"
                            if kind.permits_file_revocation() && action == DenialAction::Notify =>
                        {
                            action = DenialAction::RevokeFile;
                        }
                        b"--dry-run" if kind.permits_file_revocation() && !dry_run => {
                            dry_run = true
                        }
                        b"--restart-once" if !monitor_options.restart_once => {
                            monitor_options.restart_once = true;
                        }
                        b"--timeout-ms" if monitor_options.timeout_ms.is_none() => {
                            let (digits, rest) = split_word(options);
                            let Some(value) = number(digits).filter(|value| *value != 0) else {
                                return print(
                                    b"--timeout-ms requires a positive millisecond count\r\n",
                                );
                            };
                            monitor_options.timeout_ms = Some(value);
                            options = rest;
                        }
                        _ => return Entry::GoalObserve.usage(),
                    }
                }
                let threshold = threshold.unwrap_or(1);
                if replay {
                    let target = if last_closed {
                        self.last_closed_replay
                    } else {
                        goal.map(CurrentGoal::replay_target)
                    };
                    let Some(target) = target else {
                        return print(if last_closed {
                            b"no closed goal to replay\r\n"
                        } else {
                            b"no current goal\r\n"
                        });
                    };
                    return replay_denials(target, kind, threshold);
                }
                if dry_run {
                    if action != DenialAction::RevokeFile {
                        return print(b"--dry-run requires --revoke-file\r\n");
                    }
                    action = DenialAction::PreviewRevokeFile;
                }
                Some((kind, threshold, action, monitor_options))
            }
            (b"echo", b"") => None,
            _ => return Entry::GoalObserve.usage(),
        };
        let Some(goal) = goal.map(|goal| goal.handle) else {
            return print(b"no current goal\r\n");
        };
        if let Some((monitor, threshold, action, options)) = monitor {
            let denial_watch = monitor.is_denial_watch();
            let Some(handle) = clv::goal::launch_goal_monitor_with_options(
                goal,
                monitor,
                threshold,
                action,
                GoalMonitorOptions {
                    restart_once: options.restart_once && denial_watch,
                    ..options
                },
            ) else {
                return print(b"cannot start goal monitor\r\n");
            };
            self.monitor = Some(GoalMonitor {
                handle,
                kind: monitor,
                collected: false,
                restart: options.restart_once.then_some(if denial_watch {
                    MonitorRestart::DenialWatch
                } else {
                    MonitorRestart::Finish {
                        goal,
                        attempted: false,
                    }
                }),
            });
            return print_handle(b"goal monitor=", handle);
        }
        let Some(handle) = clv::goal::launch_observer(goal, Program::Echo) else {
            return print(b"cannot start goal observer\r\n");
        };
        if !self.collect_echo_report(handle, ReplyKind::GoalObservation) {
            print(b"goal observation unavailable\r\n");
        }
    }

    fn denial_watch_metrics(&self) {
        let metrics = self
            .monitor
            .as_ref()
            .filter(|monitor| !monitor.collected)
            .and_then(|monitor| clv::goal::denial_watch_metrics(monitor.handle));
        let Some(metrics) = metrics else {
            return print(b"no denial watch metrics\r\n");
        };
        print_denial_watch_metrics(metrics);
    }

    fn denial_watch_status(&self) {
        let monitor = self.monitor.as_ref();
        let status = monitor
            .filter(|monitor| !monitor.collected)
            .and_then(|monitor| clv::goal::denial_watch_status(monitor.handle));
        match status {
            Some(status) => print_denial_watch_status(status),
            None => {
                let kind = monitor.map_or(GoalMonitorKind::ReadDenial, |monitor| monitor.kind);
                print_line(&[b"no ", denial_watch_label(kind)]);
            }
        }
    }

    fn disarm_denial_watch(&mut self) {
        let Some(monitor) = self.monitor.as_mut() else {
            return print(b"no armed read-denial watch\r\n");
        };
        let label = denial_watch_label(monitor.kind);
        if monitor.collected
            || !monitor.kind.is_denial_watch()
            || !clv::goal::disarm_denial_watch(monitor.handle)
        {
            return print_line(&[b"no armed ", label]);
        }
        let _ = clv::wait(monitor.handle);
        monitor.collected = true;
        print_line(&[label, b" disarmed"]);
    }

    fn collect_goal_monitor(&mut self, include_metrics: bool) {
        let Some(monitor) = self.monitor.as_mut().filter(|monitor| !monitor.collected) else {
            return print(b"no goal monitor to collect\r\n");
        };
        let reply_kind = match monitor.kind {
            GoalMonitorKind::Finish => ReplyKind::GoalObservation,
            GoalMonitorKind::Publication => ReplyKind::PublicationObserved,
            GoalMonitorKind::ReadDenial
            | GoalMonitorKind::ReadBudgetDenial
            | GoalMonitorKind::GoalReadBudgetDenial
            | GoalMonitorKind::HelperReadBudgetDenial
            | GoalMonitorKind::ReplyBudgetDenial
            | GoalMonitorKind::EgressDenial(_)
            | GoalMonitorKind::HttpsDenial(_)
            | GoalMonitorKind::FileStageDenial => ReplyKind::DenialAlert,
        };
        let denial_watch = monitor.kind.is_denial_watch();
        let mut buffer = [0; MESSAGE_MAX_BYTES];
        loop {
            let Some(status) = clv::wait(monitor.handle) else {
                return print(b"pending\r\n");
            };
            monitor.collected = true;
            let reply = clv::receive_reply(monitor.handle, &mut buffer);
            let fault = match status {
                ChildStatus::Faulted(cause) if denial_watch || monitor.restart.is_some() => {
                    Some(cause)
                }
                _ => None,
            };
            if let Some(ChildReply::Received { kind, bytes, .. }) = reply
                && kind == reply_kind
                && (matches!(status, ChildStatus::Exited(0)) || fault.is_some())
            {
                let metrics = if include_metrics && denial_watch {
                    clv::goal::denial_watch_metrics(monitor.handle)
                } else {
                    None
                };
                display_reply(monitor.handle, kind, bytes);
                if let Some(metrics) = metrics {
                    print_denial_watch_metrics(metrics);
                }
                // An accepted denial alert survives a later monitor fault.
                if !denial_watch || fault.is_none() {
                    return;
                }
            }
            if let Some(cause) = fault
                && let Some(restart) = &mut monitor.restart
                && matches!(reply, Some(ChildReply::Empty))
            {
                let replacement = match restart {
                    MonitorRestart::DenialWatch => clv::goal::restart_denial_watch(monitor.handle),
                    MonitorRestart::Finish { goal, attempted } if !*attempted => {
                        *attempted = true;
                        clv::goal::restart_finish_monitor(*goal)
                    }
                    MonitorRestart::Finish { .. } => None,
                };
                if let Some(replacement) = replacement {
                    print_line(&[
                        b"goal monitor=",
                        &hex(monitor.handle),
                        b" faulted scause=",
                        &hex(cause),
                        b" restarted as ",
                        &hex(replacement),
                    ]);
                    monitor.handle = replacement;
                    monitor.collected = false;
                    continue;
                }
            }
            if denial_watch
                && matches!(status, ChildStatus::Cancelled(_) | ChildStatus::Faulted(_))
                && clv::goal::denial_watch_status(monitor.handle)
                    .is_some_and(|watch| matches!(watch.phase, DenialWatchPhase::Expired))
            {
                print_line(&[denial_watch_label(monitor.kind), b" expired"]);
                if fault.is_none() {
                    return;
                }
            }
            if let Some(cause) = fault {
                return print_line(&[
                    b"goal monitor=",
                    &hex(monitor.handle),
                    b" faulted scause=",
                    &hex(cause),
                ]);
            }
            return print(match status {
                ChildStatus::Cancelled(_) => b"goal monitor cancelled\r\n",
                _ => b"goal observation unavailable\r\n",
            });
        }
    }

    pub(super) fn resume_via_echo(&mut self, agent: usize) {
        let launch = agent::launch_supervisor(agent, Program::Echo);
        if !launch.is_some_and(|handle| self.collect_echo_report(handle, ReplyKind::AgentResumed)) {
            print(b"cannot resume agent via echo\r\n");
        }
    }

    fn collect_echo_report(&mut self, handle: usize, expected: ReplyKind) -> bool {
        let mut buffer = [0; MESSAGE_MAX_BYTES];
        let Some(bytes) = self.wait_echo_report(handle, expected, &mut buffer) else {
            return false;
        };
        display_reply(handle, expected, bytes);
        true
    }

    pub(super) fn review_rename(
        &mut self,
        goal: usize,
        program: Program,
    ) -> Result<clv::goal::RenameReviewReceipt, ReviewFailure> {
        let handle = clv::goal::launch_rename_reviewer_with_program(goal, program)
            .ok_or(ReviewFailure::Unavailable)?;
        if program == Program::Echo {
            self.echo_report_handle = handle;
        } else {
            self.handles[program as usize] = handle;
        }
        let status = clv::wait(handle).ok_or(ReviewFailure::Unavailable)?;
        if matches!(status, ChildStatus::Cancelled(ChildCancelReason::Deadline)) {
            return Err(ReviewFailure::TimedOut);
        }
        let mut buffer = [0; MESSAGE_MAX_BYTES];
        let receipt = receive_report(handle, status, ReplyKind::RenameReviewed, &mut buffer)
            .and_then(clv::goal::RenameReviewReceipt::decode)
            .filter(|receipt| receipt.reviewer == handle && receipt.goal == goal);
        receipt.ok_or(ReviewFailure::Unavailable)
    }

    fn wait_echo_report<'a>(
        &mut self,
        handle: usize,
        expected: ReplyKind,
        buffer: &'a mut [u8],
    ) -> Option<&'a [u8]> {
        // Keep the report handle for its completion event. Named waits use the ordinary child.
        self.echo_report_handle = handle;
        receive_report(handle, clv::wait(handle)?, expected, buffer)
    }

    pub(super) fn run_agent(
        &mut self,
        goal: usize,
        arguments: &[u8],
    ) -> Option<agent::AgentLaunch> {
        let mut module = [0; MESSAGE_MAX_BYTES];
        let mut command_arguments = [0; clv_abi::wasm::MAX_COMMAND_ARGUMENT_BYTES];
        let Some((options, program, request)) =
            agent_run_args(arguments, &mut module, &mut command_arguments)
        else {
            Entry::AgentRun.usage();
            return None;
        };
        let model_checkpoint = matches!(
            request,
            Some(
                agent::RunRequest::CheckpointNativeModelPlan
                    | agent::RunRequest::ReplaceNativeModelCheckpoint(_)
            )
        );
        let result = agent::try_launch(
            goal,
            program as usize,
            options.suspended,
            options.reply_bytes,
            request,
        );
        let launch = match result {
            Ok(launch) => launch,
            Err(reason) => {
                print(match reason {
                    agent::AgentLaunchError::EgressDenied => {
                        b"host checkpoint denied by guest-only egress policy\r\n"
                    }
                    agent::AgentLaunchError::NativeEgressDenied if model_checkpoint => {
                        b"native model checkpoint denied by guest-only egress policy\r\n"
                    }
                    agent::AgentLaunchError::NativeEgressDenied => {
                        b"native MCP checkpoint denied by guest-only egress policy\r\n"
                    }
                    agent::AgentLaunchError::OfflineHostCheckpoint => {
                        b"host checkpoint denied by offline egress policy\r\n"
                    }
                    agent::AgentLaunchError::OfflineNativeCheckpoint if model_checkpoint => {
                        b"native model checkpoint denied by offline egress policy\r\n"
                    }
                    agent::AgentLaunchError::OfflineNativeCheckpoint => {
                        b"native MCP checkpoint denied by offline egress policy\r\n"
                    }
                    agent::AgentLaunchError::Unavailable => b"cannot start agent\r\n",
                    agent::AgentLaunchError::ProgramDigestMismatch => {
                        b"agent program digest mismatch\r\n"
                    }
                    agent::AgentLaunchError::CheckpointGenerationMismatch => {
                        b"checkpoint replacement requires the matching completed generation\r\n"
                    }
                    agent::AgentLaunchError::CheckpointAuthenticationRequired => {
                        b"native MCP checkpoint requires a bearer token\r\n"
                    }
                    agent::AgentLaunchError::ModelTokenBudgetExhausted => {
                        b"model token budget exhausted\r\n"
                    }
                    agent::AgentLaunchError::SecretCheckpoint => {
                        b"checkpoint denied by Secret policy\r\n"
                    }
                    agent::AgentLaunchError::InternalCheckpoint => {
                        b"external checkpoint denied by Internal policy\r\n"
                    }
                });
                return None;
            }
        };
        self.handles[program as usize] = launch.child;
        Some(launch)
    }

    pub(super) fn resume_checkpoint(
        &mut self,
    ) -> Result<(usize, agent::AgentLaunch), agent::CheckpointResumeError> {
        let (goal, launch, program) = agent::resume_checkpoint_with_program()?;
        self.handles[program as usize] = launch.child;
        Ok((goal, launch))
    }

    pub(super) fn delegate(&mut self, agent: Option<usize>, arguments: &[u8]) {
        let Some(helper) = Helper::parse(arguments) else {
            return Entry::Delegate.usage();
        };
        let Some(agent) = agent else {
            return print(b"no current agent\r\n");
        };
        let program = helper.program as usize;
        let launch = match helper.argument {
            Some(argument) => {
                agent::delegate_with_file_arg(agent, program, helper.reply_bytes, argument)
            }
            None if helper.with_file => {
                agent::delegate_with_file(agent, program, helper.reply_bytes)
            }
            None => agent::delegate(agent, program, helper.reply_bytes),
        };
        if let Some(handle) = launch {
            self.handles[program] = handle;
            print_handle(b"delegated child=", handle);
        } else {
            print(b"cannot delegate child\r\n");
        }
    }

    pub(super) fn grep(&mut self, arguments: &[u8]) {
        let Some((pattern, path)) = grep_pattern(arguments).filter(|(_, path)| !path.is_empty())
        else {
            return Entry::Grep.usage();
        };
        if let Some(handle) = spawn_scoped(Program::Grep, path, |program, fd| {
            clv::spawn_with_file_arg(program, fd, pattern)
        }) {
            self.collect_reply(Program::Grep, handle);
        }
    }

    pub(super) fn ask(&mut self, arguments: &[u8]) {
        if let (b"--stdio", rest) = split_word(arguments) {
            return self.ask_stdio(rest);
        }
        let (kind, arguments) = request_kind(arguments, RequestKind::Echo);
        let (name, text) = split_word(arguments);
        let program = match Program::named(name) {
            Some(program) if !text.is_empty() => program,
            _ => return Entry::Ask.usage(),
        };
        let Some(handle) = clv::spawn_request(program as usize, None, kind, text) else {
            print(b"cannot ask ");
            print(name);
            print(b"\r\n");
            return;
        };
        self.collect_reply(program, handle);
    }

    fn ask_stdio(&mut self, arguments: &[u8]) {
        let (name, text) = split_word(arguments);
        let program = match Program::named(name) {
            Some(program) if program.external_slot().is_some() => {
                if let Some((handle, input)) = spawn_read_paths(program, text, true) {
                    self.handles[program as usize] = handle;
                    let sent = input.is_empty() || pipe::write(handle, input) == Some(input.len());
                    pipe::close_stdin(handle);
                    print_stream(handle);
                    if !sent {
                        print(b"cannot write child stdin\r\n");
                    }
                }
                return;
            }
            Some(Program::Echo) => Program::Echo as usize,
            _ => return Entry::Ask.usage(),
        };
        let Some(handle) = clv::spawn_stdio(program) else {
            return print(b"cannot start stdio echo\r\n");
        };
        self.handles[program] = handle;
        let exchanged = print_echo_stream(handle, text).is_some();
        let stdin_closed = pipe::close_stdin(handle);
        let eof =
            exchanged && stdin_closed && pipe::read(handle, &mut [0]).is_some_and(<[u8]>::is_empty);
        pipe::close(handle);
        print(b"\r\n");
        if !eof {
            print(b"stdio exchange failed\r\n");
        }
    }

    pub(super) fn ask_at(&mut self, arguments: &[u8]) {
        let (kind, arguments) = request_kind(arguments, RequestKind::ReadFile);
        let (name, arguments) = split_word(arguments);
        let (directory, payload) = split_word(arguments);
        let Some(program) = Program::named(name).filter(|&program| {
            !payload.is_empty() && (program == Program::Hello || program.external_slot().is_some())
        }) else {
            return Entry::AskAt.usage();
        };
        if let Some(handle) = spawn_scoped(program, directory, |program, fd| {
            clv::spawn_request(program, Some(fd), kind, payload)
        }) {
            self.collect_reply(program, handle);
        }
    }

    pub(super) fn ask_file(&mut self, arguments: &[u8]) {
        let (first, rest) = split_word(arguments);
        let stream = first == b"--stream";
        let (name, path) = if stream {
            split_word(rest)
        } else {
            (first, rest)
        };
        if Program::named(name) != Some(Program::Hello) || path.is_empty() {
            return Entry::AskFile.usage();
        }
        let spawn = if stream {
            clv::spawn_with_file_pipe
        } else {
            clv::spawn_with_file
        };
        if let Some(handle) = spawn_scoped(Program::Hello, path, spawn) {
            self.handles[PROGRAM_HELLO] = handle;
            if stream {
                print_stream(handle);
            } else {
                print_reply(handle, false);
            }
        }
    }

    pub(super) fn recv(&self, arguments: &[u8]) {
        let (show_protected, arguments) = split_show_protected(arguments);
        let (name, rest) = split_word(arguments);
        match (name, rest) {
            (b"--checkpoint", name) => match Program::named(name) {
                Some(program) if program == Program::Hello || program.external_slot().is_some() => {
                    super::goal::recv_checkpoint(program, show_protected)
                }
                _ => Entry::Recv.usage(),
            },
            (name, b"") => match Program::named(name) {
                Some(program) => print_reply(self.handles[program as usize], show_protected),
                None => Entry::Recv.usage(),
            },
            _ => Entry::Recv.usage(),
        }
    }

    pub(super) fn event(&self) {
        let (handle, kind) = match clv::event_wait() {
            Some(ChildEvent::Completed { handle, kind }) => (handle, kind),
            Some(ChildEvent::Empty) => return print(b"no child event\r\n"),
            None => return print(b"event wait failed\r\n"),
        };
        let name = if handle == self.echo_report_handle {
            b"echo report".as_slice()
        } else if self
            .monitor
            .as_ref()
            .is_some_and(|monitor| monitor.handle == handle)
        {
            b"goal monitor".as_slice()
        } else if let Some(index) = self.handles.iter().position(|&saved| saved == handle) {
            PROGRAMS[index].1.as_bytes()
        } else {
            return print(b"unknown child handle\r\n");
        };
        print_line(&[name, completion_label(kind)]);
    }

    pub(super) fn wait(&self, arguments: &[u8]) {
        let (show_protected, arguments) = split_show_protected(arguments);
        let (name, rest) = split_word(arguments);
        let Some(program) = Program::named(name).filter(|_| rest.is_empty()) else {
            return Entry::Wait.usage();
        };
        let completion =
            match clv::wait_with_options(self.handles[program as usize], show_protected) {
                Some(WaitCompletion::Collected(completion)) => completion,
                Some(WaitCompletion::Protected(kind)) => {
                    return print_line(&[
                        name,
                        completion_label(kind),
                        b" (detail protected). Use wait --show-protected.",
                    ]);
                }
                None => return print(b"no pending launch\r\n"),
            };
        let (status, value): (&[u8], usize) = match completion {
            ChildStatus::Exited(code) => (b" exited ", code),
            ChildStatus::Faulted(cause) => (b" fault scause=", cause),
            ChildStatus::Cancelled(reason) => {
                return print_line(&[name, b" cancelled", child_cancel_detail(reason)]);
            }
        };
        print_line(&[name, status, &hex(value)]);
    }
}

pub(super) fn child_cancel_detail(reason: ChildCancelReason) -> &'static [u8] {
    match reason {
        ChildCancelReason::Unspecified => b"",
        ChildCancelReason::HelperCpuBudget => b" reason=helper-cpu-budget",
        ChildCancelReason::Requested => b" reason=requested",
        ChildCancelReason::Deadline => b" reason=deadline",
        ChildCancelReason::CpuBudget => b" reason=cpu-budget",
    }
}

fn completion_label(kind: CompletionKind) -> &'static [u8] {
    match kind {
        CompletionKind::Exited => b" exited",
        CompletionKind::Faulted => b" faulted",
        CompletionKind::Cancelled => b" cancelled",
    }
}

fn agent_run_args<'a>(
    arguments: &'a [u8],
    module: &'a mut [u8],
    command_arguments: &'a mut [u8],
) -> Option<(GoalOptions<'a>, Program, Option<agent::RunRequest<'a>>)> {
    let (options, program, rest) = goal_program(arguments, GoalCommand::AgentRun)?;
    let mut request = if rest.is_empty() {
        None
    } else {
        let (name, args) = split_word(rest);
        let flag = GoalFlag::parse(name);
        let external_request = program.external_slot().is_some()
            && matches!(
                flag,
                GoalFlag::Mock
                    | GoalFlag::Plan
                    | GoalFlag::Read
                    | GoalFlag::StageRename
                    | GoalFlag::StageWrite
                    | GoalFlag::StageCreate
                    | GoalFlag::StageDelete
                    | GoalFlag::StageFilePair
                    | GoalFlag::HttpsProbe
                    | GoalFlag::McpInit
                    | GoalFlag::McpList
                    | GoalFlag::McpCall
                    | GoalFlag::McpRead
                    | GoalFlag::NativeModelPlan
                    | GoalFlag::Wasm
                    | GoalFlag::WasmFile
            );
        if program != Program::Hello && !external_request {
            return None;
        }
        Some(match flag {
            GoalFlag::Delegate => {
                agent::RunRequest::DelegateWithFile(Helper::parse(args)?.file_request()?)
            }
            GoalFlag::Read => {
                let (path, b"") = split_literal(args)? else {
                    return None;
                };
                agent::RunRequest::ReadFile(path)
            }
            option @ (GoalFlag::Mock | GoalFlag::Plan) => {
                let definition = named_definition(args)?;
                if program != Program::Hello
                    && !matches!(
                        definition,
                        agent::FIND_GREETING_V2
                            | agent::FIND_GREETING_V7
                            | agent::ORGANIZE_FILE_V4
                            | agent::ORGANIZE_FILE_V5
                    )
                {
                    return None;
                }
                let live = matches!(
                    definition,
                    agent::FIND_GREETING_V6
                        | agent::FIND_GREETING_V7
                        | agent::FIND_GREETING_V8
                        | agent::FIND_GREETING_V9
                        | agent::ORGANIZE_FILE_V2
                        | agent::ORGANIZE_FILE_V4
                        | agent::ORGANIZE_FILE_V5
                );
                if matches!(option, GoalFlag::Plan) != live {
                    return None;
                }
                agent::RunRequest::Definition(definition)
            }
            GoalFlag::StageRename if args.is_empty() => agent::RunRequest::StageRename(&[]),
            GoalFlag::StageWrite if args.is_empty() => agent::RunRequest::StageReplacement,
            GoalFlag::StageCreate if args.is_empty() => agent::RunRequest::StageCreation,
            GoalFlag::StageDelete if args.is_empty() => agent::RunRequest::StageDeletion,
            GoalFlag::StageWrite => {
                let (contents, b"") = split_literal(args)? else {
                    return None;
                };
                agent::RunRequest::ProposeReplacement(contents)
            }
            GoalFlag::StageFilePair => {
                let (first, rest) = split_word(args);
                let (second, b"") = split_word(rest) else {
                    return None;
                };
                let change = |name: &[u8]| match name {
                    b"rename" => Some(agent::GrantedFileChange::Rename),
                    b"write" => Some(agent::GrantedFileChange::Replace),
                    b"delete" => Some(agent::GrantedFileChange::Delete),
                    _ => None,
                };
                agent::RunRequest::StageGrantedFilePair([change(first)?, change(second)?])
            }
            GoalFlag::StageRename => {
                let (first, rest) = split_literal(args)?;
                if first.is_empty() {
                    return None;
                }
                if rest.is_empty() {
                    agent::RunRequest::StageRename(first)
                } else {
                    let (flag, args) = split_word(rest);
                    if !matches!(GoalFlag::parse(flag), GoalFlag::StageRename) {
                        return None;
                    }
                    let (second, b"") = split_literal(args)? else {
                        return None;
                    };
                    agent::RunRequest::StageRenamePair([first, second])
                }
            }
            GoalFlag::HttpsProbe if args.is_empty() => agent::RunRequest::HttpsProbe,
            GoalFlag::McpInit if args.is_empty() => agent::RunRequest::McpInit,
            GoalFlag::McpList if args.is_empty() => agent::RunRequest::McpList,
            GoalFlag::McpCall if args.is_empty() => agent::RunRequest::McpCall,
            GoalFlag::McpRead if args.is_empty() => agent::RunRequest::McpRead,
            GoalFlag::NativeModelPlan if args.is_empty() => agent::RunRequest::NativeModelPlan,
            GoalFlag::Wasm | GoalFlag::WasmFile => {
                let file = matches!(flag, GoalFlag::WasmFile);
                let (input, rest) = if file {
                    split_literal(args)?
                } else {
                    let (hex, rest) = split_word(args);
                    (decode_hex(hex, module)?, rest)
                };
                wasm_request(input, file, rest, command_arguments)?
            }
            _ => return None,
        })
    };
    if options.checkpoint || options.replace_checkpoint_generation.is_some() {
        request = Some(match request {
            Some(agent::RunRequest::Definition(id))
                if options.replace_checkpoint_generation.is_none()
                    && (id == agent::FIND_GREETING_V2
                        || (id == agent::FIND_GREETING_V7 && !options.suspended)) =>
            {
                agent::RunRequest::Checkpoint(id)
            }
            Some(agent::RunRequest::McpCall)
                if !options.suspended
                    && (program == Program::Hello || program.external_slot().is_some()) =>
            {
                options.replace_checkpoint_generation.map_or(
                    agent::RunRequest::CheckpointMcpCall,
                    agent::RunRequest::ReplaceNativeCheckpoint,
                )
            }
            Some(agent::RunRequest::McpRead)
                if !options.suspended
                    && (program == Program::Hello || program.external_slot().is_some()) =>
            {
                options.replace_checkpoint_generation.map_or(
                    agent::RunRequest::CheckpointMcpRead,
                    agent::RunRequest::ReplaceNativeResourceCheckpoint,
                )
            }
            Some(agent::RunRequest::NativeModelPlan)
                if !options.suspended
                    && (program == Program::Hello || program.external_slot().is_some()) =>
            {
                options.replace_checkpoint_generation.map_or(
                    agent::RunRequest::CheckpointNativeModelPlan,
                    agent::RunRequest::ReplaceNativeModelCheckpoint,
                )
            }
            _ => return None,
        });
    }
    Some((options, program, request))
}

fn wasm_arguments(mut input: &[u8]) -> Option<agent::WasmArguments> {
    let mut values = [0; clv_abi::wasm::MAX_ARGUMENTS];
    let mut length = 0;
    while !input.is_empty() {
        let (word, rest) = split_word(input);
        *values.get_mut(length)? = core::str::from_utf8(word).ok()?.parse().ok()?;
        length += 1;
        input = rest;
    }
    agent::WasmArguments::new(&values[..length])
}

fn wasm_request<'a>(
    input: &'a [u8],
    file: bool,
    mut options: &'a [u8],
    mut storage: &'a mut [u8],
) -> Option<agent::RunRequest<'a>> {
    let mut fuel = None;
    let mut capture_stdout = false;
    let mut expected_sha256 = None;
    let mut stdin_path = None;
    let mut stdin_sha256 = None;
    let mut preopened_files = false;
    let mut imports_sha256 = None;
    let mut inspect_imports = false;
    let mut command = false;
    let mut argv: [&[u8]; clv_abi::wasm::MAX_COMMAND_ARGUMENTS] =
        [b""; clv_abi::wasm::MAX_COMMAND_ARGUMENTS];
    let mut argc = 0;
    loop {
        let (option, rest) = split_word(options);
        match option {
            b"--fuel" if fuel.is_none() => {
                let (value, remaining) = split_word(rest);
                let value = u16::try_from(number(value)?).ok()?;
                if value > clv_abi::wasm::MAX_FUEL {
                    return None;
                }
                fuel = Some(value);
                options = remaining;
            }
            b"--wasi-stdout" if !capture_stdout => {
                capture_stdout = true;
                options = rest;
            }
            b"--module-sha256" if file && expected_sha256.is_none() => {
                let (digest, remaining) = split_word(rest);
                expected_sha256 = Some(super::goal::parse_digest(digest)?);
                options = remaining;
            }
            b"--wasi-stdin" | b"--wasi-files" if file && stdin_path.is_none() => {
                let (path, remaining) = split_literal(rest)?;
                stdin_path = Some(path);
                preopened_files = option == b"--wasi-files";
                options = remaining;
            }
            b"--stdin-sha256" if file && stdin_sha256.is_none() => {
                let (digest, remaining) = split_word(rest);
                stdin_sha256 = Some(super::goal::parse_digest(digest)?);
                options = remaining;
            }
            b"--wasi-imports-sha256" if imports_sha256.is_none() => {
                let (digest, remaining) = split_word(rest);
                imports_sha256 = Some(super::goal::parse_digest(digest)?);
                options = remaining;
            }
            b"--wasi-inspect-imports" if !inspect_imports => {
                inspect_imports = true;
                options = rest;
            }
            b"--wasi-command" if !command => {
                command = true;
                options = rest;
            }
            b"--wasi-arg" => {
                let (literal, remaining) = split_literal(rest)?;
                *argv.get_mut(argc)? = literal;
                argc += 1;
                options = remaining;
            }
            b"--wasi-arg-hex" => {
                let (literal, remaining) = split_literal(rest)?;
                let (argument, unused) = storage.split_at_mut_checked(literal.len() / 2)?;
                *argv.get_mut(argc)? = if literal.is_empty() {
                    b""
                } else {
                    decode_hex(literal, argument)?
                };
                storage = unused;
                argc += 1;
                options = remaining;
            }
            _ => break,
        }
    }

    if stdin_sha256.is_some() && stdin_path.is_none() {
        return None;
    }
    if (argc != 0 || imports_sha256.is_some() || inspect_imports || preopened_files) && !command {
        return None;
    }
    if inspect_imports && fuel.is_some() {
        return None;
    }
    let arguments = wasm_arguments(options)?;
    if command && !arguments.values().is_empty() {
        return None;
    }
    if fuel.is_some()
        || capture_stdout
        || expected_sha256.is_some()
        || stdin_path.is_some()
        || command
    {
        let request = agent::MeteredWasm {
            fuel: fuel.unwrap_or(clv_abi::wasm::DEFAULT_FUEL),
            entry: if command {
                let arguments = agent::WasiArguments::new(&argv[..argc])?;
                if preopened_files {
                    agent::WasmEntry::CommandFiles(arguments)
                } else {
                    agent::WasmEntry::Command(arguments)
                }
            } else {
                agent::WasmEntry::Function(arguments)
            },
            capture_stdout,
            expected_sha256,
            stdin_path,
            stdin_sha256,
            imports_sha256,
            inspect_imports,
        };
        Some(if file {
            agent::RunRequest::WasmFileMetered(input, request)
        } else {
            agent::RunRequest::WasmMetered(input, request)
        })
    } else {
        Some(match (file, arguments.values().is_empty()) {
            (true, true) => agent::RunRequest::WasmFile(input),
            (false, true) => agent::RunRequest::Wasm(input),
            (true, false) => agent::RunRequest::WasmFileWithArgs(input, arguments),
            (false, false) => agent::RunRequest::WasmWithArgs(input, arguments),
        })
    }
}

fn named_definition(input: &[u8]) -> Option<agent::DefinitionId> {
    let (name, revision) = if let Some(separator) = input.iter().position(|&byte| byte == b'@') {
        let revision = u8::try_from(super::number(&input[separator + 1..])?).ok()?;
        (&input[..separator], revision)
    } else {
        (input, 1)
    };
    let intent = match name {
        b"find-greeting" => agent::PlanIntent::FindGreeting,
        b"organize-file" => agent::PlanIntent::OrganizeFile,
        _ => return None,
    };
    Some(agent::DefinitionId { intent, revision })
}

fn goal_program(
    arguments: &[u8],
    command: GoalCommand,
) -> Option<(GoalOptions<'_>, Program, &[u8])> {
    let (options, rest) = GoalOptions::parse(arguments, command)?;
    let (name, rest) = split_word(rest);
    Some((options, Program::named(name)?, rest))
}

fn request_kind(arguments: &[u8], default: RequestKind) -> (RequestKind, &[u8]) {
    match split_word(arguments) {
        (b"--echo", rest) => (RequestKind::Echo, rest),
        (b"--read", rest) => (RequestKind::ReadFile, rest),
        _ => (default, arguments),
    }
}

fn grep_pattern(arguments: &[u8]) -> Option<(&[u8], &[u8])> {
    let (b"-F", rest) = split_word(arguments) else {
        return None;
    };
    split_literal(rest)
}

// Keep the path and handle tables off the shell command loop's stack frame.
#[inline(never)]
fn spawn_read_paths(program: Program, arguments: &[u8], stdio: bool) -> Option<(usize, &[u8])> {
    let usage = || {
        if stdio { Entry::Ask } else { Entry::Run }.usage();
        None
    };
    let (mode, mut arguments) = split_word(arguments);
    let pair = match mode {
        b"--read-pair" if !stdio => true,
        b"--read-handles" => false,
        _ => return usage(),
    };
    let mut paths: [&[u8]; SPAWN_READ_HANDLE_LIMIT] = [&[]; SPAWN_READ_HANDLE_LIMIT];
    let mut count = 0;
    for slot in &mut paths {
        if arguments.is_empty() || (stdio && split_word(arguments).0 == b"--") {
            break;
        }
        let Some((path, rest)) = split_literal(arguments).filter(|(path, _)| !path.is_empty())
        else {
            return usage();
        };
        *slot = path;
        count += 1;
        arguments = rest;
    }
    if count == 0 || (pair && count != 2) {
        return usage();
    }
    let input = match split_word(arguments) {
        (b"", _) => &b""[..],
        (b"--", text) if stdio => {
            let Some((input, b"")) = split_literal(text) else {
                return usage();
            };
            // A whole input buffer fits before the shell starts draining stdout.
            if input.len() > PIPE_CAPACITY {
                print(b"stdin literal exceeds pipe capacity\r\n");
                return None;
            }
            input
        }
        _ => return usage(),
    };
    // Keep all source handles open until the kernel installs the child handles.
    let mut sources = [const { None }; SPAWN_READ_HANDLE_LIMIT];
    let mut handles = [0; SPAWN_READ_HANDLE_LIMIT];
    for ((slot, id), path) in sources
        .iter_mut()
        .zip(&mut handles)
        .zip(paths.iter().take(count))
    {
        let Some(source) = OpenHandle::open(path, OPEN_READ) else {
            print(b"cannot open path\r\n");
            return None;
        };
        *id = source.id();
        *slot = Some(source);
    }
    let selection = program as usize;
    let result = if pair {
        clv::spawn_read_pair(selection, handles[0], handles[1])
    } else if stdio {
        clv::spawn_read_handles_with_stdio(selection, &handles[..count])
    } else {
        clv::spawn_read_handles(selection, &handles[..count])
    };
    if result.is_none() {
        print_line(&[b"cannot run scoped ", program.name().as_bytes()]);
    }
    result.map(|handle| (handle, input))
}

fn spawn_scoped(
    program: Program,
    path: &[u8],
    spawn: impl FnOnce(usize, usize) -> Option<usize>,
) -> Option<usize> {
    let Some(file) = OpenHandle::open(path, OPEN_READ) else {
        print(b"cannot open path\r\n");
        return None;
    };
    let handle = spawn(program as usize, file.id());
    if handle.is_none() {
        print_line(&[b"cannot run scoped ", program.name().as_bytes()]);
    }
    handle
}

fn receive_report(
    handle: usize,
    status: ChildStatus,
    expected: ReplyKind,
    buffer: &mut [u8],
) -> Option<&[u8]> {
    let reply = clv::receive_reply(handle, buffer);
    if matches!(status, ChildStatus::Exited(0))
        && let Some(ChildReply::Received { kind, bytes, .. }) = reply
        && kind == expected
    {
        Some(bytes)
    } else {
        None
    }
}

fn print_reply(handle: usize, show_protected: bool) {
    if handle == NO_CHILD_HANDLE {
        return print(b"no message\r\n");
    }
    let mut buffer = [0; MESSAGE_MAX_BYTES];
    match clv::receive_reply_with_options(handle, &mut buffer, show_protected) {
        Ok(ChildReply::Empty) => print(b"no message\r\n"),
        Ok(ChildReply::Received { kind, bytes, .. }) => display_reply(handle, kind, bytes),
        Err(ReceiveError::Protected) => {
            print(b"protected reply pending. Use recv --show-protected.\r\n")
        }
        Err(ReceiveError::Unavailable) => print(b"recv failed\r\n"),
    }
}

#[inline(never)]
pub(super) fn https_status_label(status: clv_abi::net::HttpsStatus) -> &'static [u8] {
    use clv_abi::net::HttpsStatus::*;
    match status {
        Complete => b"complete",
        Denied => b"grant required",
        Unavailable => b"unavailable",
        TimedOut => b"timed out",
        DnsFailed => b"DNS lookup failed",
        AddressDenied => b"destination denied",
        TlsFailed => b"TLS failed",
        InvalidResponse => b"invalid response",
        TransmitBudgetExhausted => b"transmit budget exhausted",
        ModelTokenBudgetExhausted => b"token budget exhausted",
        ReceiveBudgetExhausted => b"receive budget exhausted",
        EgressDenied => b"denied by guest-only egress policy",
        InternalEgressDenied => b"denied by Internal egress policy",
        Offline => b"denied by offline egress policy",
        McpSessionExpired => b"session expired",
        AuthenticationRequired => b"authentication required",
        RateLimited => b"rate limited",
        RedirectDenied => b"redirect denied",
        McpToolFailed => b"tool failed",
        McpRpcError => b"RPC error",
        McpInputRequired => b"input required",
        McpCatalogLimit => b"catalog page limit reached",
        ForbiddenByPeer => b"forbidden by peer",
        LocalSearchRequired => b"local search required",
        FileGrantRevoked => b"file grant revoked",
        CheckpointUnconfirmed => b"checkpoint write unconfirmed",
        CheckpointReplyLimit => b"checkpoint reply allowance exceeded",
    }
}

#[inline(never)]
fn display_model_plan(bytes: &[u8]) {
    let Some(plan) = clv_abi::model::ModelPlan::decode(bytes) else {
        return print(b"native model plan invalid response\r\n");
    };
    print_line(&[
        b"native model action=",
        plan.action.name(),
        b" prompt_tokens=",
        decimal(usize::from(plan.prompt_tokens), &mut [0; DIGITS]),
        b" generated_tokens=",
        decimal(usize::from(plan.generated_tokens), &mut [0; DIGITS]),
    ]);
}

pub(super) fn display_reply(handle: usize, kind: ReplyKind, bytes: &[u8]) {
    match kind {
        ReplyKind::FileData if bytes.is_empty() => print(b"empty file\r\n"),
        ReplyKind::Matches if bytes.is_empty() => {}
        ReplyKind::Echo | ReplyKind::FileData | ReplyKind::Matches => {
            if kind == ReplyKind::Echo || !bytes.ends_with(b"\n") {
                print_line(&[bytes]);
            } else {
                clv::write_console(bytes);
            }
        }
        ReplyKind::Denied => print(b"read denied: no directory grant\r\n"),
        ReplyKind::ReadFailed => print(b"cannot read requested file\r\n"),
        ReplyKind::ResultTooLarge => print(b"grep result exceeds 64 bytes\r\n"),
        ReplyKind::DelegationFailed => print(b"cannot delegate child\r\n"),
        ReplyKind::WasmValue | ReplyKind::WasmOutput | ReplyKind::WasiExited => {
            let Some((value, output)) = bytes.split_first_chunk::<4>() else {
                return print(b"invalid Wasm result\r\n");
            };
            let (label, sign, number): (&[u8], &[u8], u32) = if kind == ReplyKind::WasiExited {
                (b"WASI exit status ", b"", u32::from_le_bytes(*value))
            } else {
                let value = i32::from_le_bytes(*value);
                (
                    b"Wasm result ",
                    if value < 0 { b"-" } else { b"" },
                    value.unsigned_abs(),
                )
            };
            print_line(&[label, sign, decimal(number as usize, &mut [0; DIGITS])]);
            if !output.is_empty() {
                let mut line = super::ConsoleLine::new();
                line.write(b"Wasm stdout ");
                line.quoted(output);
                line.finish(&[]);
            }
        }
        ReplyKind::WasmRejected => print(b"Wasm module rejected\r\n"),
        ReplyKind::WasiImportDigest => {
            let Ok(digest) = bytes.try_into() else {
                return print(b"invalid WASI import digest\r\n");
            };
            print_line(&[b"WASI imports sha256=", &super::goal::hex_digest(digest)]);
        }
        ReplyKind::WasmTrapped => print(b"Wasm execution trapped\r\n"),
        ReplyKind::WasmFuelExhausted => print(b"Wasm execution limit reached\r\n"),
        ReplyKind::WasmDigestMismatch => print(b"Wasm module digest mismatch\r\n"),
        ReplyKind::WasmInputFailed => print(b"cannot read Wasm stdin\r\n"),
        ReplyKind::NativeModelPlan => display_model_plan(bytes),
        ReplyKind::HttpsFailed
        | ReplyKind::McpInitFailed
        | ReplyKind::McpListFailed
        | ReplyKind::McpCallFailed
        | ReplyKind::McpReadFailed
        | ReplyKind::NativeModelPlanFailed => {
            use clv_abi::net::HttpsStatus;
            let status = bytes
                .first()
                .and_then(|&byte| HttpsStatus::from_raw(byte.into()));
            let operation: &[u8] = match kind {
                ReplyKind::McpInitFailed => b"MCP init",
                ReplyKind::McpListFailed => b"MCP list",
                ReplyKind::McpCallFailed => b"MCP call",
                ReplyKind::McpReadFailed => b"MCP read",
                ReplyKind::NativeModelPlanFailed => b"native model plan",
                _ => b"HTTPS probe",
            };
            let reason = status
                .filter(|&status| status != HttpsStatus::Complete)
                .map_or(b"invalid response".as_slice(), https_status_label);
            print_line(&[operation, b" ", reason]);
        }
        ReplyKind::HostPlanFailed | ReplyKind::HostToolFailed => {
            use BridgeFailure::*;
            use ReplyKind::HostToolFailed;

            let reason = bytes
                .first()
                .and_then(|&byte| BridgeFailure::from_raw(byte.into()));
            print(match (kind, reason) {
                (HostToolFailed, Some(ToolNotAllowed)) => b"host tool grant required\r\n",
                (HostToolFailed, Some(Unavailable)) => b"host MCP tool unavailable\r\n",
                (HostToolFailed, Some(TimedOut)) => b"host MCP tool timed out\r\n",
                (HostToolFailed, Some(BudgetExhausted)) => b"host tool budget exhausted\r\n",
                (HostToolFailed, Some(EgressDenied)) => {
                    b"host tool denied by guest-only egress policy\r\n"
                }
                (HostToolFailed, Some(Offline)) => b"host tool denied by offline egress policy\r\n",
                (HostToolFailed, Some(InternalEgressDenied)) => {
                    b"host tool denied by Internal egress policy\r\n"
                }
                (HostToolFailed, _) => b"invalid host tool reply\r\n",
                (_, Some(Unavailable)) => b"host bridge unavailable\r\n",
                (_, Some(TimedOut)) => b"host plan timed out\r\n",
                (_, Some(BudgetExhausted)) => b"host plan budget exhausted\r\n",
                (_, Some(Skipped)) => b"host plan skipped the search\r\n",
                (_, Some(ModelUnavailable)) => b"host model unavailable\r\n",
                (_, Some(ToolNotAllowed)) => b"plan tool grants required\r\n",
                (_, Some(EgressDenied)) => b"host plan denied by guest-only egress policy\r\n",
                (_, Some(Offline)) => b"host plan denied by offline egress policy\r\n",
                (_, Some(InternalEgressDenied)) => {
                    b"host plan denied by Internal egress policy\r\n"
                }
                _ => b"invalid host plan reply\r\n",
            });
        }
        ReplyKind::GoalObservation => super::goal::print_observation(bytes),
        ReplyKind::PublicationObserved => super::goal::print_publication_observation(bytes),
        ReplyKind::DenialAlert => super::goal::print_denial_alert(handle, bytes),
        ReplyKind::AgentResumed => super::goal::print_resume_receipt(bytes),
        ReplyKind::RenameReviewed => {
            if let Some(receipt) = clv::goal::RenameReviewReceipt::decode(bytes) {
                super::goal::print_reviewer(&receipt);
                super::goal::print_review(receipt.review, Program::Echo);
            } else {
                print(b"invalid rename review receipt\r\n");
            }
        }
    }
}

fn print_echo_stream(handle: usize, mut input: &[u8]) -> Option<()> {
    let mut buffer = [0; PIPE_CAPACITY];
    while !input.is_empty() {
        let mut remaining = pipe::write(handle, input)?;
        if remaining == 0 {
            return None;
        }
        input = input.get(remaining..)?;
        // Read the submitted bytes before filling stdin again.
        while remaining > 0 {
            let bytes = pipe::read(handle, buffer.get_mut(..remaining)?)?;
            if bytes.is_empty() || clv::write_console(bytes) != Some(bytes.len()) {
                return None;
            }
            remaining -= bytes.len();
        }
    }
    Some(())
}

fn print_stream(handle: usize) {
    let mut buffer = [0; PIPE_CAPACITY];
    let ok = loop {
        match pipe::read(handle, &mut buffer) {
            Some([]) => break true,
            Some(bytes) if clv::write_console(bytes) == Some(bytes.len()) => {}
            _ => break false,
        }
    };
    pipe::close(handle);
    if !ok {
        print(b"cannot read file stream\r\n");
    }
}
