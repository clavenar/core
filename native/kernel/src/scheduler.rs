pub(crate) mod deadline;
mod definition;
mod goal;
mod pipe;

use self::definition::AgentBinding;
use self::goal::{
    CheckpointJournal, CheckpointLaunch, ClosedGoalAudit, DenialWatch, DurableCommit, Goal,
    HttpsState, MonitorReport,
};
pub(crate) use self::goal::{DelegationTarget, HttpsServiceTimeout};
use self::pipe::LaunchPipes;
use clv_abi::agent::{AgentLaunch, AgentLaunchError, ControlResult, SHA256_BYTES};
use clv_abi::audit::DelegationDenial;
use clv_abi::goal::{CommitReceipt, GoalMonitorKind};
use clv_abi::net::{CRYPTO_SEED_PRESENT, FrameOperation, NETD_RESTARTED, unix_nanos};
use clv_abi::{
    ChildEvent, CompletionKind, GrantKind, LaunchParent, Program, ReplyKind, RequestKind,
    TaskCompletion, WaitCompletion,
};
use core::{mem::MaybeUninit, task::Poll};

use crate::arch::{TrapFrame, monotonic_nanos};
use crate::drivers::virtio::block::JournalDisk;
use crate::drivers::virtio::console::Port;
use crate::drivers::virtio::rng::NetSeeds;
use crate::fs::ramfs::{RamFs, TaskFs};
use crate::host_bridge::HostBridge;
use crate::ipc::pipe::Pipe;
use crate::ipc::{Message, MessageKind};
use crate::memory::address_space::AddressSpace;
use crate::programs::{
    ECHO_REPORT_TASK_INDEX, EXTERNAL_IMAGE_COUNT, GOAL_MONITOR_TASK_INDEX, INITIAL_TASK_INDEX,
    NETD_TASK_INDEX, SHELL_TASK_INDEX, TASK_COUNT, task_index,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum TaskState {
    Runnable,
    Suspended,
    WaitingForConsole,
    WaitingForChild(usize),
    WaitingForEvent,
    /// A monitor waits for a goal event or a newer denial snapshot.
    WaitingForGoal(usize),
    WaitingForMessage(usize),
    WaitingForPipeData(usize),
    WaitingForPipeSpace(usize),
    WaitingForNetwork(FrameOperation, Option<u64>),
    WaitingForHttpsResult,
    WaitingForHostReply,
    WaitingForJournalSave,
    SavingCheckpoint,
    Stopped,
}

impl TaskState {
    fn for_agent(suspended: bool) -> Self {
        if suspended {
            Self::Suspended
        } else {
            Self::Runnable
        }
    }

    fn wake_from(&mut self, wait: Self) {
        if *self == wait {
            *self = Self::Runnable;
        }
    }

    fn waits_for_result(self, handle: usize) -> bool {
        self == Self::WaitingForChild(handle)
            || self == Self::WaitingForMessage(handle)
            || self == Self::WaitingForEvent
    }

    fn waits_for_pipe(self, handle: usize) -> bool {
        self == Self::WaitingForPipeData(handle) || self == Self::WaitingForPipeSpace(handle)
    }

    fn waits_for_service(self) -> bool {
        matches!(
            self,
            Self::WaitingForHttpsResult | Self::WaitingForHostReply | Self::SavingCheckpoint
        )
    }

    // A child can make progress through a helper or service while its parent waits.
    fn can_finish(self, launch: usize) -> bool {
        match self {
            Self::Runnable | Self::WaitingForChild(_) | Self::WaitingForMessage(_) => true,
            Self::WaitingForPipeData(handle) | Self::WaitingForPipeSpace(handle) => {
                handle != launch
            }
            _ => self.waits_for_service(),
        }
    }
}

#[derive(Clone, Copy)]
struct PendingEvent {
    sequence: usize,
    kind: CompletionKind,
}

/// A single operation the shell entrusted to this particular launch.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LaunchGrant {
    ObserveGoal(usize),
    Monitor(GoalMonitorKind),
    /// The pending batch tracks one-use approval authority. The launch keeps its run deadline.
    ReviewRename {
        deadline_ns: Option<u64>,
    },
    /// The agent's original child launch. Every resume ends this suspension's grants.
    ResumeAgent(usize),
}

struct ChildLaunch {
    handle: usize,
    parent: LaunchParent,
    /// Output stays protected after the goal closes.
    guest_only: bool,
    grant: Option<LaunchGrant>,
    request: Option<Message>,
    reply: Option<Message>,
    legacy_file_reply: bool,
    pipes: LaunchPipes,
    completion: Option<TaskCompletion>,
    event: Option<PendingEvent>,
}

impl ChildLaunch {
    fn shell_output_is_protected(&self) -> bool {
        self.parent == LaunchParent::Shell && self.guest_only
    }
}

struct PreparedLaunch {
    program: Program,
    slot: usize,
    handle: usize,
    next_handle: usize,
    parent: LaunchParent,
    grant: Option<LaunchGrant>,
    read_handle_count: Option<usize>,
}

#[derive(Default)]
pub(crate) struct AgentRunOptions {
    pub(crate) suspended: bool,
    pub(crate) reply_bytes: Option<usize>,
    pub(crate) request: Option<Message>,
    pub(crate) checkpoint: bool,
    pub(crate) replace_checkpoint_generation: Option<u64>,
}

#[derive(Clone, Copy)]
pub(crate) enum LaunchScope<'a> {
    Plain,
    Directory(usize),
    File(usize),
    FileWithPipe(usize),
    ReadPair([usize; 2]),
    ReadHandles {
        sources: &'a [usize],
        stdio: bool,
    },
    Stdio,
    GoalObserver(usize),
    RenameReviewer(usize),
    ResumeSupervisor(usize),
    Goal {
        handle: usize,
        reply_bytes: Option<usize>,
    },
}

pub(crate) enum WaitResult<T> {
    Unavailable,
    Blocked,
    Ready(T),
}

pub(crate) enum AgentControlOutcome {
    Control(ControlResult),
    Recovered {
        goal: usize,
        launch: AgentLaunch,
        program: Program,
    },
}

pub(crate) enum Mailbox {
    LaunchRequest,
    ChildReply { handle: usize, show_protected: bool },
}

pub(crate) enum ReceiveResult {
    Error,
    Blocked,
    Protected,
    Ready {
        length: usize,
        sender: usize,
        tag: usize,
    },
}

struct Task {
    entry: usize,
    frame: TrapFrame,
    address_space: AddressSpace,
    fs: TaskFs,
    state: TaskState,
    timer_fired: bool,
    launch: Option<ChildLaunch>,
}

impl Task {
    fn boot(index: usize, address_space: AddressSpace, entry: usize, sstatus: usize) -> Self {
        Self {
            entry,
            frame: TrapFrame::new_user(entry, address_space.memory.stack_top(), index + 1, sstatus),
            address_space,
            fs: if index == SHELL_TASK_INDEX {
                TaskFs::at_root()
            } else {
                TaskFs::empty()
            },
            state: if index == SHELL_TASK_INDEX || index == INITIAL_TASK_INDEX {
                TaskState::Runnable
            } else {
                TaskState::Stopped
            },
            timer_fired: false,
            launch: None,
        }
    }

    fn has_launch(&self, handle: usize) -> bool {
        self.launch
            .as_ref()
            .is_some_and(|launch| launch.handle == handle)
    }
}

const NETD_STARTUP_TIMEOUT_NS: u64 = 500_000_000;

enum NetdState {
    Stopped,
    Starting { deadline: u64, restarted: bool },
    Ready { since: u64 },
}

// Boot initializes the table in place so unoptimized builds need room for
// one task at a time on the supervisor stack.
static mut BOOT_TASKS: MaybeUninit<[Task; TASK_COUNT]> = MaybeUninit::uninit();

pub(crate) struct Scheduler {
    tasks: &'static mut [Task; TASK_COUNT],
    external_elf_digests: [Option<[u8; SHA256_BYTES]>; EXTERNAL_IMAGE_COUNT],
    initial_status: usize,
    goal: Option<Goal>,
    last_closed_audit: Option<ClosedGoalAudit>,
    durable_disk: Option<JournalDisk>,
    read_only_tree: Option<CommitReceipt>,
    durable_commit: Option<DurableCommit>,
    checkpoint_disk: Option<CheckpointJournal>,
    host_bridge: Option<HostBridge>,
    https: HttpsState,
    netd_state: NetdState,
    netd_time_offset: i64,
    /// The dedicated monitor owns this snapshot from wakeup until its grant is used or revoked.
    monitor_report: Option<MonitorReport>,
    denial_watch: Option<DenialWatch>,
    // Child launches, goals and agents share a boot-unique handle sequence.
    next_handle: usize,
    next_event_sequence: usize,
    current: usize,
}

impl Scheduler {
    /// # Safety
    ///
    /// Only the boot hart may call this, and it may only call this once.
    pub(crate) unsafe fn new(
        images: [(AddressSpace, usize); TASK_COUNT],
        sstatus: usize,
        netd_time_offset: i64,
    ) -> Self {
        let table = (&raw mut BOOT_TASKS).cast::<[Task; TASK_COUNT]>();
        let slots = table.cast::<Task>();
        for (index, (space, entry)) in images.into_iter().enumerate() {
            // SAFETY: Each slot belongs to the boot hart and is written once.
            unsafe {
                slots
                    .add(index)
                    .write(Task::boot(index, space, entry, sstatus))
            };
        }
        // SAFETY: Every slot is initialized, and the scheduler owns the table.
        let tasks = unsafe { &mut *table };
        Self {
            tasks,
            external_elf_digests: [None; EXTERNAL_IMAGE_COUNT],
            initial_status: sstatus,
            goal: None,
            last_closed_audit: None,
            durable_disk: None,
            read_only_tree: None,
            durable_commit: None,
            checkpoint_disk: None,
            host_bridge: None,
            https: HttpsState::default(),
            netd_state: NetdState::Stopped,
            netd_time_offset,
            monitor_report: None,
            denial_watch: None,
            next_handle: 1,
            next_event_sequence: 0,
            current: INITIAL_TASK_INDEX,
        }
    }

    #[cfg(target_arch = "x86_64")]
    pub(crate) fn start_external_boot(&mut self, slots: [bool; EXTERNAL_IMAGE_COUNT]) {
        self.tasks[INITIAL_TASK_INDEX].state = TaskState::Stopped;
        self.current = SHELL_TASK_INDEX;
        for (program, present) in [Program::External, Program::External2]
            .into_iter()
            .zip(slots)
            .rev()
        {
            if present {
                self.current = task_index(program);
                self.tasks[self.current].state = TaskState::Runnable;
            }
        }
    }

    pub(crate) fn attach_host_bridge(&mut self, port: Option<Port>) {
        self.host_bridge = port.map(HostBridge::new);
    }

    pub(crate) fn set_external_elf_digests(
        &mut self,
        digests: [Option<[u8; SHA256_BYTES]>; EXTERNAL_IMAGE_COUNT],
    ) {
        self.external_elf_digests = digests;
    }

    pub(crate) fn host_bridge_port(&self) -> Option<&Port> {
        self.host_bridge.as_ref().map(HostBridge::port)
    }

    pub(crate) fn start_netd(&mut self, mac: [u8; 6], seeds: NetSeeds, restarted: bool) {
        let [a, b, c, d, e, f] = mac;
        let mut mac = u64::from_le_bytes([a, b, c, d, e, f, 0, 0]);
        let task = &mut self.tasks[NETD_TASK_INDEX];
        assert!(task.state == TaskState::Stopped);
        let mut frame = TrapFrame::new_user(
            task.entry,
            task.address_space.memory.stack_top(),
            NETD_TASK_INDEX + 1,
            self.initial_status,
        );
        if restarted {
            mac |= NETD_RESTARTED;
        }
        if let Some(seed) = seeds.crypto {
            mac |= CRYPTO_SEED_PRESENT;
            frame.set_startup_entropy(seed, task.address_space);
        }
        frame.set_startup_args(
            mac as usize,
            seeds.transport as usize,
            self.netd_time_offset as usize,
        );
        task.frame = frame;
        task.timer_fired = false;
        task.state = TaskState::Runnable;
        self.netd_state = NetdState::Starting {
            deadline: monotonic_nanos().saturating_add(NETD_STARTUP_TIMEOUT_NS),
            restarted,
        };
    }

    pub(crate) fn is_shell(&self) -> bool {
        self.current == SHELL_TASK_INDEX
    }

    pub(crate) fn wait_for_console(&mut self, frame: &mut TrapFrame) {
        self.block_current_or_idle(frame, TaskState::WaitingForConsole, true);
    }

    pub(crate) fn all_stopped(&self) -> bool {
        self.tasks
            .iter()
            .all(|task| task.state == TaskState::Stopped)
    }

    pub(crate) fn shell_waits_for_console(&self) -> bool {
        self.tasks[SHELL_TASK_INDEX].state == TaskState::WaitingForConsole
    }

    pub(crate) fn wake_console(&mut self) {
        self.tasks[SHELL_TASK_INDEX]
            .state
            .wake_from(TaskState::WaitingForConsole);
    }

    pub(crate) fn is_netd(&self) -> bool {
        self.current == NETD_TASK_INDEX
    }

    pub(crate) fn netd_startup_deadline(&self) -> Option<u64> {
        match self.netd_state {
            NetdState::Starting { deadline, .. } => Some(deadline),
            _ => None,
        }
    }

    pub(crate) fn acknowledge_netd_ready(&mut self) -> Option<bool> {
        let NetdState::Starting {
            deadline,
            restarted,
        } = self.netd_state
        else {
            return None;
        };
        let now = monotonic_nanos();
        if now >= deadline {
            return None;
        }
        self.netd_state = NetdState::Ready { since: now };
        Some(restarted)
    }

    pub(crate) fn netd_ready(&self) -> bool {
        self.netd_ready_since().is_some()
    }

    pub(crate) fn netd_ready_since(&self) -> Option<u64> {
        match self.netd_state {
            NetdState::Ready { since } => Some(since),
            _ => None,
        }
    }

    pub(crate) fn stop_netd(&mut self, fs: &mut RamFs) {
        self.stop_task(NETD_TASK_INDEX, fs, TaskCompletion::CANCELLED);
    }

    pub(crate) fn netd_unix_time(&self) -> Option<usize> {
        unix_nanos(monotonic_nanos(), self.netd_time_offset)
            .map(|nanos| (nanos / 1_000_000_000) as usize)
    }

    pub(crate) fn wake_netd(&mut self, receive: bool, transmit: bool) {
        let state = &mut self.tasks[NETD_TASK_INDEX].state;
        if let TaskState::WaitingForNetwork(operation, deadline) = *state {
            let ready = match operation {
                FrameOperation::Receive => receive,
                FrameOperation::Transmit => transmit,
            };
            if ready || deadline.is_some_and(|at| monotonic_nanos() >= at) {
                *state = TaskState::Runnable;
            }
        }
    }

    pub(crate) fn netd_deadline(&self) -> Option<u64> {
        match self.tasks[NETD_TASK_INDEX].state {
            TaskState::WaitingForNetwork(_, deadline) => deadline,
            _ => None,
        }
    }

    pub(crate) fn wait_for_network(
        &mut self,
        frame: &mut TrapFrame,
        operation: FrameOperation,
        deadline: Option<u64>,
    ) {
        // A frame wait can resume on a NIC interrupt or a timer deadline.
        self.block_current_or_idle(
            frame,
            TaskState::WaitingForNetwork(operation, deadline),
            true,
        );
    }

    pub(crate) fn attach_durable_disk(&mut self, disk: Option<JournalDisk>) {
        self.durable_disk = disk;
    }

    #[cfg(target_arch = "riscv64")]
    pub(crate) fn record_read_only_tree(&mut self, receipt: CommitReceipt) {
        self.read_only_tree = Some(receipt);
    }

    pub(crate) fn journal_disks(&self) -> impl Iterator<Item = &JournalDisk> {
        self.durable_disk
            .iter()
            .chain(self.checkpoint_disk.iter().map(|journal| &journal.disk))
    }

    pub(crate) fn journal_save_wakeup(&self) -> Option<u64> {
        self.journal_disks()
            .filter_map(JournalDisk::save_wakeup)
            .min()
    }

    pub(crate) fn wait_for_journal_save(&mut self, frame: &mut TrapFrame) {
        self.block_current_or_idle(frame, TaskState::WaitingForJournalSave, true);
    }

    pub(crate) fn wake_journal_saves(&mut self, source: Option<u32>, fs: &mut RamFs) {
        let mut completed = false;
        if let Some(disk) = &mut self.durable_disk
            && let Poll::Ready(saved) = disk.poll_save(source)
        {
            let commit = self
                .durable_commit
                .as_mut()
                .expect("pending durable commit");
            commit.saved = Some(saved);
            completed = true;
        }
        if let Some(journal) = &mut self.checkpoint_disk
            && let Poll::Ready(saved) = journal.disk.poll_save(source)
        {
            self.finish_checkpoint_write(saved, fs);
            completed = true;
        }
        if completed {
            self.tasks[SHELL_TASK_INDEX]
                .state
                .wake_from(TaskState::WaitingForJournalSave);
        }
    }

    pub(crate) fn host_request_pending(&self) -> bool {
        self.host_bridge
            .as_ref()
            .is_some_and(HostBridge::is_pending)
    }

    pub(crate) fn wait_for_host_reply(&mut self, frame: &mut TrapFrame) {
        self.block_current_or_idle(frame, TaskState::WaitingForHostReply, true);
        // A receipt can already be in the receive queue when its waiter first registers.
        self.wake_host_reply(true);
    }

    fn host_reply_waiter(&self) -> Option<(usize, u64)> {
        let (owner, deadline) = self.host_bridge.as_ref()?.pending_request()?;
        let index = self.live_parent(owner)?;
        (self.tasks[index].state == TaskState::WaitingForHostReply).then_some((index, deadline))
    }

    pub(crate) fn host_reply_deadline(&self) -> Option<u64> {
        self.host_reply_waiter().map(|(_, deadline)| deadline)
    }

    pub(crate) fn wake_host_reply(&mut self, check_receive_queue: bool) {
        let Some((index, deadline)) = self.host_reply_waiter() else {
            return;
        };
        if (check_receive_queue || monotonic_nanos() >= deadline)
            && self
                .host_bridge
                .as_mut()
                .and_then(HostBridge::prepare_reply)
                .is_some()
        {
            self.tasks[index].state = TaskState::Runnable;
        }
    }

    pub(crate) fn current_id(&self) -> usize {
        self.current + 1
    }

    pub(crate) fn task_has_protected_output(&self, task_id: usize) -> bool {
        self.tasks[task_id - 1]
            .launch
            .as_ref()
            .is_some_and(|launch| launch.guest_only)
    }

    pub(crate) fn current_frame(&self) -> &TrapFrame {
        &self.tasks[self.current].frame
    }

    pub(crate) fn address_space(&self) -> AddressSpace {
        self.tasks[self.current].address_space
    }

    pub(crate) fn timer_fired(&self) -> bool {
        self.tasks[self.current].timer_fired
    }

    pub(crate) fn task_fs(&mut self) -> &mut TaskFs {
        &mut self.tasks[self.current].fs
    }

    pub(crate) fn rmdir(&self, fs: &mut RamFs, path: &[u8]) -> Option<usize> {
        let live_task_fs = self
            .tasks
            .iter()
            .filter(|task| task.state != TaskState::Stopped)
            .map(|task| &task.fs);
        self.tasks[self.current]
            .fs
            .rmdir(fs, path, live_task_fs, |directory| {
                self.goal
                    .as_ref()
                    .is_some_and(|goal| goal.pins_directory(directory))
            })
    }

    pub(crate) fn spawn(
        &mut self,
        fs: &mut RamFs,
        program: usize,
        scope: LaunchScope<'_>,
        request: Option<Message>,
    ) -> Option<usize> {
        self.start_child(fs, program, scope, request, None, TaskState::Runnable)
    }

    pub(crate) fn run_agent(
        &mut self,
        fs: &mut RamFs,
        goal: usize,
        program: usize,
        options: AgentRunOptions,
    ) -> Result<Poll<AgentLaunch>, AgentLaunchError> {
        use AgentLaunchError::{ProgramDigestMismatch, Unavailable};

        let expected = self.shell_goal(goal).ok_or(Unavailable)?.agent_digest;
        if let Some(expected) = expected {
            let loaded = Program::from_raw(program)
                .and_then(Program::external_slot)
                .and_then(|slot| self.external_elf_digests[slot]);
            if loaded != Some(expected) {
                return Err(ProgramDigestMismatch);
            }
        }
        let agent = self.next_handle;
        let binding =
            AgentBinding::resolve(agent, program, options.request.as_ref(), expected.is_some())
                .ok_or(Unavailable)?;
        let checkpoint = if options.checkpoint {
            Some(self.check_checkpoint_launch(
                goal,
                binding,
                Program::from_raw(program).ok_or(Unavailable)?,
                &options,
            )?)
        } else {
            None
        };
        let await_write = matches!(
            checkpoint,
            Some(CheckpointLaunch::Host(_) | CheckpointLaunch::Native(_))
        );
        let child = self
            .start_child(
                fs,
                program,
                LaunchScope::Goal {
                    handle: goal,
                    reply_bytes: options.reply_bytes,
                },
                options.request,
                Some(binding),
                TaskState::for_agent(options.suspended || await_write),
            )
            .ok_or(Unavailable)?;
        if checkpoint.is_some() {
            self.arm_checkpoint(child);
        }
        let launch = AgentLaunch { agent, child };
        Ok(match checkpoint {
            Some(checkpoint) => self.begin_checkpoint_launch(checkpoint, goal, launch, fs),
            None => Poll::Ready(launch),
        })
    }

    fn prepare_launch(
        &self,
        program: Program,
        agent: Option<usize>,
        parent: LaunchParent,
        grant: Option<LaunchGrant>,
    ) -> Result<PreparedLaunch, DelegationDenial> {
        let slot = match (program, grant) {
            (Program::Echo, Some(LaunchGrant::Monitor(_))) => GOAL_MONITOR_TASK_INDEX,
            (Program::Echo, Some(_)) => ECHO_REPORT_TASK_INDEX,
            _ => task_index(program),
        };
        let task = &self.tasks[slot];
        if task.entry == 0 {
            return Err(DelegationDenial::UnknownProgram);
        }
        // Relaunching can discard one's own results, but never another live parent's.
        let other_results = task.launch.as_ref().is_some_and(|previous| {
            previous.parent != parent
                && (previous.reply.is_some()
                    || previous.completion.is_some()
                    || previous.event.is_some()
                    || previous
                        .pipes
                        .stdout
                        .as_ref()
                        .is_some_and(Pipe::reader_open))
                && self.live_parent(previous.parent).is_some()
        });
        if task.state != TaskState::Stopped || other_results {
            return Err(DelegationDenial::ProgramBusy);
        }
        // An agent takes the first handle of the pair. Commit the sequence only on success.
        let handle = match agent {
            Some(agent) => agent
                .checked_add(1)
                .ok_or(DelegationDenial::LaunchHandlesExhausted)?,
            None => self.next_handle,
        };
        let next_handle = handle
            .checked_add(1)
            .ok_or(DelegationDenial::LaunchHandlesExhausted)?;
        Ok(PreparedLaunch {
            program,
            slot,
            handle,
            next_handle,
            parent,
            grant,
            read_handle_count: None,
        })
    }

    fn start_child(
        &mut self,
        fs: &mut RamFs,
        program: usize,
        scope: LaunchScope<'_>,
        request: Option<Message>,
        agent: Option<AgentBinding>,
        initial_state: TaskState,
    ) -> Option<usize> {
        if self.current != SHELL_TASK_INDEX {
            return None;
        }
        let program = Program::from_raw(program)?;
        let grant = match scope {
            LaunchScope::GoalObserver(handle) => {
                self.shell_goal(handle)?;
                Some(LaunchGrant::ObserveGoal(handle))
            }
            LaunchScope::ResumeSupervisor(agent) => Some(self.agent_resume_grant(agent)?),
            LaunchScope::RenameReviewer(handle) => {
                let goal = self.shell_goal(handle)?;
                let deadline_ns = if program == Program::External {
                    Some(goal.external_reviewer_deadline()?)
                } else {
                    None
                };
                Some(LaunchGrant::ReviewRename { deadline_ns })
            }
            _ => None,
        };
        let mut launch = self
            .prepare_launch(
                program,
                agent.map(|binding| binding.handle),
                LaunchParent::Shell,
                grant,
            )
            .ok()?;
        let task_fs = match scope {
            LaunchScope::Plain
            | LaunchScope::Stdio
            | LaunchScope::GoalObserver(_)
            | LaunchScope::ResumeSupervisor(_) => TaskFs::empty(),
            LaunchScope::RenameReviewer(handle) => {
                self.goal
                    .as_mut()?
                    .bind_rename_reviewer(handle, launch.handle, program)?;
                TaskFs::empty()
            }
            LaunchScope::Goal {
                handle: goal,
                reply_bytes,
            } => {
                let active = self.goal.as_mut()?;
                let requested = self.tasks[launch.slot].address_space.writable_user_pages();
                if !active.admits_writable_pages(self.tasks, requested, false) {
                    return None;
                }
                active.start(
                    goal,
                    launch.handle,
                    agent,
                    reply_bytes,
                    request.as_ref(),
                    fs,
                )?
            }
            LaunchScope::Directory(fd) => {
                self.tasks[self.current]
                    .fs
                    .grant(fs, fd, GrantKind::Directory)?
            }
            LaunchScope::File(fd) | LaunchScope::FileWithPipe(fd) => {
                self.tasks[self.current].fs.grant(fs, fd, GrantKind::File)?
            }
            LaunchScope::ReadPair(handles) => self.tasks[self.current]
                .fs
                .grant_read_handles(fs, &handles)?,
            LaunchScope::ReadHandles { sources, .. } => {
                launch.read_handle_count = Some(sources.len());
                self.tasks[self.current]
                    .fs
                    .grant_read_handles(fs, sources)?
            }
        };
        let pipes = match scope {
            #[cfg(feature = "qemu-goal-cpu-time-test")]
            LaunchScope::Goal { .. } if launch.program == Program::Grep => LaunchPipes::stdio(),
            LaunchScope::Stdio | LaunchScope::ReadHandles { stdio: true, .. } => {
                LaunchPipes::stdio()
            }
            LaunchScope::FileWithPipe(_) => LaunchPipes {
                stdin: None,
                stdout: Some(Pipe::new()),
            },
            _ => LaunchPipes::default(),
        };
        #[cfg(feature = "qemu-uart-input-test")]
        if launch.program == Program::Echo {
            // Wait for a queued byte before making the console-read probe runnable.
            crate::drivers::uart::wait_for_test_input();
        }
        Some(self.install_child(launch, task_fs, request, pipes, initial_state))
    }

    fn install_child(
        &mut self,
        launch: PreparedLaunch,
        task_fs: TaskFs,
        request: Option<Message>,
        pipes: LaunchPipes,
        initial_state: TaskState,
    ) -> usize {
        let PreparedLaunch {
            slot,
            handle,
            next_handle,
            parent,
            grant,
            read_handle_count,
            ..
        } = launch;
        let guest_only = self.protected_member(handle);
        let task = &mut self.tasks[slot];
        let mut frame = TrapFrame::new_user(
            task.entry,
            task.address_space.memory.stack_top(),
            slot + 1,
            self.initial_status,
        );
        let startup_grant =
            task_fs
                .startup_grant()
                .map(|(fd, kind, second)| match read_handle_count {
                    Some(count) => (fd, GrantKind::ReadHandles, Some(count)),
                    None => (fd, kind, second),
                });
        if let Some((fd, kind, extra)) = startup_grant {
            let extra = extra.unwrap_or(if pipes.stdout.is_some() { handle } else { 0 });
            frame.set_startup_args(fd, kind as usize, extra);
        } else if pipes.stdin.is_some() {
            frame.set_startup_args(0, 0, handle);
        }
        #[cfg(all(target_arch = "riscv64", feature = "qemu-supervisor-memory-test"))]
        crate::arch::riscv64::trap::supervisor_memory_test::configure_probe(slot, &mut frame);
        // SAFETY: This slot is stopped and its stack, data and template frames
        // are mapped in the supervisor identity map.
        unsafe { task.address_space.reset_user_memory() };
        task.frame = frame;
        task.fs = task_fs;
        task.timer_fired = false;
        // Older children use an in-band status byte to answer a file read.
        let legacy_file_reply = matches!(startup_grant, Some((_, GrantKind::File, _)))
            || request
                .as_ref()
                .is_some_and(|message| message.kind == MessageKind::Request(RequestKind::ReadFile));
        task.launch = Some(ChildLaunch {
            handle,
            parent,
            guest_only,
            grant,
            request,
            reply: None,
            legacy_file_reply,
            pipes,
            completion: None,
            event: None,
        });
        task.state = initial_state;
        self.next_handle = next_handle;
        handle
    }

    pub(crate) fn wait_child(
        &mut self,
        handle: usize,
        show_protected: bool,
        frame: &mut TrapFrame,
    ) -> WaitResult<WaitCompletion> {
        let Some((launch, state)) = self.launch_for_parent(handle) else {
            return WaitResult::Unavailable;
        };
        if let Some(completion) = launch.completion {
            if launch.shell_output_is_protected()
                && !show_protected
                && !matches!(completion, TaskCompletion::Cancelled(_))
            {
                return WaitResult::Ready(WaitCompletion::Protected(completion.kind_and_value().0));
            }
            launch.completion = None;
            return WaitResult::Ready(WaitCompletion::Collected(completion));
        }
        let state = *state;
        let can_wake_while_idle = self.child_can_wake_while_idle(state, handle);
        if (state.can_finish(handle) || can_wake_while_idle)
            && self.can_wait_for_monitor(handle)
            && self.block_current_or_idle(
                frame,
                TaskState::WaitingForChild(handle),
                can_wake_while_idle,
            )
        {
            WaitResult::Blocked
        } else {
            WaitResult::Unavailable
        }
    }

    pub(crate) fn wait_event(&mut self, frame: &mut TrapFrame) -> WaitResult<ChildEvent> {
        if self.current != SHELL_TASK_INDEX {
            return WaitResult::Unavailable;
        }
        let oldest = self
            .tasks
            .iter_mut()
            .filter_map(|task| {
                let launch = task.launch.as_mut()?;
                let event = launch.event?;
                Some((launch, event))
            })
            .min_by_key(|(_, event)| event.sequence);
        if let Some((launch, event)) = oldest {
            launch.event = None;
            return WaitResult::Ready(ChildEvent::Completed {
                handle: launch.handle,
                kind: event.kind,
            });
        }
        let mut can_finish = false;
        let mut can_wake_while_idle = false;
        for task in self.tasks.iter() {
            if let Some(launch) = &task.launch
                && launch.parent == LaunchParent::Shell
                && self.can_wait_for_monitor(launch.handle)
            {
                can_finish |= task.state.can_finish(launch.handle);
                can_wake_while_idle |= self.child_can_wake_while_idle(task.state, launch.handle);
            }
        }
        if (can_finish || can_wake_while_idle)
            && self.block_current_or_idle(frame, TaskState::WaitingForEvent, can_wake_while_idle)
        {
            WaitResult::Blocked
        } else {
            WaitResult::Ready(ChildEvent::Empty)
        }
    }

    pub(crate) fn send_reply(
        &mut self,
        kind: Option<ReplyKind>,
        length: usize,
        copy: impl FnOnce(&mut [u8]) -> bool,
    ) -> Option<usize> {
        let parent = self.live_parent(self.tasks[self.current].launch.as_ref()?.parent)?;
        let sender = self.current_id();
        let launch = self.tasks[self.current].launch.as_mut()?;
        if launch.reply.is_some() {
            return None;
        }
        let mut reply = Message::new(
            sender,
            MessageKind::Reply(kind.unwrap_or(ReplyKind::Echo)),
            length,
            copy,
        )?;
        if kind.is_none() && launch.legacy_file_reply {
            reply.decode_legacy_file_reply();
        }
        if let Some(goal) = &mut self.goal {
            let decision = goal.charge_reply(launch.handle, length);
            if let MessageKind::Reply(kind) = reply.kind {
                goal.record_wasm_reply(launch.handle, kind, reply.bytes(false), decision.is_ok());
            }
            if let Err(event) = decision {
                self.record_denial(event);
                return None;
            }
        }
        launch.reply = Some(reply);
        let handle = launch.handle;
        self.tasks[parent]
            .state
            .wake_from(TaskState::WaitingForMessage(handle));
        Some(length)
    }

    pub(crate) fn receive_message(
        &mut self,
        mailbox: Mailbox,
        legacy: bool,
        frame: &mut TrapFrame,
        copy: impl FnOnce(&[u8]) -> bool,
    ) -> ReceiveResult {
        let pending = match mailbox {
            Mailbox::LaunchRequest => self.tasks[self.current]
                .launch
                .as_mut()
                .map(|launch| (&mut launch.request, None)),
            Mailbox::ChildReply {
                handle,
                show_protected,
            } => {
                let Some((launch, state)) = self.launch_for_parent(handle) else {
                    return ReceiveResult::Error;
                };
                if launch.shell_output_is_protected() && launch.reply.is_some() && !show_protected {
                    return ReceiveResult::Protected;
                }
                Some((&mut launch.reply, Some((handle, *state))))
            }
        };
        let Some((pending, wait_for)) = pending else {
            return ReceiveResult::Error;
        };
        if let Some(message) = pending.as_ref() {
            let bytes = message.bytes(legacy);
            if !copy(bytes) {
                return ReceiveResult::Error;
            }
            let result = ReceiveResult::Ready {
                length: bytes.len(),
                sender: message.sender,
                tag: message.kind.tag(),
            };
            let collection = match (wait_for, message.kind) {
                (Some((child, _)), MessageKind::Reply(kind)) => Some((child, kind)),
                _ => None,
            };
            *pending = None;
            if let Some((child, kind)) = collection {
                self.record_wasm_collection(child, kind);
            }
            return result;
        }
        match wait_for {
            Some((handle, state)) if state.waits_for_pipe(handle) => ReceiveResult::Error,
            Some((handle, state))
                if state.can_finish(handle)
                    && self.can_wait_for_monitor(handle)
                    && self.block_current_or_idle(
                        frame,
                        TaskState::WaitingForMessage(handle),
                        state.waits_for_service(),
                    ) =>
            {
                ReceiveResult::Blocked
            }
            _ => ReceiveResult::Ready {
                length: 0,
                sender: 0,
                tag: 0,
            },
        }
    }

    pub(crate) fn preempt(&mut self, frame: &mut TrapFrame) -> bool {
        let task = &mut self.tasks[self.current];
        task.timer_fired = true;
        task.frame = *frame;
        self.switch(frame)
    }

    pub(crate) fn stop_current(&mut self, fs: &mut RamFs, completion: TaskCompletion) {
        self.stop_task(self.current, fs, completion);
        self.checkpoint_after_helper_exit(self.current, completion, fs);
        if self.current == SHELL_TASK_INDEX {
            if let Some(bridge) = &mut self.host_bridge {
                bridge.release(LaunchParent::Shell);
            }
            self.release_shell_goal(fs);
            for task in self.tasks.iter_mut() {
                if let Some(launch) = &mut task.launch {
                    launch.reply = None;
                    launch.event = None;
                    launch.close_parent_pipes(&mut task.state);
                }
            }
        } else if let Some(launch) = &self.tasks[self.current].launch {
            self.cancel_delegated_helpers(launch.handle, fs);
        }
        self.wake_goal_monitor();
    }

    fn stop_task(&mut self, index: usize, fs: &mut RamFs, completion: TaskCompletion) {
        if index == NETD_TASK_INDEX {
            self.netd_state = NetdState::Stopped;
        }
        self.stop_https_task(index, completion);
        if index == GOAL_MONITOR_TASK_INDEX {
            self.stop_goal_monitor(completion);
        }
        let shell_live = self.tasks[SHELL_TASK_INDEX].state != TaskState::Stopped;
        let task = &mut self.tasks[index];
        task.state = TaskState::Stopped;
        if index == NETD_TASK_INDEX {
            // SAFETY: The service is stopped and the supervisor maps its reserved stack frames.
            unsafe { task.address_space.clear_user_stack() };
            #[cfg(feature = "qemu-netd-restart-test")]
            {
                // SAFETY: The same stopped service still owns its stack frames.
                assert!(unsafe { task.address_space.user_stack_is_clear() });
                if let TaskCompletion::Exited(status) = completion {
                    crate::drivers::uart::write(b"netd exit status=");
                    crate::console::write_hex(status);
                    crate::drivers::uart::write(b"\r\n");
                }
                crate::drivers::uart::write(b"netd stopped stack cleared\r\n");
            }
        }
        task.fs.close_all(fs);
        if let Some(launch) = &mut task.launch {
            if let Some(bridge) = &mut self.host_bridge {
                bridge.release(LaunchParent::Agent(launch.handle));
            }
            launch.grant = None;
            launch.request = None;
            launch.completion = Some(completion);
            let last_goal_member = self
                .goal
                .as_mut()
                .is_some_and(|goal| goal.finish_child(launch.handle, completion, fs));
            if shell_live && launch.parent == LaunchParent::Shell {
                launch.event = Some(PendingEvent {
                    sequence: self.next_event_sequence,
                    kind: completion.kind_and_value().0,
                });
                // Spawn checks for handle exhaustion. One event per launch keeps this count in range.
                self.next_event_sequence += 1;
            }
            launch.close_child_pipes();
            let handle = launch.handle;
            let owner = launch.parent;
            if let Some(parent) = self.live_parent(owner) {
                let state = &mut self.tasks[parent].state;
                if state.waits_for_result(handle) || state.waits_for_pipe(handle) {
                    *state = TaskState::Runnable;
                }
            }
            for task in self.tasks.iter_mut() {
                if let Some(launch) = &mut task.launch
                    && launch.parent == LaunchParent::Agent(handle)
                {
                    launch.close_parent_pipes(&mut task.state);
                }
            }
            if last_goal_member {
                // The monitor is outside the goal's member set.
                self.revoke_untriggered_denial_watch(fs);
            }
        }
    }

    fn launch_index(&self, handle: usize) -> Option<usize> {
        self.tasks.iter().position(|task| task.has_launch(handle))
    }

    fn live_parent(&self, parent: LaunchParent) -> Option<usize> {
        let index = match parent {
            LaunchParent::Shell => SHELL_TASK_INDEX,
            LaunchParent::Agent(handle) => self.launch_index(handle)?,
        };
        (self.tasks[index].state != TaskState::Stopped).then_some(index)
    }

    fn launch_for_parent(&mut self, handle: usize) -> Option<(&mut ChildLaunch, &mut TaskState)> {
        let index = self.launch_index(handle)?;
        if self.live_parent(self.tasks[index].launch.as_ref()?.parent) != Some(self.current) {
            return None;
        }
        let task = &mut self.tasks[index];
        Some((task.launch.as_mut()?, &mut task.state))
    }

    fn block_current(&mut self, frame: &mut TrapFrame, state: TaskState) -> bool {
        self.block_current_or_idle(frame, state, false)
    }

    fn block_current_or_idle(
        &mut self,
        frame: &mut TrapFrame,
        state: TaskState,
        can_wake_while_idle: bool,
    ) -> bool {
        // Keep the ECALL's PC so the task retries its syscall after waking.
        let current = self.current;
        self.tasks[current].frame = *frame;
        // A parked shell can still wake on input and drive pipe and monitor progress.
        if !self.switch(frame) && !can_wake_while_idle && !self.shell_waits_for_console() {
            return false;
        }
        self.tasks[current].state = state;
        true
    }

    fn child_can_wake_while_idle(&self, state: TaskState, handle: usize) -> bool {
        state.waits_for_service()
            || (state == TaskState::Suspended
                && self.is_shell()
                && self.child_has_goal_deadline(handle))
    }

    pub(crate) fn current_is_runnable(&self) -> bool {
        self.tasks[self.current].state == TaskState::Runnable
    }

    pub(crate) fn resume_runnable(&mut self, frame: &mut TrapFrame) -> bool {
        if self.current_is_runnable() {
            *frame = self.tasks[self.current].frame;
            true
        } else {
            self.switch(frame)
        }
    }

    fn switch(&mut self, frame: &mut TrapFrame) -> bool {
        let Some(next) = (1..TASK_COUNT)
            .map(|offset| (self.current + offset) % TASK_COUNT)
            .find(|&index| self.tasks[index].state == TaskState::Runnable)
        else {
            return false;
        };

        self.current = next;
        *frame = self.tasks[next].frame;
        true
    }
}
