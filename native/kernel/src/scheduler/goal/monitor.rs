use clv_abi::audit::{
    DenialAlert, DenialEvent, DenialSnapshot, PublicationObservation, ReflexRecord,
};
use clv_abi::goal::{
    DenialAction, DenialOutcome, DenialWatchMetrics, DenialWatchPhase, DenialWatchRequest,
    DenialWatchStatus, GoalDeadline, GoalMonitorKind, GoalMonitorOptions, GoalObservation,
    GoalStatus,
};
use clv_abi::{LaunchParent, Program, ReplyKind, RequestKind, TaskCompletion};

use crate::arch::{TrapFrame, monotonic_nanos};
use crate::fs::ramfs::{RamFs, TaskFs};
use crate::ipc::{Message, MessageKind};
use crate::programs::{GOAL_MONITOR_TASK_INDEX, SHELL_TASK_INDEX};
use crate::scheduler::{LaunchGrant, Scheduler, TaskState, WaitResult};

use super::GoalFileRevocation;

#[derive(Clone, Copy)]
pub(in crate::scheduler) enum MonitorReport {
    Goal(GoalObservation),
    Publication(PublicationObservation),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DenialWatchState {
    Armed { restart_once: bool },
    RetryPending { faulted_launch: usize },
    Alerted { preview: Option<GoalFileRevocation> },
    Expired,
}

pub(in crate::scheduler) struct DenialWatch {
    goal: usize,
    rule: DenialWatchRequest,
    deadline: GoalDeadline,
    state: DenialWatchState,
    first: Option<DenialEvent>,
    denials: u32,
    last_sample: u32,
    metrics: DenialWatchMetrics,
}

impl DenialWatch {
    fn threshold_met(&self) -> bool {
        self.denials >= u32::from(self.rule.threshold)
    }

    fn wake_monitor(&mut self, state: &mut TaskState) {
        if *state == TaskState::WaitingForGoal(self.goal) {
            *state = TaskState::Runnable;
            self.metrics.wakeups += 1;
        }
    }

    fn pending_deadline(&self) -> Option<u64> {
        match (self.state, self.deadline) {
            (
                DenialWatchState::Armed { .. } | DenialWatchState::RetryPending { .. },
                GoalDeadline::At(deadline),
            ) => Some(deadline),
            _ => None,
        }
    }
}

fn deadline_is_due(deadline: Option<u64>) -> bool {
    deadline.is_some_and(|deadline| monotonic_nanos() >= deadline)
}

impl Scheduler {
    pub(crate) fn launch_goal_monitor(
        &mut self,
        goal: usize,
        kind: GoalMonitorKind,
        threshold: usize,
        action: DenialAction,
        options: GoalMonitorOptions,
    ) -> Option<usize> {
        let watched_goal = self.shell_goal(goal)?;
        let rule = if kind.is_denial_watch() {
            if !watched_goal.is_active() {
                return None;
            }
            Some(DenialWatchRequest::new(kind, threshold.max(1), action)?)
        } else {
            if action != DenialAction::Notify
                || options.restart_once
                || options.timeout_ms.is_some()
            {
                return None;
            }
            None
        };
        let deadline = match options.timeout_ms {
            Some(ms) => GoalDeadline::after_millis(monotonic_nanos(), ms)?,
            None => GoalDeadline::Unlimited,
        };
        let handle = self.install_goal_monitor(goal, kind, rule)?;
        self.denial_watch = rule.map(|rule| DenialWatch {
            goal,
            rule,
            deadline,
            state: DenialWatchState::Armed {
                restart_once: options.restart_once,
            },
            first: None,
            denials: 0,
            last_sample: 0,
            metrics: DenialWatchMetrics::default(),
        });
        Some(handle)
    }

    fn install_goal_monitor(
        &mut self,
        goal: usize,
        kind: GoalMonitorKind,
        rule: Option<DenialWatchRequest>,
    ) -> Option<usize> {
        // The owner can collect across goal closure, in either reply/status order.
        if self.tasks[GOAL_MONITOR_TASK_INDEX]
            .launch
            .as_ref()
            .is_some_and(|previous| previous.reply.is_some() || previous.completion.is_some())
        {
            return None;
        }
        let launch = self
            .prepare_launch(
                Program::Echo,
                None,
                LaunchParent::Shell,
                Some(LaunchGrant::Monitor(kind)),
            )
            .ok()?;
        let watch_request = rule.map(DenialWatchRequest::encode);
        let (request_kind, payload): (RequestKind, &[u8]) = match kind {
            GoalMonitorKind::Finish => (RequestKind::ObserveGoal, &[]),
            GoalMonitorKind::Publication => (RequestKind::ObservePublication, &[]),
            GoalMonitorKind::ReadDenial
            | GoalMonitorKind::ReadBudgetDenial
            | GoalMonitorKind::GoalReadBudgetDenial
            | GoalMonitorKind::HelperReadBudgetDenial
            | GoalMonitorKind::ReplyBudgetDenial
            | GoalMonitorKind::EgressDenial(_)
            | GoalMonitorKind::FileStageDenial
            | GoalMonitorKind::HttpsDenial(_) => {
                (RequestKind::WatchDenials, watch_request.as_ref()?)
            }
        };
        let request = Message::new(
            self.current_id(),
            MessageKind::Request(request_kind),
            payload.len(),
            |request| {
                request.copy_from_slice(payload);
                true
            },
        )?;
        let handle = self.install_child(
            launch,
            TaskFs::empty(),
            Some(request),
            Default::default(),
            TaskState::WaitingForGoal(goal),
        );
        // Finish and publication can report a snapshot from before the launch.
        self.wake_goal_monitor();
        Some(handle)
    }

    pub(crate) fn restart_finish_monitor(&mut self, goal: usize) -> Option<usize> {
        let (status, deadline) = self.goal_status(goal)?;
        if !matches!(
            status,
            GoalStatus::Completed { .. } | GoalStatus::Failed { .. }
        ) || deadline == GoalDeadline::Expired
        {
            return None;
        }
        self.launch_goal_monitor(
            goal,
            GoalMonitorKind::Finish,
            0,
            DenialAction::Notify,
            GoalMonitorOptions::default(),
        )
    }

    pub(crate) fn restart_denial_watch(&mut self, handle: usize) -> Option<usize> {
        let watch = self.denial_watch.as_ref()?;
        if watch.state
            != (DenialWatchState::RetryPending {
                faulted_launch: handle,
            })
            || deadline_is_due(watch.pending_deadline())
        {
            return None;
        }
        let goal = self.shell_goal(watch.goal)?;
        if goal.deadline == GoalDeadline::Expired || (!goal.is_active() && !watch.threshold_met()) {
            return None;
        }
        let replacement =
            self.install_goal_monitor(watch.goal, watch.rule.selector, Some(watch.rule))?;
        let watch = self
            .denial_watch
            .as_mut()
            .expect("replacement has a pending watch");
        watch.state = DenialWatchState::Armed {
            restart_once: false,
        };
        // The replacement must receive its own authenticated sample.
        watch.last_sample = 0;
        if watch.threshold_met() {
            watch.wake_monitor(&mut self.tasks[GOAL_MONITOR_TASK_INDEX].state);
        }
        Some(replacement)
    }

    pub(crate) fn denial_watch_deadline(&self) -> Option<u64> {
        self.denial_watch.as_ref()?.pending_deadline()
    }

    /// Retire due watch authority before dispatch. The return value identifies a stopped caller.
    pub(crate) fn expire_denial_watch_if_due(&mut self, fs: &mut RamFs) -> bool {
        let Some(watch) = &mut self.denial_watch else {
            return false;
        };
        if !deadline_is_due(watch.pending_deadline()) {
            return false;
        }
        let armed = matches!(watch.state, DenialWatchState::Armed { .. });
        watch.state = DenialWatchState::Expired;
        if armed {
            self.stop_task(GOAL_MONITOR_TASK_INDEX, fs, TaskCompletion::CANCELLED);
        }
        armed && self.current == GOAL_MONITOR_TASK_INDEX
    }

    pub(in crate::scheduler) fn wake_goal_monitor(&mut self) {
        let task = &mut self.tasks[GOAL_MONITOR_TASK_INDEX];
        let TaskState::WaitingForGoal(handle) = task.state else {
            return;
        };
        let Some(LaunchGrant::Monitor(kind)) = task.launch.as_ref().and_then(|launch| launch.grant)
        else {
            return;
        };
        let Some(goal) = self.goal.as_ref().filter(|goal| goal.handle == handle) else {
            return;
        };
        let report = match kind {
            GoalMonitorKind::Finish if !goal.is_active() => {
                Some(MonitorReport::Goal(goal.observation()))
            }
            GoalMonitorKind::Publication => goal.publication_report.map(MonitorReport::Publication),
            _ => None,
        };
        if let Some(report) = report {
            self.monitor_report = Some(report);
            task.state = TaskState::Runnable;
        }
    }

    pub(crate) fn observe_goal(&mut self, deliver: impl FnOnce(&[u8]) -> bool) -> Option<usize> {
        let grant = self.tasks[self.current].launch.as_ref()?.grant?;
        let report = match grant {
            LaunchGrant::ObserveGoal(handle) => MonitorReport::Goal(
                self.goal
                    .as_ref()
                    .filter(|goal| goal.handle == handle)?
                    .observation(),
            ),
            LaunchGrant::Monitor(GoalMonitorKind::Finish | GoalMonitorKind::Publication) => {
                self.monitor_report?
            }
            _ => return None,
        };
        let (kind, record) = match report {
            MonitorReport::Goal(snapshot) => (ReplyKind::GoalObservation, snapshot.encode()),
            MonitorReport::Publication(snapshot) => {
                (ReplyKind::PublicationObserved, snapshot.encode())
            }
        };
        let bytes = record.as_flattened();
        // The observer and its parent see the same kernel sample. A failed copy or
        // occupied mailbox leaves the grant available for a retry.
        let count = self.send_reply(Some(kind), bytes.len(), |reply| {
            reply.copy_from_slice(bytes);
            deliver(reply)
        })?;
        self.tasks[self.current].launch.as_mut()?.grant = None;
        if matches!(grant, LaunchGrant::Monitor(_)) {
            self.monitor_report = None;
        }
        Some(count)
    }

    pub(in crate::scheduler) fn record_denial(&mut self, event: DenialEvent) {
        let Some(watch) = self.denial_watch.as_mut().filter(|watch| {
            watch.goal == event.goal
                && watch.state != DenialWatchState::Expired
                && watch.rule.selector.matches_event(event)
        }) else {
            return;
        };
        watch.first.get_or_insert(event);
        watch.denials = watch.denials.saturating_add(1);
        if matches!(watch.state, DenialWatchState::Armed { .. })
            && watch.denials == u32::from(watch.rule.threshold)
        {
            watch.wake_monitor(&mut self.tasks[GOAL_MONITOR_TASK_INDEX].state);
        }
    }

    fn active_denial_watch(&mut self) -> Option<&mut DenialWatch> {
        let launch = self.tasks[self.current].launch.as_ref()?;
        let watch = self.denial_watch.as_mut()?;
        (launch.grant == Some(LaunchGrant::Monitor(watch.rule.selector))
            && launch.request.is_none()
            && self.goal.as_ref()?.handle == watch.goal)
            .then_some(watch)
    }

    pub(crate) fn wait_denial_snapshot(
        &mut self,
        frame: &mut TrapFrame,
        deliver: impl FnOnce(&[u8]) -> bool,
    ) -> WaitResult<usize> {
        let Some(watch) = self.active_denial_watch() else {
            return WaitResult::Unavailable;
        };
        // Once the threshold is met, the owner's wait requires no further denials.
        if watch.last_sample >= u32::from(watch.rule.threshold) {
            return WaitResult::Unavailable;
        }
        if watch.threshold_met()
            && let Some(first) = watch.first
        {
            let snapshot = DenialSnapshot {
                first,
                denials: watch.denials,
            }
            .encode();
            let bytes = snapshot.as_flattened();
            return if deliver(bytes) {
                watch.last_sample = watch.denials;
                watch.metrics.samples += 1;
                WaitResult::Ready(bytes.len())
            } else {
                WaitResult::Unavailable
            };
        }
        let goal = watch.goal;
        if self.block_current(frame, TaskState::WaitingForGoal(goal)) {
            WaitResult::Blocked
        } else {
            WaitResult::Unavailable
        }
    }

    pub(in crate::scheduler) fn can_wait_for_monitor(&self, handle: usize) -> bool {
        // The owner may need to launch the child that produces the next denial.
        !self.tasks[GOAL_MONITOR_TASK_INDEX].has_launch(handle)
            || self
                .denial_watch
                .as_ref()
                .is_none_or(DenialWatch::threshold_met)
    }

    pub(crate) fn wait_for_file_revocation(&mut self, frame: &mut TrapFrame) -> bool {
        // A revocation or preview observes the batch after the admitted commit settles.
        if self.durable_commit.is_some()
            && self
                .active_denial_watch()
                .is_some_and(|watch| watch.rule.action != DenialAction::Notify)
        {
            self.wait_for_journal_save(frame);
            return true;
        }
        false
    }

    pub(crate) fn send_denial_alert(
        &mut self,
        fs: &mut RamFs,
        length: usize,
        copy: impl FnOnce(&mut [u8]) -> bool,
    ) -> Option<usize> {
        let watch = self.active_denial_watch()?;
        let first = watch.first?;
        if !watch.rule.triggered_by(first, watch.last_sample) {
            return None;
        }
        let alert = DenialAlert {
            first,
            action: watch.rule.action,
        };
        let encoded = alert.encode();
        let deadline = watch.pending_deadline();
        let count = self.send_reply(Some(ReplyKind::DenialAlert), length, |reply| {
            copy(reply) && reply == encoded.as_flattened() && !deadline_is_due(deadline)
        })?;
        let launch = self.tasks[self.current]
            .launch
            .as_mut()
            .expect("alert has an active monitor launch");
        launch.grant = None;
        let monitor = launch.handle;
        // The accepted alert and its action or preview share the same trap.
        let preview = match alert.action {
            DenialAction::Notify => None,
            DenialAction::PreviewRevokeFile => Some(self.preview_current_goal_file_revocation()),
            DenialAction::RevokeFile => {
                let revocation = self.revoke_current_goal_files(fs);
                let record = ReflexRecord {
                    monitor,
                    alert,
                    revoked_descriptors: revocation.revoked_descriptors,
                    rename_discarded: revocation.rename_discarded,
                };
                let goal = self
                    .goal
                    .as_mut()
                    .expect("alert is bound to the current goal");
                goal.audit.reflexes.record(record.encode());
                None
            }
        };
        self.denial_watch
            .as_mut()
            .expect("alert has an armed watch")
            .state = DenialWatchState::Alerted { preview };
        Some(count)
    }

    pub(in crate::scheduler) fn revoke_untriggered_denial_watch(&mut self, fs: &mut RamFs) {
        // A watch that reached its threshold can still send an alert after the goal stops.
        if self
            .denial_watch
            .as_ref()
            .is_some_and(|watch| !watch.threshold_met())
        {
            self.revoke_denial_watch(fs);
        }
    }

    pub(in crate::scheduler) fn stop_goal_monitor(&mut self, completion: TaskCompletion) {
        self.monitor_report = None;
        let Some(watch) = self.denial_watch.as_mut() else {
            return;
        };
        let DenialWatchState::Armed { restart_once } = watch.state else {
            return;
        };
        if restart_once
            && matches!(completion, TaskCompletion::Faulted(_))
            && let Some(launch) = self.tasks[GOAL_MONITOR_TASK_INDEX].launch.as_ref()
            && launch.reply.is_none()
        {
            watch.state = DenialWatchState::RetryPending {
                faulted_launch: launch.handle,
            };
        } else {
            self.denial_watch = None;
        }
    }

    pub(super) fn revoke_denial_watch(&mut self, fs: &mut RamFs) -> bool {
        match self.denial_watch.as_ref().map(|watch| watch.state) {
            Some(DenialWatchState::Armed { .. }) => {
                self.stop_task(GOAL_MONITOR_TASK_INDEX, fs, TaskCompletion::CANCELLED);
            }
            Some(DenialWatchState::RetryPending { .. }) => self.denial_watch = None,
            _ => return false,
        }
        true
    }

    pub(crate) fn disarm_denial_watch(&mut self, handle: usize, fs: &mut RamFs) -> Option<usize> {
        (self.current == SHELL_TASK_INDEX
            && self.tasks[GOAL_MONITOR_TASK_INDEX].has_launch(handle)
            && self.revoke_denial_watch(fs))
        .then_some(0)
    }

    fn shell_denial_watch(&self, handle: usize) -> Option<&DenialWatch> {
        if !self.is_shell() || !self.tasks[GOAL_MONITOR_TASK_INDEX].has_launch(handle) {
            return None;
        }
        self.denial_watch.as_ref()
    }

    pub(crate) fn denial_watch_metrics(&self, handle: usize) -> Option<DenialWatchMetrics> {
        Some(self.shell_denial_watch(handle)?.metrics)
    }

    pub(crate) fn denial_watch_status(&self, handle: usize) -> Option<DenialWatchStatus> {
        let watch = self.shell_denial_watch(handle)?;
        let phase = match watch.state {
            DenialWatchState::Armed { .. } => DenialWatchPhase::Armed,
            DenialWatchState::RetryPending { .. } => DenialWatchPhase::RetryPending,
            DenialWatchState::Alerted { .. } => DenialWatchPhase::AlertQueued,
            DenialWatchState::Expired => DenialWatchPhase::Expired,
        };
        Some(DenialWatchStatus {
            goal: watch.goal,
            denials: watch.denials,
            rule: watch.rule,
            phase,
        })
    }

    pub(crate) fn take_denial_outcome(&mut self, handle: usize) -> Option<DenialOutcome> {
        let task = &self.tasks[GOAL_MONITOR_TASK_INDEX];
        let launch = task.launch.as_ref()?;
        if self.current != SHELL_TASK_INDEX
            || launch.handle != handle
            || task.state != TaskState::Stopped
            || launch.reply.is_some()
            || launch.completion.is_some()
        {
            return None;
        }
        let watch = self.denial_watch.as_ref()?;
        let DenialWatchState::Alerted { preview } = watch.state else {
            return None;
        };
        let outcome = DenialOutcome {
            suppressed: watch.denials.saturating_sub(1) as usize,
            would_revoke_descriptors: preview.map_or(0, |result| result.revoked_descriptors),
            would_discard_rename: preview.is_some_and(|result| result.rename_discarded),
        };
        self.denial_watch = None;
        Some(outcome)
    }
}
