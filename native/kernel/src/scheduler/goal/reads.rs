use clv_abi::FileReadError;
use clv_abi::audit::{
    DenialDetail, DenialEvent, DenialReason, EncodedReadDecision, ReadAuditView, ReadDecision,
    ReadLimitScope, ReadRecord, ReadRecordWithLimit,
};
use clv_abi::budget::ReadBudget;
use clv_abi::goal::{GoalMonitorKind, ReadLimits};

use super::audit::AuditHistory;
use crate::fs::ramfs::{DirectoryId, FileProtection, RamFs, ReadSource};
use crate::scheduler::Scheduler;

#[derive(Default)]
pub(super) struct ReadHistory {
    scope_denials: usize,
    budget_denials: [usize; 2],
    budget_audit: AuditHistory<EncodedReadDecision>,
    // Scope denials can evict rows here while the budget history retains them.
    scoped_audit: Option<AuditHistory<EncodedReadDecision>>,
}

impl ReadHistory {
    fn record_denial(&mut self, reason: DenialReason) {
        let count = match reason {
            DenialReason::OutsideScope => &mut self.scope_denials,
            DenialReason::Budget(limit) => &mut self.budget_denials[limit as usize],
            DenialReason::ReplyBudget => return,
        };
        *count = count.saturating_add(1);
    }

    fn denial_total(&self, selector: GoalMonitorKind) -> usize {
        let [goal, helper] = self.budget_denials;
        [
            (DenialReason::OutsideScope, self.scope_denials),
            (DenialReason::Budget(ReadLimitScope::Goal), goal),
            (DenialReason::Budget(ReadLimitScope::Helper), helper),
        ]
        .into_iter()
        .filter(|(reason, _)| selector.matches_read_denial(*reason))
        .fold(0usize, |total, (_, count)| total.saturating_add(count))
    }

    fn read(
        &self,
        view: ReadAuditView,
        selector: Option<GoalMonitorKind>,
        copy: impl FnOnce(&[u8]) -> bool,
    ) -> Option<(usize, usize, usize)> {
        let history = match (view, &self.scoped_audit) {
            (ReadAuditView::Decisions, Some(history)) => history,
            (ReadAuditView::Budget, _) | (ReadAuditView::Decisions, None) => &self.budget_audit,
        };
        let (count, overwritten) = history.read(copy)?;
        let denials = selector.map_or(0, |kind| self.denial_total(kind));
        Some((count, overwritten, denials))
    }
}

pub(super) struct GoalReads {
    balance: ReadBudget,
    helper_balance: ReadBudget,
    scope: Option<DirectoryId>,
    pub(super) history: ReadHistory,
}

enum ReadDeliveryError {
    Budget(ReadLimitScope),
    Delivery(FileReadError),
}

impl GoalReads {
    pub(super) fn new(limits: ReadLimits, directory: Option<DirectoryId>) -> Self {
        Self {
            balance: ReadBudget {
                limit: limits.goal,
                spent: 0,
            },
            helper_balance: ReadBudget {
                limit: limits.helpers,
                spent: 0,
            },
            scope: directory,
            history: ReadHistory {
                scoped_audit: directory.map(|_| AuditHistory::default()),
                ..ReadHistory::default()
            },
        }
    }

    pub(super) fn checkpoint_counts(&self) -> Option<(usize, usize)> {
        Some((self.balance.limit?, self.balance.spent))
    }

    pub(super) fn restored(limits: ReadLimits, spent: usize, helper_spent: usize) -> Self {
        let mut reads = Self::new(limits, None);
        reads.balance.spent = spent;
        reads.helper_balance.spent = helper_spent;
        reads
    }

    pub(super) fn balances(&self) -> (ReadBudget, ReadBudget) {
        (self.balance, self.helper_balance)
    }

    pub(super) fn pins_directory(&self, directory: DirectoryId) -> bool {
        self.scope == Some(directory)
    }

    pub(super) fn permits_directory(&self, fs: &RamFs, directory: Option<DirectoryId>) -> bool {
        self.scope
            .is_none_or(|scope| directory.is_some_and(|directory| scope.contains(fs, directory)))
    }

    fn permits(
        &mut self,
        fs: &RamFs,
        parent: Option<DirectoryId>,
        child: usize,
        requested: usize,
    ) -> bool {
        if self.permits_directory(fs, parent) {
            return true;
        }
        self.history
            .scoped_audit
            .as_mut()
            .expect("a scoped goal has a combined read history")
            .record(ReadDecision::OutsideScope { child, requested }.encode());
        false
    }

    fn deliver(
        &mut self,
        child: usize,
        is_helper: bool,
        requested: usize,
        bytes: &[u8],
        copy: impl FnOnce(&[u8]) -> Result<(), FileReadError>,
    ) -> Result<(), ReadDeliveryError> {
        let goal_remaining = self.balance.remaining();
        let (limit, remaining_before) = match self.helper_balance.remaining() {
            Some(helper) if is_helper && goal_remaining.is_none_or(|goal| helper < goal) => {
                (ReadLimitScope::Helper, Some(helper))
            }
            _ => (ReadLimitScope::Goal, goal_remaining),
        };
        let delivery = if remaining_before.is_none_or(|remaining| bytes.len() <= remaining) {
            copy(bytes).map_err(ReadDeliveryError::Delivery)?;
            // Charge bytes only after the copy succeeds. Unlimited totals saturate.
            self.balance.spent = self.balance.spent.saturating_add(bytes.len());
            if is_helper {
                self.helper_balance.spent = self.helper_balance.spent.saturating_add(bytes.len());
            }
            Ok(())
        } else {
            Err(ReadDeliveryError::Budget(limit))
        };
        let record = ReadRecordWithLimit {
            read: ReadRecord {
                child,
                requested,
                bytes: bytes.len(),
                remaining_before,
                delivered: delivery.is_ok(),
            },
            limit,
        }
        .encode();
        self.history.budget_audit.record(record);
        if let Some(audit) = &mut self.history.scoped_audit {
            audit.record(record);
        }
        delivery
    }
}

impl Scheduler {
    pub(crate) fn read_ramfs(
        &mut self,
        fs: &RamFs,
        source: ReadSource,
        fd: usize,
        requested: usize,
        show_protected: bool,
        copy: impl FnOnce(&[u8]) -> Result<(), FileReadError>,
    ) -> Result<usize, FileReadError> {
        let trusted_shell = self.is_shell();
        let directory_protection = if trusted_shell && !show_protected {
            FileProtection::Ordinary
        } else {
            self.ramfs_protection()
        };
        let task = &mut self.tasks[self.current];
        let mut denial = None;
        // RamFS advances either kind of cursor only after the delivery succeeds.
        let deliver = |parent, protection: FileProtection, bytes: &[u8]| {
            if let Some(launch) = &task.launch
                && let Some(goal) = &mut self.goal
                && let Some(member) = goal.live_member_mut(launch.handle)
            {
                let is_helper = member.role.is_helper();
                if protection > FileProtection::for_goal(goal.egress) {
                    return Err(FileReadError::Unavailable);
                }
                let reason = if !goal.reads.permits(fs, parent, launch.handle, requested) {
                    DenialReason::OutsideScope
                } else if source == ReadSource::Directory && bytes.is_empty() {
                    return copy(bytes);
                } else {
                    match goal
                        .reads
                        .deliver(launch.handle, is_helper, requested, bytes, copy)
                    {
                        Ok(()) => return Ok(()),
                        Err(ReadDeliveryError::Budget(limit)) => DenialReason::Budget(limit),
                        Err(ReadDeliveryError::Delivery(error)) => return Err(error),
                    }
                };
                goal.reads.history.record_denial(reason);
                denial = Some(DenialEvent {
                    goal: goal.handle,
                    detail: DenialDetail::ByteRequest {
                        child: launch.handle,
                        requested,
                        reason,
                    },
                });
                return Err(FileReadError::Unavailable);
            }
            if protection.is_protected() && !(trusted_shell && show_protected) {
                return Err(if trusted_shell {
                    FileReadError::Protected
                } else {
                    FileReadError::Unavailable
                });
            }
            copy(bytes)
        };
        let result = match source {
            ReadSource::File | ReadSource::VerifiedFile => task.fs.read(
                fs,
                fd,
                requested,
                source == ReadSource::VerifiedFile,
                deliver,
            ),
            ReadSource::Directory => task.fs.readdir(fs, fd, directory_protection, deliver),
        };
        if let Some(event) = denial {
            self.record_denial(event);
        }
        result
    }

    pub(crate) fn goal_read_audit(
        &self,
        handle: usize,
        view: ReadAuditView,
        selector: Option<GoalMonitorKind>,
        copy: impl FnOnce(&[u8]) -> bool,
    ) -> Option<(usize, usize, usize, usize)> {
        let (history, spent) = self
            .shell_goal(handle)
            .map(|goal| (&goal.reads.history, goal.reads.balance.spent))
            .or_else(|| {
                self.shell_closed_goal_audit(handle)
                    .map(|closed| (&closed.reads, closed.budgets.read.spent))
            })?;
        let (count, overwritten, denials) = history.read(view, selector, copy)?;
        Some((count, overwritten, spent, denials))
    }
}
