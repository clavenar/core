use clv_abi::audit::{
    AUDIT_CAPACITY, DenialDetail, DenialEvent, EgressDenial, EgressOperation, EgressRecord,
    EncodedEgressRecord, EncodedPublicationRecord, EncodedReplyRecord, HTTPS_AUDIT_WITH_TIMING,
    HTTPS_AUDIT_WITH_TRAFFIC, PublicationAuditView, PublicationOutcome, PublicationReviewer,
    ReplyRecord,
};
use clv_abi::goal::MAX_GOAL_RENAMES;

use crate::fs::ramfs::{RamFs, StagedRename};
use crate::scheduler::Scheduler;

pub(super) struct AuditHistory<Record, const CAPACITY: usize = AUDIT_CAPACITY> {
    entries: [Record; CAPACITY],
    len: usize,
    overwritten: usize,
}

impl<const WORDS: usize, const CAPACITY: usize> Default
    for AuditHistory<[[u8; 8]; WORDS], CAPACITY>
{
    fn default() -> Self {
        Self {
            entries: [[[0; 8]; WORDS]; CAPACITY],
            len: 0,
            overwritten: 0,
        }
    }
}

impl<const WORDS: usize, const CAPACITY: usize> AuditHistory<[[u8; 8]; WORDS], CAPACITY> {
    pub(super) fn record(&mut self, entry: [[u8; 8]; WORDS]) {
        if self.len == self.entries.len() {
            self.entries.copy_within(1.., 0);
            self.overwritten = self.overwritten.saturating_add(1);
        } else {
            self.len += 1;
        }
        self.entries[self.len - 1] = entry;
    }

    pub(super) fn read(&self, copy: impl FnOnce(&[u8]) -> bool) -> Option<(usize, usize)> {
        let bytes = self.entries[..self.len].as_flattened().as_flattened();
        copy(bytes).then_some((self.len, self.overwritten))
    }

    fn read_prefix<const PREFIX: usize>(
        &self,
        prefix: impl Fn(&[[u8; 8]; WORDS]) -> [[u8; 8]; PREFIX],
        copy: impl FnOnce(&[u8]) -> bool,
    ) -> Option<(usize, usize)> {
        let mut rows = [[[0; 8]; PREFIX]; CAPACITY];
        for (row, entry) in rows.iter_mut().zip(&self.entries[..self.len]) {
            *row = prefix(entry);
        }
        let bytes = rows[..self.len].as_flattened().as_flattened();
        copy(bytes).then_some((self.len, self.overwritten))
    }
}

#[derive(Default)]
pub(super) struct EgressHistory {
    rows: AuditHistory<EncodedEgressRecord>,
    totals: [usize; EgressOperation::COUNT],
}

impl EgressHistory {
    fn record(&mut self, record: EgressRecord) {
        let total = &mut self.totals[record.operation.index()];
        *total = total.saturating_add(1);
        self.rows.record(record.encode());
    }

    fn read(
        &self,
        operation: Option<EgressOperation>,
        copy: impl FnOnce(&[u8]) -> bool,
    ) -> Option<(usize, usize, usize)> {
        let (count, overwritten) = self.rows.read(copy)?;
        let total = match operation {
            Some(operation) => self.totals[operation.index()],
            None => count.saturating_add(overwritten),
        };
        Some((count, overwritten, total))
    }
}

#[derive(Default)]
pub(super) struct ReplyHistory {
    rows: AuditHistory<EncodedReplyRecord>,
    denials: usize,
}

impl ReplyHistory {
    pub(super) fn record(&mut self, record: ReplyRecord) {
        if !record.sent {
            self.denials = self.denials.saturating_add(1);
        }
        self.rows.record(record.encode());
    }

    fn read(&self, copy: impl FnOnce(&[u8]) -> bool) -> Option<(usize, usize, usize)> {
        let (count, overwritten) = self.rows.read(copy)?;
        Some((count, overwritten, self.denials))
    }
}

// Keep the publication row prefix intact for callers of every audit view.
type PublicationEntry = [[u8; 8]; size_of::<EncodedPublicationRecord>() / 8 + 1];

#[derive(Default)]
pub(super) struct PublicationHistory {
    explicit: AuditHistory<PublicationEntry>,
    // Revocations and explicit decisions can interleave. Each view keeps its own last four rows.
    with_revocations: AuditHistory<PublicationEntry>,
    // Cancellation or expiry can remove the final batch only once.
    terminal: AuditHistory<PublicationEntry, MAX_GOAL_RENAMES>,
    terminal_outcome: Option<PublicationOutcome>,
}

impl PublicationHistory {
    pub(super) fn record(
        &mut self,
        fs: &RamFs,
        change: &StagedRename,
        outcome: PublicationOutcome,
        reviewer: Option<PublicationReviewer>,
    ) {
        let mut row: PublicationEntry = [[0; 8]; _];
        let [record @ .., approval] = &mut row;
        *record = change.publication_record(fs, outcome);
        *approval = reviewer
            .map_or(0, PublicationReviewer::register)
            .to_le_bytes();
        match outcome {
            PublicationOutcome::DiscardedByCancel | PublicationOutcome::DiscardedByExpiry => {
                self.terminal.record(row);
                self.terminal_outcome = Some(outcome);
            }
            PublicationOutcome::DiscardedByRevoke => self.with_revocations.record(row),
            PublicationOutcome::Commit(_)
            | PublicationOutcome::Unavailable
            | PublicationOutcome::Discarded => {
                self.explicit.record(row);
                self.with_revocations.record(row);
            }
        }
    }

    fn read_row(
        &self,
        index: usize,
        view: PublicationAuditView,
        copy: impl FnOnce(&[u8]) -> bool,
    ) -> Option<(usize, usize, usize)> {
        let terminal = &self.terminal.entries[..self.terminal.len];
        let cancellation = if self.terminal_outcome == Some(PublicationOutcome::DiscardedByCancel) {
            terminal
        } else {
            &[]
        };
        let (history, tail) = match view {
            PublicationAuditView::Explicit => (&self.explicit, &[][..]),
            PublicationAuditView::WithCancellation => (&self.explicit, cancellation),
            PublicationAuditView::Decisions => (&self.with_revocations, cancellation),
            PublicationAuditView::WithExpiry => (&self.with_revocations, terminal),
        };
        let total = history.len + tail.len();
        let skipped = total.saturating_sub(AUDIT_CAPACITY);
        let count = total - skipped;
        let (bytes, reviewer) = if index == 0 && count == 0 {
            (&[][..], 0)
        } else {
            let [record @ .., approval] = history.entries[skipped..history.len]
                .iter()
                .chain(tail)
                .nth(index)?;
            (record.as_flattened(), usize::from_le_bytes(*approval))
        };
        copy(bytes).then_some((count, history.overwritten.saturating_add(skipped), reviewer))
    }
}

impl Scheduler {
    pub(super) fn record_guest_only_egress(
        &mut self,
        caller_child: Option<usize>,
        operation: EgressOperation,
    ) {
        let goal = self.goal.as_mut().expect("a guest-only denial has a goal");
        let record = EgressRecord {
            caller_child,
            operation,
            denial: EgressDenial::GuestOnly,
        };
        goal.egress_audit.record(record);
        let event = DenialEvent {
            goal: goal.handle,
            detail: DenialDetail::Egress(record),
        };
        self.record_denial(event);
    }

    pub(crate) fn record_console_write_denial(&mut self) -> bool {
        let Some(child) = self.current_guest_only_launch() else {
            return false;
        };
        self.record_guest_only_egress(Some(child), EgressOperation::ConsoleWrite);
        true
    }

    pub(crate) fn goal_delegation_audit(
        &self,
        handle: usize,
        copy: impl FnOnce(&[u8]) -> bool,
    ) -> Option<(usize, usize)> {
        let history = self
            .shell_goal(handle)
            .map(|goal| &goal.delegation_audit)
            .or_else(|| {
                self.shell_closed_goal_audit(handle)
                    .map(|closed| &closed.delegation_audit)
            })?;
        history.read(copy)
    }

    pub(crate) fn goal_egress_audit(
        &self,
        handle: usize,
        operation: Option<EgressOperation>,
        copy: impl FnOnce(&[u8]) -> bool,
    ) -> Option<(usize, usize, usize)> {
        let history = self
            .shell_goal(handle)
            .map(|goal| &goal.egress_audit)
            .or_else(|| {
                self.shell_closed_goal_audit(handle)
                    .map(|closed| &closed.egress_audit)
            })?;
        history.read(operation, copy)
    }

    pub(crate) fn goal_reflex_audit(
        &self,
        handle: usize,
        copy: impl FnOnce(&[u8]) -> bool,
    ) -> Option<(usize, usize)> {
        let history = self
            .shell_goal(handle)
            .map(|goal| &goal.reflex_audit)
            .or_else(|| {
                self.shell_closed_goal_audit(handle)
                    .map(|closed| &closed.reflex_audit)
            })?;
        history.read(copy)
    }

    pub(crate) fn goal_https_audit(
        &self,
        handle: usize,
        view: usize,
        copy: impl FnOnce(&[u8]) -> bool,
    ) -> Option<(usize, usize)> {
        let history = self
            .shell_goal(handle)
            .map(|goal| &goal.https_audit)
            .or_else(|| {
                self.shell_closed_goal_audit(handle)
                    .map(|closed| &closed.https_audit)
            })?;
        match view {
            0 => history.read_prefix(|[exchange @ .., _, _, _]| *exchange, copy),
            HTTPS_AUDIT_WITH_TRAFFIC => history.read_prefix(|[traffic @ .., _]| *traffic, copy),
            HTTPS_AUDIT_WITH_TIMING => history.read(copy),
            _ => None,
        }
    }

    pub(crate) fn goal_reply_audit(
        &self,
        handle: usize,
        copy: impl FnOnce(&[u8]) -> bool,
    ) -> Option<(usize, usize, usize)> {
        let history = self
            .shell_goal(handle)
            .map(|goal| &goal.reply_audit)
            .or_else(|| {
                self.shell_closed_goal_audit(handle)
                    .map(|closed| &closed.reply_audit)
            })?;
        history.read(copy)
    }

    pub(crate) fn goal_rename_audit(
        &self,
        handle: usize,
        copy: impl FnOnce(&[u8]) -> bool,
    ) -> Option<(usize, usize)> {
        let history = self
            .shell_goal(handle)
            .map(|goal| &goal.rename_audit)
            .or_else(|| {
                self.shell_closed_goal_audit(handle)
                    .map(|closed| &closed.rename_audit)
            })?;
        history.read(copy)
    }

    pub(crate) fn goal_publication_audit(
        &self,
        handle: usize,
        index: usize,
        view: PublicationAuditView,
        copy: impl FnOnce(&[u8]) -> bool,
    ) -> Option<(usize, usize, usize)> {
        let history = self
            .shell_goal(handle)
            .map(|goal| &goal.publication_audit)
            .or_else(|| {
                self.shell_closed_goal_audit(handle)
                    .map(|closed| &closed.publication_audit)
            })?;
        history.read_row(index, view, copy)
    }
}
