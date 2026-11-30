use clv_abi::budget::{CpuTimeBudget, ReplyBudget};

const NANOS_PER_MILLISECOND: u64 = 1_000_000;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct CpuUsage {
    used_ns: u64,
    limit_ns: Option<u64>,
}

impl CpuUsage {
    pub(super) fn new(limit_ms: Option<usize>) -> Self {
        // Goal creation validates that the limit fits in nanoseconds.
        Self {
            used_ns: 0,
            limit_ns: limit_ms.map(|ms| ms as u64 * NANOS_PER_MILLISECOND),
        }
    }

    pub(super) fn remaining_ns(&self) -> Option<u64> {
        self.limit_ns
            .map(|limit| limit.saturating_sub(self.used_ns))
    }

    /// Returns true once a finite allowance is exhausted.
    pub(super) fn charge(&mut self, elapsed_ns: u64) -> bool {
        self.used_ns = self.used_ns.saturating_add(elapsed_ns);
        self.remaining_ns() == Some(0)
    }

    pub(super) fn balance(&self) -> CpuTimeBudget {
        CpuTimeBudget {
            used_ms: (self.used_ns / NANOS_PER_MILLISECOND) as usize,
            limit_ms: self
                .limit_ns
                .map(|limit| (limit / NANOS_PER_MILLISECOND) as usize),
        }
    }

    pub(super) fn checkpoint_words(self) -> [u64; 2] {
        [self.limit_ns.unwrap_or(0), self.used_ns]
    }

    pub(super) fn from_checkpoint(limit_ns: u64, used_ns: u64) -> Option<Self> {
        // A search that reached either finite allowance cannot save a result.
        if limit_ns != 0 && (limit_ns % NANOS_PER_MILLISECOND != 0 || used_ns >= limit_ns) {
            return None;
        }
        Some(Self {
            used_ns,
            limit_ns: (limit_ns != 0).then_some(limit_ns),
        })
    }
}

pub(super) struct ReplyReservation {
    remaining: Option<usize>,
    spent: usize,
}

impl ReplyReservation {
    pub(super) fn new(available: Option<usize>, requested: Option<usize>) -> Option<Self> {
        if let (Some(bytes), Some(available)) = (requested, available)
            && bytes > available
        {
            return None;
        }
        Some(Self {
            remaining: requested.or(available),
            spent: 0,
        })
    }

    pub(super) fn restored(remaining: usize, spent: usize) -> Self {
        Self {
            remaining: Some(remaining),
            spent,
        }
    }

    /// Compute both shares so the caller can commit them after acquiring any file grant.
    pub(super) fn split(&self, bytes: usize) -> Option<(Self, Self)> {
        let helper = Self::new(self.remaining, Some(bytes))?;
        let parent = Self {
            remaining: self.remaining.map(|remaining| remaining - bytes),
            spent: self.spent,
        };
        Some((parent, helper))
    }

    pub(super) fn remaining(&self) -> Option<usize> {
        self.remaining
    }

    pub(super) fn charge(&mut self, bytes: usize) -> Option<()> {
        if let Some(remaining) = &mut self.remaining {
            *remaining = remaining.checked_sub(bytes)?;
        }
        // An unlimited goal can outlive the range of its reporting counter.
        self.spent = self.spent.saturating_add(bytes);
        Some(())
    }

    pub(super) fn release(&mut self) -> Option<usize> {
        self.remaining.replace(0)
    }

    pub(super) fn refund(&mut self, bytes: usize) {
        if let Some(remaining) = &mut self.remaining {
            // The helper can return at most what this reservation delegated.
            *remaining += bytes;
        }
    }
}

pub(super) fn balance<'a>(
    limit: Option<usize>,
    reservations: impl Iterator<Item = &'a ReplyReservation>,
) -> ReplyBudget {
    let mut reserved = Some(0usize);
    let mut spent = 0usize;
    for reservation in reservations {
        reserved = reserved
            .zip(reservation.remaining)
            .map(|(total, remaining)| total.saturating_add(remaining));
        spent = spent.saturating_add(reservation.spent);
    }
    // A finite goal admits only reservations that fit, so both totals are exact.
    ReplyBudget {
        available: limit.map(|limit| limit - spent - reserved.unwrap_or(0)),
        reserved,
        spent,
    }
}
