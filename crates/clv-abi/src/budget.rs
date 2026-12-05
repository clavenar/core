use crate::model::{GENERATION_TOKEN_LIMIT, PROMPT_TOKEN_LIMIT};

/// Reply payload bytes held by a goal, reserved by its live children, and spent.
/// An unlimited balance is represented by `None`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ReplyBudget {
    pub available: Option<usize>,
    pub reserved: Option<usize>,
    pub spent: usize,
}

impl ReplyBudget {
    pub fn registers(self) -> (usize, usize, usize, usize) {
        let flags =
            usize::from(self.available.is_none()) | (usize::from(self.reserved.is_none()) << 1);
        (
            flags,
            self.available.unwrap_or(0),
            self.reserved.unwrap_or(0),
            self.spent,
        )
    }

    pub fn from_registers(
        flags: usize,
        available: usize,
        reserved: usize,
        spent: usize,
    ) -> Option<Self> {
        let (available, reserved) = match flags {
            0 => (Some(available), Some(reserved)),
            1 => (None, Some(reserved)),
            3 => (None, None),
            _ => return None,
        };
        Some(Self {
            available,
            reserved,
            spent,
        })
    }
}

/// Selects the open goal or the most recently closed goal in SYS_GOAL_BUDGET.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum GoalBudgetScope {
    Open = 0,
    LastClosed = 1,
}

impl GoalBudgetScope {
    pub fn from_register(value: usize) -> Option<Self> {
        match value {
            0 => Some(Self::Open),
            1 => Some(Self::LastClosed),
            _ => None,
        }
    }
}

/// Selects the HTTPS transmit balance in SYS_GOAL_BUDGET.
pub const HTTPS_TX_BUDGET: usize = 1;

/// Selects the total and helper CPU balances in SYS_GOAL_BUDGET.
pub const CPU_TIME_USAGE: usize = 2;

/// Requests nanoseconds in the CPU_TIME_USAGE view of SYS_GOAL_BUDGET.
pub const CPU_TIME_NANOSECONDS: usize = 1;

/// Selects the whole-goal or helper RamFS read balance in SYS_GOAL_BUDGET.
pub const READ_BYTES_BUDGET: usize = 3;

/// Selects the HTTPS receive balance in SYS_GOAL_BUDGET.
pub const HTTPS_RX_BUDGET: usize = 4;

/// Selects the staged replacement and creation byte balance in SYS_GOAL_BUDGET.
pub const REPLACEMENT_BYTES_BUDGET: usize = 5;

/// Selects the token balance for the approved native model request.
pub const MODEL_TOKEN_BUDGET: usize = 6;
/// The model view carries a configured token ceiling in a3.
pub const MODEL_TOKEN_LIMIT_CONFIGURED: usize = 1 << 4;

/// Selects live writable user pages for the goal and its delegated helpers.
pub const WRITABLE_PAGE_USAGE: usize = 7;
/// Selects the helper ceiling in the writable page view.
pub const WRITABLE_HELPER_LIMIT: usize = 1;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct WritablePages {
    pub total: usize,
    pub helpers: usize,
    pub limit: Option<usize>,
}

impl WritablePages {
    // Older kernels return reply-budget flags 0 through 3 for unknown views.
    const PRESENT: usize = 8;

    pub fn registers(self) -> (usize, usize, usize, usize) {
        (
            Self::PRESENT,
            self.total,
            self.helpers,
            self.limit.unwrap_or(0),
        )
    }

    pub fn from_registers(
        flags: usize,
        total: usize,
        helpers: usize,
        limit: usize,
    ) -> Option<Self> {
        (flags == Self::PRESENT && helpers <= total && (limit == 0 || total <= limit)).then_some(
            Self {
                total,
                helpers,
                limit: (limit != 0).then_some(limit),
            },
        )
    }
}

pub const MODEL_TOKEN_RESERVATION: usize =
    PROMPT_TOKEN_LIMIT as usize + GENERATION_TOKEN_LIMIT as usize;

/// Token accounting for one goal's fixed model grant.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ModelTokenBudget {
    Available,
    Reserved,
    Released,
    Measured { prompt: u16, generated: u16 },
}

impl ModelTokenBudget {
    pub fn registers(self) -> (usize, usize, usize) {
        // The reply view in older kernels uses flags 0 through 3.
        match self {
            Self::Available => (8, 0, 0),
            Self::Reserved => (9, 0, 0),
            Self::Released => (10, 0, 0),
            Self::Measured { prompt, generated } => (11, prompt.into(), generated.into()),
        }
    }

    pub fn from_registers(state: usize, prompt: usize, generated: usize) -> Option<Self> {
        match (state, prompt, generated) {
            (8, 0, 0) => Some(Self::Available),
            (9, 0, 0) => Some(Self::Reserved),
            (10, 0, 0) => Some(Self::Released),
            (11, prompt, generated)
                if prompt <= usize::from(PROMPT_TOKEN_LIMIT)
                    && generated <= usize::from(GENERATION_TOKEN_LIMIT) =>
            {
                Some(Self::Measured {
                    prompt: prompt as u16,
                    generated: generated as u16,
                })
            }
            _ => None,
        }
    }
}

/// Content bytes currently held in a goal's private file batch.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ReplacementBudget {
    pub limit: Option<usize>,
    pub staged: usize,
}

impl ReplacementBudget {
    pub fn remaining(self) -> Option<usize> {
        self.limit.map(|limit| limit.saturating_sub(self.staged))
    }

    pub fn registers(self) -> (usize, usize, usize) {
        (
            usize::from(self.limit.is_some()),
            self.limit.unwrap_or(0),
            self.staged,
        )
    }

    pub fn from_registers(flags: usize, limit: usize, staged: usize) -> Option<Self> {
        let limit = match flags {
            0 if limit == 0 => None,
            1 if staged <= limit => Some(limit),
            _ => return None,
        };
        Some(Self { limit, staged })
    }
}

/// RamFS bytes delivered to the goal or its delegated helpers.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ReadBudget {
    pub limit: Option<usize>,
    pub spent: usize,
}

impl ReadBudget {
    pub fn remaining(self) -> Option<usize> {
        self.limit.map(|limit| limit.saturating_sub(self.spent))
    }

    pub fn registers(self) -> (usize, usize, usize) {
        (
            usize::from(self.limit.is_some()),
            self.limit.unwrap_or(0),
            self.spent,
        )
    }

    pub fn from_registers(flags: usize, limit: usize, spent: usize) -> Option<Self> {
        let limit = match flags {
            0 => None,
            1 => Some(limit),
            _ => return None,
        };
        Some(Self { limit, spent })
    }
}

/// User-mode execution time for the goal or its delegated helpers.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CpuTimeBudget {
    pub used_ms: usize,
    pub limit_ms: Option<usize>,
}

/// Exact user-mode charge and configured limit for a goal or its helpers.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CpuTimeNanos {
    pub used_ns: usize,
    pub limit_ns: Option<usize>,
}

impl CpuTimeBudget {
    /// Rounds any fraction of a remaining millisecond up.
    pub fn remaining_ms(self) -> Option<usize> {
        self.limit_ms
            .map(|limit| limit.saturating_sub(self.used_ms))
    }
}

/// Request-tagged Ethernet bytes accepted by VirtIO for this goal.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HttpsTxBudget {
    pub remaining: Option<usize>,
    pub sent: usize,
}

impl HttpsTxBudget {
    pub fn registers(self) -> (usize, usize, usize) {
        (
            usize::from(self.remaining.is_some()),
            self.remaining.unwrap_or(0),
            self.sent,
        )
    }

    pub fn from_registers(flags: usize, remaining: usize, sent: usize) -> Option<Self> {
        let remaining = match flags {
            0 => None,
            1 => Some(remaining),
            _ => return None,
        };
        Some(Self { remaining, sent })
    }
}

/// Request-tagged Ethernet bytes delivered by VirtIO to netd for this goal.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HttpsRxBudget {
    pub remaining: Option<usize>,
    pub received: usize,
}

impl HttpsRxBudget {
    pub fn registers(self) -> (usize, usize, usize) {
        (
            usize::from(self.remaining.is_some()),
            self.remaining.unwrap_or(0),
            self.received,
        )
    }

    pub fn from_registers(flags: usize, remaining: usize, received: usize) -> Option<Self> {
        let remaining = match flags {
            0 => None,
            1 => Some(remaining),
            _ => return None,
        };
        Some(Self {
            remaining,
            received,
        })
    }
}
