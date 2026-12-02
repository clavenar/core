//! Owned goal records for the Linux control plane.

use crate::protocol::{ErrorCode, Operation, Reply};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Read};

const MAX_GOALS: usize = 64;
const MAX_NAME_BYTES: usize = 48;

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(try_from = "String")]
pub struct GoalId(String);

impl GoalId {
    fn random() -> io::Result<Self> {
        let mut bytes = [0u8; 16];
        File::open("/dev/urandom")?.read_exact(&mut bytes)?;
        let mut id = String::with_capacity(32);
        for byte in bytes {
            write!(id, "{byte:02x}").expect("writing to a String");
        }
        Ok(Self(id))
    }
}

impl TryFrom<String> for GoalId {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value.len() != 32
            || !value
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err("goal ID must contain 32 lowercase hexadecimal digits");
        }
        Ok(Self(value))
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GoalSummary {
    pub id: GoalId,
    pub name: String,
    pub state: GoalState,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum GoalState {
    Ready,
    Closed,
}

struct Goal {
    owner: libc::uid_t,
    summary: GoalSummary,
}

#[derive(Default)]
pub struct Goals {
    goals: BTreeMap<GoalId, Goal>,
}

impl Goals {
    pub fn handle(&mut self, owner: libc::uid_t, operation: Operation) -> Reply {
        match operation {
            Operation::Features {} => Reply::Features {
                backend: "linux".into(),
            },
            Operation::GoalCreate { name } => self.create(owner, name),
            Operation::GoalClose { id } => self.close(owner, &id),
            Operation::GoalForget { id } => self.forget(owner, id),
            Operation::GoalList {} => self.list(owner),
            Operation::GoalStatus { id } => self.status(owner, &id),
        }
    }

    fn create(&mut self, owner: libc::uid_t, name: String) -> Reply {
        if name.trim().is_empty()
            || name.len() > MAX_NAME_BYTES
            || name.chars().any(char::is_control)
        {
            return Reply::error(
                ErrorCode::InvalidRequest,
                "goal name must contain 1 to 48 readable bytes",
            );
        }
        if self.goals.len() == MAX_GOALS {
            return Reply::error(ErrorCode::Limit, "goal storage is full");
        }

        let Ok(id) = GoalId::random() else {
            return Reply::error(ErrorCode::Unavailable, "could not allocate a goal ID");
        };
        let std::collections::btree_map::Entry::Vacant(slot) = self.goals.entry(id.clone()) else {
            return Reply::error(
                ErrorCode::Unavailable,
                "could not allocate a distinct goal ID",
            );
        };
        let summary = GoalSummary {
            id,
            name,
            state: GoalState::Ready,
        };
        slot.insert(Goal {
            owner,
            summary: summary.clone(),
        });
        Reply::Goal { goal: summary }
    }

    fn close(&mut self, owner: libc::uid_t, id: &GoalId) -> Reply {
        match self.goals.get_mut(id).filter(|goal| goal.owner == owner) {
            Some(goal) => {
                goal.summary.state = GoalState::Closed;
                Reply::Goal {
                    goal: goal.summary.clone(),
                }
            }
            None => Reply::error(ErrorCode::NotFound, "goal does not exist"),
        }
    }

    fn forget(&mut self, owner: libc::uid_t, id: GoalId) -> Reply {
        let std::collections::btree_map::Entry::Occupied(slot) = self.goals.entry(id.clone())
        else {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        };
        if slot.get().owner != owner {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        }
        if slot.get().summary.state != GoalState::Closed {
            return Reply::error(
                ErrorCode::InvalidState,
                "close the goal before forgetting it",
            );
        }
        slot.remove();
        Reply::GoalForgotten { id }
    }

    fn list(&self, owner: libc::uid_t) -> Reply {
        let goals = self
            .goals
            .values()
            .filter(|goal| goal.owner == owner)
            .map(|goal| goal.summary.clone())
            .collect();
        Reply::GoalList { goals }
    }

    fn status(&self, owner: libc::uid_t, id: &GoalId) -> Reply {
        match self.goals.get(id).filter(|goal| goal.owner == owner) {
            Some(goal) => Reply::Goal {
                goal: goal.summary.clone(),
            },
            None => Reply::error(ErrorCode::NotFound, "goal does not exist"),
        }
    }
}
