//! Bounded denial events for an authenticated goal owner.

use crate::goals::{GoalId, GoalState};
use crate::protocol::{ErrorCode, Operation, Reply};
use crate::reflex::{GrantObservation, Watch};
use rusqlite::{Connection, Transaction, params};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::io;

const RETAINED_EVENTS: i64 = 32;

pub const CREATE_LEDGER: &str = "CREATE TABLE goal_events (
    goal_id TEXT NOT NULL REFERENCES goals(id) ON DELETE CASCADE,
    sequence INTEGER NOT NULL CHECK(sequence > 0),
    category TEXT NOT NULL,
    reason TEXT NOT NULL,
    PRIMARY KEY (goal_id,sequence)
) STRICT;";

pub const CREATE_COUNTERS: &str = "CREATE TABLE goal_event_counts (
    goal_id TEXT NOT NULL REFERENCES goals(id) ON DELETE CASCADE,
    category TEXT NOT NULL,
    reason TEXT NOT NULL,
    total INTEGER NOT NULL CHECK(total > 0),
    PRIMARY KEY (goal_id,category,reason)
) STRICT;
INSERT INTO goal_event_counts SELECT goal_id,category,reason,count(*) FROM goal_events GROUP BY goal_id,category,reason;";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum EventCategory {
    InputGrant,
    ModelReserve,
    ModelDispatch,
    ToolReserve,
    ToolDispatch,
    PublicationApprove,
    PublicationCommit,
    WorkerDeadline,
    WorkerCpuLimit,
    WorkerMemoryLimit,
    WorkerOutputLimit,
}

impl EventCategory {
    pub fn for_worker_limit(state: GoalState) -> Option<Self> {
        match state {
            GoalState::TimedOut => Some(Self::WorkerDeadline),
            GoalState::CpuLimit => Some(Self::WorkerCpuLimit),
            GoalState::MemoryLimit => Some(Self::WorkerMemoryLimit),
            GoalState::OutputLimit => Some(Self::WorkerOutputLimit),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DenialEvent {
    pub sequence: i64,
    pub category: EventCategory,
    pub reason: ErrorCode,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EventCount {
    pub category: EventCategory,
    pub reason: ErrorCode,
    pub total: i64,
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EventQuery {
    #[serde(default)]
    pub after: i64,
    pub limit: Option<u8>,
    pub category: Option<EventCategory>,
    pub reason: Option<ErrorCode>,
}

impl EventQuery {
    pub fn valid(&self) -> bool {
        self.after >= 0
            && self
                .limit
                .is_none_or(|limit| (1..=RETAINED_EVENTS).contains(&i64::from(limit)))
    }

    fn limit(&self) -> usize {
        self.limit.map_or(RETAINED_EVENTS as usize, usize::from)
    }

    fn matches(&self, category: EventCategory, reason: ErrorCode) -> bool {
        self.category.is_none_or(|expected| expected == category)
            && self.reason.is_none_or(|expected| expected == reason)
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EventLog {
    pub last_sequence: i64,
    pub overwritten: i64,
    pub next_after: i64,
    pub has_more: bool,
    pub unclassified: i64,
    pub counters: Vec<EventCount>,
    pub events: Vec<DenialEvent>,
}

impl EventLog {
    fn page(
        last_sequence: i64,
        query: &EventQuery,
        mut events: Vec<DenialEvent>,
        counts: Vec<EventCount>,
    ) -> Self {
        let has_more = events.len() > query.limit();
        if has_more {
            events.pop();
        }
        let next_after = if has_more {
            events
                .last()
                .expect("query has at least one event")
                .sequence
        } else {
            last_sequence.max(query.after)
        };
        let known: i64 = counts.iter().map(|count| count.total).sum();
        Self {
            last_sequence,
            overwritten: (last_sequence - RETAINED_EVENTS).max(0),
            next_after,
            has_more,
            unclassified: (last_sequence - known).max(0),
            counters: counts
                .into_iter()
                .filter(|count| query.matches(count.category, count.reason))
                .collect(),
            events,
        }
    }
}

#[derive(Default)]
pub struct VolatileEvents {
    last_sequence: i64,
    events: VecDeque<DenialEvent>,
    counts: Vec<EventCount>,
}

impl VolatileEvents {
    pub fn record(&mut self, category: EventCategory, reason: ErrorCode) -> io::Result<()> {
        let sequence = next_sequence(self.last_sequence)?;
        if self.events.len() == RETAINED_EVENTS as usize {
            self.events.pop_front();
        }
        self.events.push_back(DenialEvent {
            sequence,
            category,
            reason,
        });
        if let Some(count) = self
            .counts
            .iter_mut()
            .find(|count| count.category == category && count.reason == reason)
        {
            count.total += 1;
        } else {
            self.counts.push(EventCount {
                category,
                reason,
                total: 1,
            });
        }
        self.last_sequence = sequence;
        Ok(())
    }

    pub fn log(&self, query: &EventQuery) -> EventLog {
        let events = self
            .events
            .iter()
            .filter(|event| {
                event.sequence > query.after && query.matches(event.category, event.reason)
            })
            .take(query.limit() + 1)
            .cloned()
            .collect();
        EventLog::page(self.last_sequence, query, events, self.counts.clone())
    }
}

pub fn observed_operation(operation: &Operation) -> Option<(&GoalId, EventCategory)> {
    use EventCategory::*;
    match operation {
        Operation::GoalGrantInput { id, .. } | Operation::GoalGrantToolInput { id, .. } => {
            Some((id, InputGrant))
        }
        Operation::ModelReserve { id, .. } => Some((id, ModelReserve)),
        Operation::ModelDispatch { id, .. } => Some((id, ModelDispatch)),
        Operation::ToolReserve { id, .. } => Some((id, ToolReserve)),
        Operation::ToolDispatch { id, .. } => Some((id, ToolDispatch)),
        Operation::PublicationApprove { id, .. } => Some((id, PublicationApprove)),
        Operation::PublicationCommit { id, .. } => Some((id, PublicationCommit)),
        _ => None,
    }
}

pub fn is_denial(code: ErrorCode) -> bool {
    matches!(
        code,
        ErrorCode::Conflict
            | ErrorCode::Forbidden
            | ErrorCode::InvalidRequest
            | ErrorCode::InvalidState
            | ErrorCode::Limit
    )
}

pub fn reason(reply: &Reply) -> Option<ErrorCode> {
    match reply {
        Reply::Error { code, .. } if is_denial(*code) => Some(*code),
        _ => None,
    }
}

fn next_sequence(last: i64) -> io::Result<i64> {
    last.checked_add(1)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "goal event sequence exhausted"))
}

pub fn record(
    database: &Connection,
    goal: &GoalId,
    category: EventCategory,
    reason: ErrorCode,
    grant: Option<GrantObservation<'_>>,
) -> io::Result<Option<Watch>> {
    let tx = database.unchecked_transaction().map_err(io::Error::other)?;
    let pending = append(&tx, goal, category, reason, grant)?;
    tx.commit().map_err(io::Error::other)?;
    Ok(pending)
}

pub fn append(
    tx: &Transaction<'_>,
    goal: &GoalId,
    category: EventCategory,
    reason: ErrorCode,
    grant: Option<GrantObservation<'_>>,
) -> io::Result<Option<Watch>> {
    let sequence = next_sequence(latest(tx, goal)?)?;
    let pending = crate::reflex::observe(
        tx,
        goal,
        DenialEvent {
            sequence,
            category,
            reason,
        },
        grant,
    )?;
    let category = serde_json::to_string(&category)?;
    let reason = serde_json::to_string(&reason)?;
    tx.execute(
        "INSERT INTO goal_events(goal_id,sequence,category,reason) VALUES (?1,?2,?3,?4)",
        params![goal.as_str(), sequence, category, reason],
    )
    .map_err(io::Error::other)?;
    tx.execute(
        "INSERT INTO goal_event_counts(goal_id,category,reason,total) VALUES (?1,?2,?3,1)
        ON CONFLICT(goal_id,category,reason) DO UPDATE SET total=total+1",
        params![goal.as_str(), category, reason],
    )
    .map_err(io::Error::other)?;
    tx.execute(
        "DELETE FROM goal_events WHERE goal_id=?1 AND sequence <= ?2",
        params![goal.as_str(), sequence.saturating_sub(RETAINED_EVENTS)],
    )
    .map_err(io::Error::other)?;
    Ok(pending)
}

pub fn log(database: &Connection, goal: &GoalId, query: &EventQuery) -> io::Result<EventLog> {
    let last_sequence = latest(database, goal)?;
    let category = query
        .category
        .map(|value| serde_json::to_string(&value))
        .transpose()?;
    let reason = query
        .reason
        .map(|value| serde_json::to_string(&value))
        .transpose()?;
    let mut statement = database.prepare("SELECT sequence,category,reason FROM goal_events
        WHERE goal_id=?1 AND sequence>?2 AND (?3 IS NULL OR category=?3) AND (?4 IS NULL OR reason=?4)
        ORDER BY sequence LIMIT ?5").map_err(io::Error::other)?;
    let mut rows = statement
        .query(params![
            goal.as_str(),
            query.after,
            category,
            reason,
            query.limit() as i64 + 1
        ])
        .map_err(io::Error::other)?;
    let mut events = Vec::new();
    while let Some(row) = rows.next().map_err(io::Error::other)? {
        let category: String = row.get(1).map_err(io::Error::other)?;
        let reason: String = row.get(2).map_err(io::Error::other)?;
        events.push(DenialEvent {
            sequence: row.get(0).map_err(io::Error::other)?,
            category: serde_json::from_str(&category)?,
            reason: serde_json::from_str(&reason)?,
        });
    }
    Ok(EventLog::page(
        last_sequence,
        query,
        events,
        counts(database, goal)?,
    ))
}

fn counts(database: &Connection, goal: &GoalId) -> io::Result<Vec<EventCount>> {
    let mut statement = database
        .prepare(
            "SELECT category,reason,total FROM goal_event_counts
        WHERE goal_id=?1 ORDER BY category,reason",
        )
        .map_err(io::Error::other)?;
    let mut rows = statement.query([goal.as_str()]).map_err(io::Error::other)?;
    let mut counts = Vec::new();
    while let Some(row) = rows.next().map_err(io::Error::other)? {
        let category: String = row.get(0).map_err(io::Error::other)?;
        let reason: String = row.get(1).map_err(io::Error::other)?;
        counts.push(EventCount {
            category: serde_json::from_str(&category)?,
            reason: serde_json::from_str(&reason)?,
            total: row.get(2).map_err(io::Error::other)?,
        });
    }
    Ok(counts)
}

pub fn category_total(
    database: &Connection,
    goal: &GoalId,
    category: EventCategory,
    reason: ErrorCode,
) -> io::Result<i64> {
    database
        .query_row(
            "SELECT coalesce(sum(total),0) FROM goal_event_counts
        WHERE goal_id=?1 AND category=?2 AND reason=?3",
            params![
                goal.as_str(),
                serde_json::to_string(&category)?,
                serde_json::to_string(&reason)?
            ],
            |row| row.get(0),
        )
        .map_err(io::Error::other)
}

pub fn latest(database: &Connection, goal: &GoalId) -> io::Result<i64> {
    database
        .query_row(
            "SELECT coalesce(max(sequence),0) FROM goal_events WHERE goal_id=?1",
            [goal.as_str()],
            |row| row.get(0),
        )
        .map_err(io::Error::other)
}
