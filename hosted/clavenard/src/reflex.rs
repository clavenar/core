//! One bounded denial subscription per owner goal, evaluated in the event transaction.

use crate::boot_deadline::BootDeadline;
use crate::events::{self, DenialEvent, EventCategory};
use crate::goals::GoalId;
use crate::protocol::ErrorCode;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::io;

pub const CREATE_LEDGER: &str = "CREATE TABLE goal_reflexes (
    goal_id TEXT PRIMARY KEY NOT NULL REFERENCES goals(id) ON DELETE CASCADE,
    watch TEXT NOT NULL
) STRICT;";

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    #[default]
    Observe,
    Preview,
    RevokeInput,
}

impl Mode {
    fn is_observe(&self) -> bool {
        *self == Self::Observe
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub category: EventCategory,
    pub reason: ErrorCode,
    pub threshold: u8,
    #[serde(default, skip_serializing_if = "Mode::is_observe")]
    pub mode: Mode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

impl Rule {
    pub fn valid(self) -> bool {
        (1..=16).contains(&self.threshold)
            && events::is_denial(self.reason)
            && self.timeout_ms != Some(0)
    }

    fn accepts(self, event: &DenialEvent) -> bool {
        self.category == event.category && self.reason == event.reason
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum WatchState {
    Armed,
    Triggered,
    Collected,
    Disarmed,
    Expired,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Prediction {
    pub grant_id: String,
    pub would_revoke: bool,
    pub would_drain_worker: bool,
}

#[derive(Clone, Copy)]
pub struct GrantObservation<'a> {
    pub id: &'a str,
    pub running: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ActionState {
    Pending,
    Applied,
    Expired,
    Failed,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Watch {
    pub rule: Rule,
    pub state: WatchState,
    #[serde(default = "first_generation")]
    pub generation: u32,
    pub after_sequence: i64,
    pub matches: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger: Option<DenialEvent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prediction: Option<Prediction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<ActionState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    counter_base: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    counter_end: Option<i64>,
    #[serde(skip)]
    deadline: Option<BootDeadline>,
}

fn first_generation() -> u32 {
    1
}

impl Watch {
    pub fn deadline_elapsed(&self) -> bool {
        self.deadline
            .as_ref()
            .is_some_and(|deadline| !deadline.is_current().unwrap_or(false))
    }

    fn settle_counters(&mut self, database: &Connection, goal: &GoalId) -> io::Result<()> {
        if self.counter_base.is_some() && self.counter_end.is_none() {
            self.counter_end = Some(events::category_total(
                database,
                goal,
                self.rule.category,
                self.rule.reason,
            )?);
        }
        Ok(())
    }

    fn valid(&self) -> bool {
        let scoped = self.rule.mode != Mode::Observe;
        let triggered = matches!(self.state, WatchState::Triggered | WatchState::Collected);
        let timed = self.rule.timeout_ms.is_some();
        if timed != self.deadline.is_some()
            || (timed && self.counter_base.is_none())
            || scoped != self.grant_id.is_some()
            || (scoped && triggered) != self.prediction.is_some()
            || (self.rule.mode == Mode::RevokeInput && triggered) != self.action.is_some()
            || self
                .grant_id
                .as_deref()
                .is_some_and(|id| !crate::protocol::valid_id(id))
            || self.prediction.as_ref().is_some_and(|prediction| {
                self.grant_id.as_ref() != Some(&prediction.grant_id)
                    || prediction.would_drain_worker && !prediction.would_revoke
            })
        {
            return false;
        }
        self.rule.valid()
            && self.generation > 0
            && self.after_sequence >= 0
            && match self.state {
                WatchState::Armed | WatchState::Disarmed => {
                    self.trigger.is_none() && self.matches < self.rule.threshold
                }
                WatchState::Expired => {
                    self.deadline.is_some()
                        && self.counter_end.is_some()
                        && self.trigger.is_none()
                        && self.matches < self.rule.threshold
                }
                WatchState::Triggered | WatchState::Collected => {
                    self.matches == self.rule.threshold
                        && self.trigger.as_ref().is_some_and(|event| {
                            event.sequence > self.after_sequence && self.rule.accepts(event)
                        })
                }
            }
    }
}

pub fn arm(
    database: &Connection,
    goal: &GoalId,
    rule: Rule,
    grant_id: Option<String>,
) -> io::Result<Watch> {
    let tx = database.unchecked_transaction().map_err(io::Error::other)?;
    let generation = match current(&tx, goal)? {
        None => first_generation(),
        Some(prior)
            if prior.state == WatchState::Armed
                && prior.rule == rule
                && prior.grant_id == grant_id =>
        {
            return Ok(prior);
        }
        Some(prior)
            if matches!(
                prior.state,
                WatchState::Collected | WatchState::Disarmed | WatchState::Expired
            ) =>
        {
            prior.generation.checked_add(1).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "watch generations exhausted")
            })?
        }
        Some(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "goal already has a denial watch",
            ));
        }
    };
    let watch = Watch {
        rule,
        state: WatchState::Armed,
        generation,
        after_sequence: events::latest(&tx, goal)?,
        matches: 0,
        trigger: None,
        grant_id,
        prediction: None,
        action: None,
        counter_base: Some(events::category_total(
            &tx,
            goal,
            rule.category,
            rule.reason,
        )?),
        counter_end: None,
        deadline: rule.timeout_ms.map(BootDeadline::after).transpose()?,
    };
    write(&tx, goal, &watch)?;
    tx.commit().map_err(io::Error::other)?;
    Ok(watch)
}

pub fn get(database: &Connection, goal: &GoalId) -> io::Result<Option<Watch>> {
    let row: Option<(String, Option<String>)> = database
        .query_row(
            "SELECT watch, deadline FROM goal_reflexes WHERE goal_id=?1",
            [goal.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(io::Error::other)?;
    let Some((text, deadline)) = row else {
        return Ok(None);
    };
    let mut watch: Watch = serde_json::from_str(&text)?;
    watch.deadline = deadline.as_deref().map(serde_json::from_str).transpose()?;
    if !watch.valid() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid stored denial watch",
        ));
    }
    Ok(Some(watch))
}

fn current(database: &Connection, goal: &GoalId) -> io::Result<Option<Watch>> {
    let Some(mut watch) = get(database, goal)? else {
        return Ok(None);
    };
    if watch.counter_end.is_none() && watch.deadline_elapsed() {
        if watch.state == WatchState::Armed {
            watch.state = WatchState::Expired;
        }
        watch.settle_counters(database, goal)?;
        write(database, goal, &watch)?;
    }
    Ok(Some(watch))
}

pub fn status(database: &Connection, goal: &GoalId) -> io::Result<Option<Watch>> {
    let tx = database.unchecked_transaction().map_err(io::Error::other)?;
    let watch = current(&tx, goal)?;
    tx.commit().map_err(io::Error::other)?;
    Ok(watch)
}

pub fn observe(
    database: &Connection,
    goal: &GoalId,
    event: DenialEvent,
    grant: Option<GrantObservation<'_>>,
) -> io::Result<Option<Watch>> {
    let Some(mut watch) = current(database, goal)? else {
        return Ok(None);
    };
    if watch.state != WatchState::Armed
        || event.sequence <= watch.after_sequence
        || !watch.rule.accepts(&event)
    {
        return Ok(None);
    }
    watch.matches += 1;
    if watch.matches == watch.rule.threshold {
        watch.state = WatchState::Triggered;
        watch.trigger = Some(event);
        if let Some(expected) = &watch.grant_id {
            let same_grant = grant.filter(|current| current.id == expected);
            watch.prediction = Some(Prediction {
                grant_id: expected.clone(),
                would_revoke: same_grant.is_some(),
                would_drain_worker: same_grant.is_some_and(|current| current.running),
            });
        }
    }
    if watch.state == WatchState::Triggered && watch.rule.mode == Mode::RevokeInput {
        watch.action = Some(
            if watch
                .prediction
                .as_ref()
                .is_some_and(|prediction| prediction.would_revoke)
            {
                ActionState::Pending
            } else {
                ActionState::Expired
            },
        );
    }
    write(database, goal, &watch)?;
    Ok((watch.action == Some(ActionState::Pending)).then_some(watch))
}

#[derive(Clone, Copy)]
pub enum WatchChange {
    Disarm,
    Collect,
}

pub fn settle(
    database: &Connection,
    goal: &GoalId,
    generation: u32,
    action: ActionState,
) -> io::Result<()> {
    let tx = database.unchecked_transaction().map_err(io::Error::other)?;
    let Some(mut watch) = get(&tx, goal)? else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "pending reflex no longer exists",
        ));
    };
    if watch.generation != generation
        || watch.action != Some(ActionState::Pending)
        || action == ActionState::Pending
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the current reflex does not accept that action result",
        ));
    }
    watch.action = Some(action);
    write(&tx, goal, &watch)?;
    tx.commit().map_err(io::Error::other)
}

pub fn change(
    database: &Connection,
    goal: &GoalId,
    generation: u32,
    action: WatchChange,
) -> io::Result<Option<Watch>> {
    let tx = database.unchecked_transaction().map_err(io::Error::other)?;
    let Some(mut watch) = current(&tx, goal)? else {
        return Ok(None);
    };
    if watch.generation != generation {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "watch generation has changed",
        ));
    }
    if watch.action == Some(ActionState::Pending) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "wait for the reflex action to settle",
        ));
    }
    watch.state = match (watch.state, action) {
        (WatchState::Armed | WatchState::Disarmed, WatchChange::Disarm) => WatchState::Disarmed,
        (WatchState::Expired, WatchChange::Disarm) => WatchState::Expired,
        (WatchState::Triggered | WatchState::Collected, WatchChange::Collect) => {
            WatchState::Collected
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "watch does not accept this transition",
            ));
        }
    };
    watch.settle_counters(&tx, goal)?;
    write(&tx, goal, &watch)?;
    tx.commit().map_err(io::Error::other)?;
    Ok(Some(watch))
}

pub fn disarm_pending(database: &Connection, goal: &GoalId) -> io::Result<()> {
    if let Some(mut watch) = current(database, goal)?
        && watch.state == WatchState::Armed
    {
        watch.state = WatchState::Disarmed;
        watch.settle_counters(database, goal)?;
        write(database, goal, &watch)?;
    }
    Ok(())
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Metrics {
    pub generation: u32,
    pub matching: i64,
    pub coalesced: i64,
    pub snapshots: u8,
    pub applied_actions: u8,
}

pub fn metrics(database: &Connection, goal: &GoalId, watch: &Watch) -> io::Result<Option<Metrics>> {
    let Some(base) = watch.counter_base else {
        return Ok(None);
    };
    let end = match watch.counter_end {
        Some(end) => end,
        None => events::category_total(database, goal, watch.rule.category, watch.rule.reason)?,
    };
    let deliveries = u8::from(watch.trigger.is_some());
    let matching = (end - base).max(0);
    Ok(Some(Metrics {
        generation: watch.generation,
        matching,
        coalesced: (matching - i64::from(deliveries)).max(0),
        snapshots: deliveries,
        applied_actions: u8::from(watch.action == Some(ActionState::Applied)),
    }))
}

fn write(database: &Connection, goal: &GoalId, watch: &Watch) -> io::Result<()> {
    let deadline = watch
        .deadline
        .as_ref()
        .map(serde_json::to_string)
        .transpose()?;
    database
        .execute(
            "INSERT INTO goal_reflexes(goal_id,watch,deadline) VALUES (?1,?2,?3)
        ON CONFLICT(goal_id) DO UPDATE SET watch=excluded.watch, deadline=excluded.deadline",
            params![goal.as_str(), serde_json::to_string(watch)?, deadline],
        )
        .map_err(io::Error::other)?;
    Ok(())
}
