//! One bounded denial subscription per owner goal, evaluated in the event transaction.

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
}

impl Rule {
    pub fn valid(self) -> bool {
        (1..=16).contains(&self.threshold) && events::is_denial(self.reason)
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
}

fn first_generation() -> u32 {
    1
}

impl Watch {
    fn valid(&self) -> bool {
        let preview = self.rule.mode == Mode::Preview;
        let triggered = matches!(self.state, WatchState::Triggered | WatchState::Collected);
        if preview != self.grant_id.is_some()
            || (preview && triggered) != self.prediction.is_some()
            || self
                .grant_id
                .as_deref()
                .is_some_and(|id| !crate::ledger::valid_id(id))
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
    let generation = match get(&tx, goal)? {
        None => first_generation(),
        Some(prior)
            if prior.state == WatchState::Armed
                && prior.rule == rule
                && prior.grant_id == grant_id =>
        {
            return Ok(prior);
        }
        Some(prior) if matches!(prior.state, WatchState::Collected | WatchState::Disarmed) => {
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
    };
    write(&tx, goal, &watch)?;
    tx.commit().map_err(io::Error::other)?;
    Ok(watch)
}

pub fn get(database: &Connection, goal: &GoalId) -> io::Result<Option<Watch>> {
    let text: Option<String> = database
        .query_row(
            "SELECT watch FROM goal_reflexes WHERE goal_id=?1",
            [goal.as_str()],
            |row| row.get(0),
        )
        .optional()
        .map_err(io::Error::other)?;
    let watch: Option<Watch> = text.as_deref().map(serde_json::from_str).transpose()?;
    if watch.as_ref().is_some_and(|watch| !watch.valid()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid stored denial watch",
        ));
    }
    Ok(watch)
}

pub fn observe(
    database: &Connection,
    goal: &GoalId,
    event: DenialEvent,
    grant: Option<GrantObservation<'_>>,
) -> io::Result<()> {
    let Some(mut watch) = get(database, goal)? else {
        return Ok(());
    };
    if watch.state != WatchState::Armed
        || event.sequence <= watch.after_sequence
        || !watch.rule.accepts(&event)
    {
        return Ok(());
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
    write(database, goal, &watch)
}

#[derive(Clone, Copy)]
pub enum WatchChange {
    Disarm,
    Collect,
}

pub fn change(
    database: &Connection,
    goal: &GoalId,
    generation: u32,
    action: WatchChange,
) -> io::Result<Option<Watch>> {
    let tx = database.unchecked_transaction().map_err(io::Error::other)?;
    let Some(mut watch) = get(&tx, goal)? else {
        return Ok(None);
    };
    if watch.generation != generation {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "watch generation has changed",
        ));
    }
    watch.state = match (watch.state, action) {
        (WatchState::Armed | WatchState::Disarmed, WatchChange::Disarm) => WatchState::Disarmed,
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
    write(&tx, goal, &watch)?;
    tx.commit().map_err(io::Error::other)?;
    Ok(Some(watch))
}

pub fn disarm_pending(database: &Connection, goal: &GoalId) -> io::Result<()> {
    if let Some(mut watch) = get(database, goal)?
        && watch.state == WatchState::Armed
    {
        watch.state = WatchState::Disarmed;
        write(database, goal, &watch)?;
    }
    Ok(())
}

fn write(database: &Connection, goal: &GoalId, watch: &Watch) -> io::Result<()> {
    database
        .execute(
            "INSERT INTO goal_reflexes(goal_id,watch) VALUES (?1,?2)
        ON CONFLICT(goal_id) DO UPDATE SET watch=excluded.watch",
            params![goal.as_str(), serde_json::to_string(watch)?],
        )
        .map_err(io::Error::other)?;
    Ok(())
}
