//! Durable model reservations tied to an owned goal and an exact agent definition.

use crate::definitions::ModelResult;
use crate::goals::GoalId;
use rusqlite::{Connection, OptionalExtension, Row, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::io;

const MAX_OPERATIONS: u32 = 8;

pub const CREATE_LEDGER: &str = "CREATE TABLE model_operations (
    goal_id TEXT NOT NULL REFERENCES goals(id) ON DELETE RESTRICT,
    request_id TEXT NOT NULL CHECK(length(request_id) = 32),
    definition_sha256 TEXT NOT NULL CHECK(length(definition_sha256) = 64),
    reserved_tokens INTEGER NOT NULL CHECK(reserved_tokens > 0),
    charged_tokens INTEGER CHECK(charged_tokens BETWEEN 0 AND reserved_tokens),
    state TEXT NOT NULL,
    result TEXT,
    PRIMARY KEY (goal_id, request_id)
) STRICT;";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum EffectState {
    Reserved,
    Dispatched,
    Completed,
    Failed,
    Cancelled,
    Unknown,
}

impl EffectState {
    pub fn from_db(raw: &str) -> rusqlite::Result<Self> {
        match raw {
            "reserved" => Ok(Self::Reserved),
            "dispatched" => Ok(Self::Dispatched),
            "completed" => Ok(Self::Completed),
            "failed" => Ok(Self::Failed),
            "unknown" => Ok(Self::Unknown),
            "cancelled" => Ok(Self::Cancelled),
            _ => Err(rusqlite::Error::InvalidQuery),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Reservation {
    pub request_id: String,
    pub definition_sha256: String,
    pub reserved_tokens: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub charged_tokens: Option<u32>,
    pub state: EffectState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<ModelResult>,
}

#[derive(Debug)]
pub enum ReserveError {
    Conflict,
    Limit,
    NotFound,
    Forbidden,
    Storage(io::Error),
}

impl From<rusqlite::Error> for ReserveError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Storage(io::Error::other(error))
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelCostPolicy {
    pub request_usd_micros: u64,
    pub limit_usd_micros: u64,
}

impl ModelCostPolicy {
    fn budget(self, charged: u32, held: u32) -> io::Result<ModelCostBudget> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "stored model cost overflows");
        let amount = |requests| {
            self.request_usd_micros
                .checked_mul(u64::from(requests))
                .ok_or_else(invalid)
        };
        let charged_usd_micros = amount(charged)?;
        let held_usd_micros = amount(held)?;
        let committed = charged_usd_micros
            .checked_add(held_usd_micros)
            .ok_or_else(invalid)?;
        Ok(ModelCostBudget {
            request_usd_micros: self.request_usd_micros,
            limit_usd_micros: self.limit_usd_micros,
            charged_usd_micros,
            held_usd_micros,
            available_usd_micros: self.limit_usd_micros.saturating_sub(committed),
        })
    }
}

pub struct ModelLimits {
    pub tokens: Option<u32>,
    pub requests: Option<u32>,
    pub cost: Option<ModelCostPolicy>,
}

impl ModelLimits {
    pub fn has_ceiling(&self) -> bool {
        self.tokens.is_some() || self.requests.is_some() || self.cost.is_some()
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelBudget {
    pub charged_tokens: u32,
    pub held_tokens: u32,
    pub operations: u32,
    pub maximum_operations: u32,
    pub limit_tokens: Option<u32>,
    pub available_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requests: Option<RequestBudget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost: Option<ModelCostBudget>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelCostBudget {
    pub request_usd_micros: u64,
    pub limit_usd_micros: u64,
    pub charged_usd_micros: u64,
    pub held_usd_micros: u64,
    pub available_usd_micros: u64,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RequestBudget {
    pub charged: u32,
    pub held: u32,
    pub limit: u32,
    pub available: u32,
}

impl ModelBudget {
    pub fn exceeds_limits(&self) -> bool {
        self.limit_tokens.is_some_and(|limit| {
            self.charged_tokens
                .checked_add(self.held_tokens)
                .is_none_or(|used| used > limit)
        }) || self
            .requests
            .as_ref()
            .is_some_and(|budget| budget.charged + budget.held > budget.limit)
            || self.cost.as_ref().is_some_and(|budget| {
                budget
                    .charged_usd_micros
                    .checked_add(budget.held_usd_micros)
                    .is_none_or(|used| used > budget.limit_usd_micros)
            })
    }
}

pub fn budget(
    database: &Connection,
    goal: &GoalId,
    limits: ModelLimits,
) -> io::Result<ModelBudget> {
    // Both the request ceiling and a fixed-price cost ceiling use these state counts.
    let (operations, charged_tokens, held_tokens, charged, held): (u32, u32, u32, u32, u32) =
        database
            .query_row(
                "SELECT count(*), coalesce(sum(coalesce(charged_tokens,0)),0),
                coalesce(sum(CASE WHEN charged_tokens IS NULL THEN reserved_tokens ELSE 0 END),0),
                count(CASE WHEN state IN ('completed','failed') THEN 1 END),
                count(CASE WHEN state IN ('reserved','dispatched','unknown') THEN 1 END)
         FROM model_operations WHERE goal_id=?1",
                [goal.as_str()],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .map_err(io::Error::other)?;
    Ok(ModelBudget {
        charged_tokens,
        held_tokens,
        operations,
        maximum_operations: MAX_OPERATIONS,
        limit_tokens: limits.tokens,
        available_tokens: limits
            .tokens
            .map(|limit| limit.saturating_sub(charged_tokens.saturating_add(held_tokens))),
        requests: limits.requests.map(|limit| RequestBudget {
            charged,
            held,
            limit,
            available: limit.saturating_sub(charged + held),
        }),
        cost: limits
            .cost
            .map(|policy| policy.budget(charged, held))
            .transpose()?,
    })
}

pub fn reserve(
    database: &mut Connection,
    goal: &GoalId,
    request_id: String,
    pin: &str,
    tokens: u32,
    limits: ModelLimits,
) -> Result<Reservation, ReserveError> {
    let tx = database.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if let Some(prior) = get(&tx, goal, &request_id)? {
        return if prior.definition_sha256 == pin && prior.reserved_tokens == tokens {
            Ok(prior)
        } else {
            Err(ReserveError::Conflict)
        };
    }

    let budget = budget(&tx, goal, limits).map_err(ReserveError::Storage)?;
    if budget.operations >= budget.maximum_operations
        || budget.requests.is_some_and(|budget| budget.available == 0)
        || budget
            .cost
            .is_some_and(|budget| budget.request_usd_micros > budget.available_usd_micros)
        || budget
            .available_tokens
            .is_none_or(|available| tokens > available)
    {
        return Err(ReserveError::Limit);
    }

    tx.execute(
        "INSERT INTO model_operations(goal_id,request_id,definition_sha256,reserved_tokens,state)
                VALUES (?1,?2,?3,?4,'reserved')",
        params![goal.as_str(), request_id, pin, tokens],
    )?;
    tx.commit()?;
    Ok(Reservation {
        request_id,
        definition_sha256: pin.into(),
        reserved_tokens: tokens,
        charged_tokens: None,
        state: EffectState::Reserved,
        result: None,
    })
}

pub fn get(
    database: &Connection,
    goal: &GoalId,
    request: &str,
) -> rusqlite::Result<Option<Reservation>> {
    database
        .query_row(
            "SELECT request_id,definition_sha256,reserved_tokens,charged_tokens,state,result
         FROM model_operations WHERE goal_id=?1 AND request_id=?2",
            params![goal.as_str(), request],
            decode,
        )
        .optional()
}

pub enum Dispatch<T = Reservation> {
    Started(T),
    Previous(T),
}

pub fn dispatch(
    database: &mut Connection,
    goal: &GoalId,
    request: &str,
    digest: &str,
    tokens: u32,
) -> Result<Dispatch, ReserveError> {
    let tx = database.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let Some(mut operation) = get(&tx, goal, request)? else {
        return Err(ReserveError::NotFound);
    };
    if operation.definition_sha256 != digest {
        return Err(ReserveError::Conflict);
    }
    if operation.state != EffectState::Reserved {
        return Ok(Dispatch::Previous(operation));
    }
    if operation.reserved_tokens < tokens {
        return Err(ReserveError::Limit);
    }
    tx.execute(
        "UPDATE model_operations SET state='dispatched' WHERE goal_id=?1 AND request_id=?2",
        params![goal.as_str(), request],
    )?;
    tx.commit()?;
    operation.state = EffectState::Dispatched;
    Ok(Dispatch::Started(operation))
}

pub fn complete(
    database: &mut Connection,
    goal: &GoalId,
    request: &str,
    result: ModelResult,
) -> io::Result<Reservation> {
    let tx = database
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(io::Error::other)?;
    let mut operation = get(&tx, goal, request)
        .map_err(io::Error::other)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "model reservation disappeared"))?;
    let Some(tokens) = result
        .tokens()
        .filter(|tokens| *tokens <= operation.reserved_tokens)
    else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "provider token use exceeds the reservation",
        ));
    };
    if operation.state != EffectState::Dispatched {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "model reservation was not dispatched",
        ));
    }
    let state = if result.action.is_some() {
        "completed"
    } else {
        "failed"
    };
    let encoded = serde_json::to_string(&result)?;
    tx.execute("UPDATE model_operations SET charged_tokens=?3,state=?4,result=?5,pending_result=NULL WHERE goal_id=?1 AND request_id=?2",
        params![goal.as_str(), request, tokens, state, encoded]).map_err(io::Error::other)?;
    tx.commit().map_err(io::Error::other)?;
    operation.state = if result.action.is_some() {
        EffectState::Completed
    } else {
        EffectState::Failed
    };
    operation.charged_tokens = Some(tokens);
    operation.result = Some(result);
    Ok(operation)
}

pub fn cancel(
    database: &mut Connection,
    goal: &GoalId,
    request: &str,
) -> rusqlite::Result<Option<Reservation>> {
    let tx = database.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let Some(mut operation) = get(&tx, goal, request)? else {
        return Ok(None);
    };
    if operation.state == EffectState::Reserved {
        tx.execute("UPDATE model_operations SET state='cancelled',charged_tokens=0 WHERE goal_id=?1 AND request_id=?2",
            params![goal.as_str(), request])?;
        operation.state = EffectState::Cancelled;
        operation.charged_tokens = Some(0);
    } else if operation.state == EffectState::Dispatched {
        tx.execute(
            "UPDATE model_operations SET state='unknown',pending_result=NULL WHERE goal_id=?1 AND request_id=?2",
            params![goal.as_str(), request],
        )?;
        operation.state = EffectState::Unknown;
    }
    tx.commit()?;
    Ok(Some(operation))
}

pub fn release_pending(database: &Connection, goal: &GoalId) -> rusqlite::Result<()> {
    database.execute("UPDATE model_operations SET state='cancelled',charged_tokens=0 WHERE goal_id=?1 AND state='reserved'",
        [goal.as_str()])?;
    database.execute(
        "UPDATE model_operations SET state='unknown',pending_result=NULL WHERE goal_id=?1 AND state='dispatched'",
        [goal.as_str()],
    )?;
    Ok(())
}

pub fn recover_unconfirmed(database: &Connection) -> rusqlite::Result<()> {
    database.execute(
        "UPDATE model_operations SET state='unknown' WHERE state='dispatched' AND pending_result IS NULL",
        [],
    )?;
    Ok(())
}

pub fn list(database: &Connection, goal: &GoalId) -> io::Result<Vec<Reservation>> {
    let mut statement = database
        .prepare(
            "SELECT request_id,definition_sha256,reserved_tokens,charged_tokens,state,result
         FROM model_operations WHERE goal_id=?1 ORDER BY request_id LIMIT ?2",
        )
        .map_err(io::Error::other)?;
    let operations = statement
        .query_map(params![goal.as_str(), MAX_OPERATIONS + 1], decode)
        .map_err(io::Error::other)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(io::Error::other)?;
    if operations.len() > MAX_OPERATIONS as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "too many stored model operations",
        ));
    }
    Ok(operations)
}

pub fn has_operations(database: &Connection, goal: &GoalId) -> io::Result<bool> {
    database
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM model_operations WHERE goal_id=?1)",
            [goal.as_str()],
            |row| row.get(0),
        )
        .map_err(io::Error::other)
}

fn decode(row: &Row<'_>) -> rusqlite::Result<Reservation> {
    let raw: String = row.get(4)?;
    let state = EffectState::from_db(&raw)?;
    Ok(Reservation {
        request_id: row.get(0)?,
        definition_sha256: row.get(1)?,
        reserved_tokens: row.get(2)?,
        charged_tokens: row.get(3)?,
        state,
        result: row
            .get::<_, Option<String>>(5)?
            .as_deref()
            .map(serde_json::from_str)
            .transpose()
            .map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    5,
                    rusqlite::types::Type::Text,
                    Box::new(error),
                )
            })?,
    })
}
