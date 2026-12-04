//! Durable tool authority derived from a confirmed, goal-owned model decision.

use crate::definitions::PlanAction;
use crate::goals::GoalId;
use crate::ledger::{self, Dispatch, EffectState, ReserveError};
use rusqlite::{Connection, OptionalExtension, Row, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ToolEvidence {
    pub request_id: String,
    pub plan_id: String,
    pub result_sha256: String,
}

impl ToolEvidence {
    pub fn from_text(request_id: String, plan_id: String, text: &str) -> Self {
        Self {
            request_id,
            plan_id,
            result_sha256: format!("{:x}", Sha256::digest(text.as_bytes())),
        }
    }
}

const MAX_OPERATIONS: u32 = 8;

pub const CREATE_LEDGER: &str = "CREATE TABLE tool_operations (
    goal_id TEXT NOT NULL,
    request_id TEXT NOT NULL CHECK(length(request_id) = 32),
    plan_id TEXT NOT NULL,
    definition_sha256 TEXT NOT NULL CHECK(length(definition_sha256) = 64),
    charged_calls INTEGER CHECK(charged_calls IN (0,1)),
    state TEXT NOT NULL,
    result TEXT,
    PRIMARY KEY (goal_id,request_id),
    UNIQUE (goal_id,plan_id),
    FOREIGN KEY (goal_id,plan_id) REFERENCES model_operations(goal_id,request_id) ON DELETE RESTRICT
) STRICT;";

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ToolResult {
    pub used_calls: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

impl ToolResult {
    pub fn valid(&self) -> bool {
        self.used_calls <= 1
            && self.text.as_ref().is_none_or(|text| {
                self.used_calls == 1
                    && text.len() <= 64
                    && text
                        .strip_suffix('\n')
                        .unwrap_or(text)
                        .bytes()
                        .all(|byte| (32..=126).contains(&byte))
            })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ToolReceipt {
    pub request_id: String,
    pub plan_id: String,
    pub definition_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub charged_calls: Option<u8>,
    pub state: EffectState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<ToolResult>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ToolBudget {
    pub charged_calls: u32,
    pub held_calls: u32,
    pub operations: u32,
    pub limit_calls: Option<u8>,
    pub available_calls: Option<u32>,
}

pub fn budget(database: &Connection, goal: &GoalId, limit: Option<u8>) -> io::Result<ToolBudget> {
    let (operations, charged_calls, held_calls) = database
        .query_row(
            "SELECT count(*), coalesce(sum(coalesce(charged_calls,0)),0),
                coalesce(sum(CASE WHEN charged_calls IS NULL THEN 1 ELSE 0 END),0)
         FROM tool_operations WHERE goal_id=?1",
            [goal.as_str()],
            |row| {
                Ok((
                    row.get::<_, u32>(0)?,
                    row.get::<_, u32>(1)?,
                    row.get::<_, u32>(2)?,
                ))
            },
        )
        .map_err(io::Error::other)?;
    Ok(ToolBudget {
        charged_calls,
        held_calls,
        operations,
        limit_calls: limit,
        available_calls: limit
            .map(|limit| u32::from(limit).saturating_sub(charged_calls.saturating_add(held_calls))),
    })
}

pub fn reserve(
    database: &mut Connection,
    goal: &GoalId,
    request_id: String,
    plan_id: String,
    pin: &str,
    limit: u8,
) -> Result<ToolReceipt, ReserveError> {
    let tx = database.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if let Some(prior) = get(&tx, goal, &request_id).map_err(ReserveError::Storage)? {
        return if prior.definition_sha256 == pin && prior.plan_id == plan_id {
            Ok(prior)
        } else {
            Err(ReserveError::Conflict)
        };
    }

    let plan = ledger::get(&tx, goal, &plan_id)?.ok_or(ReserveError::Forbidden)?;
    if plan.definition_sha256 != pin
        || plan.state != EffectState::Completed
        || plan.result.and_then(|result| result.action) != Some(PlanAction::Search)
    {
        return Err(ReserveError::Forbidden);
    }
    let prior: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM tool_operations WHERE goal_id=?1 AND plan_id=?2)",
        params![goal.as_str(), plan_id],
        |row| row.get(0),
    )?;
    if prior {
        return Err(ReserveError::Conflict);
    }

    let available = budget(&tx, goal, Some(limit)).map_err(ReserveError::Storage)?;
    if available.operations >= MAX_OPERATIONS || available.available_calls == Some(0) {
        return Err(ReserveError::Limit);
    }

    tx.execute(
        "INSERT INTO tool_operations(goal_id,request_id,plan_id,definition_sha256,state)
                VALUES (?1,?2,?3,?4,'reserved')",
        params![goal.as_str(), request_id, plan_id, pin],
    )?;
    tx.commit()?;
    Ok(ToolReceipt {
        request_id,
        plan_id,
        definition_sha256: pin.into(),
        charged_calls: None,
        state: EffectState::Reserved,
        result: None,
    })
}

pub fn get(database: &Connection, goal: &GoalId, request: &str) -> io::Result<Option<ToolReceipt>> {
    database
        .query_row(
            "SELECT request_id,plan_id,definition_sha256,charged_calls,state,result FROM tool_operations
         WHERE goal_id=?1 AND request_id=?2",
            params![goal.as_str(), request],
            decode,
        )
        .optional()
        .map_err(io::Error::other)
}

pub fn dispatch(
    database: &mut Connection,
    goal: &GoalId,
    request: &str,
    digest: &str,
) -> Result<Dispatch<ToolReceipt>, ReserveError> {
    let tx = database.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let Some(mut operation) = get(&tx, goal, request).map_err(ReserveError::Storage)? else {
        return Err(ReserveError::NotFound);
    };
    if operation.definition_sha256 != digest {
        return Err(ReserveError::Conflict);
    }
    if operation.state != EffectState::Reserved {
        return Ok(Dispatch::Previous(operation));
    }
    tx.execute(
        "UPDATE tool_operations SET state='dispatched' WHERE goal_id=?1 AND request_id=?2",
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
    result: ToolResult,
) -> io::Result<ToolReceipt> {
    let tx = database
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(io::Error::other)?;
    let mut operation = get(&tx, goal, request)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "tool reservation disappeared"))?;
    if operation.state != EffectState::Dispatched || !result.valid() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid tool settlement",
        ));
    }
    let state = if result.text.is_some() {
        "completed"
    } else {
        "failed"
    };
    let encoded = serde_json::to_string(&result)?;
    tx.execute("UPDATE tool_operations SET charged_calls=?3,state=?4,result=?5,pending_result=NULL WHERE goal_id=?1 AND request_id=?2",
        params![goal.as_str(), request, result.used_calls, state, encoded]).map_err(io::Error::other)?;
    tx.commit().map_err(io::Error::other)?;
    operation.state = EffectState::from_db(state).map_err(io::Error::other)?;
    operation.charged_calls = Some(result.used_calls);
    operation.result = Some(result);
    Ok(operation)
}

pub fn cancel(
    database: &mut Connection,
    goal: &GoalId,
    request: &str,
) -> io::Result<Option<ToolReceipt>> {
    let tx = database
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(io::Error::other)?;
    tx.execute(
        "UPDATE tool_operations SET state='cancelled',charged_calls=0
                 WHERE goal_id=?1 AND request_id=?2 AND state='reserved'",
        params![goal.as_str(), request],
    )
    .map_err(io::Error::other)?;
    tx.execute(
        "UPDATE tool_operations SET state='unknown',pending_result=NULL
                 WHERE goal_id=?1 AND request_id=?2 AND state='dispatched'",
        params![goal.as_str(), request],
    )
    .map_err(io::Error::other)?;
    let result = get(&tx, goal, request)?;
    tx.commit().map_err(io::Error::other)?;
    Ok(result)
}

pub fn release_pending(database: &Connection, goal: &GoalId) -> rusqlite::Result<()> {
    database.execute("UPDATE tool_operations SET state='cancelled',charged_calls=0 WHERE goal_id=?1 AND state='reserved'",
        [goal.as_str()])?;
    database.execute(
        "UPDATE tool_operations SET state='unknown',pending_result=NULL WHERE goal_id=?1 AND state='dispatched'",
        [goal.as_str()],
    )?;
    Ok(())
}

pub fn recover_unconfirmed(database: &Connection) -> rusqlite::Result<()> {
    database.execute(
        "UPDATE tool_operations SET state='unknown' WHERE state='dispatched' AND pending_result IS NULL",
        [],
    )?;
    Ok(())
}

pub fn list(database: &Connection, goal: &GoalId) -> io::Result<Vec<ToolReceipt>> {
    let mut statement = database
        .prepare(
            "SELECT request_id,plan_id,definition_sha256,charged_calls,state,result
         FROM tool_operations WHERE goal_id=?1 ORDER BY request_id LIMIT ?2",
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
            "too many stored tool operations",
        ));
    }
    Ok(operations)
}

fn decode(row: &Row<'_>) -> rusqlite::Result<ToolReceipt> {
    Ok(ToolReceipt {
        request_id: row.get(0)?,
        plan_id: row.get(1)?,
        definition_sha256: row.get(2)?,
        charged_calls: row.get(3)?,
        state: EffectState::from_db(&row.get::<_, String>(4)?)?,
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
