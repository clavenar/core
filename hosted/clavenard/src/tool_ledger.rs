//! Durable tool authority derived from a confirmed, goal-owned model decision.

use crate::definitions::PlanAction;
use crate::goals::GoalId;
use crate::ledger::{self, EffectState, ReserveError};
use rusqlite::{Connection, OptionalExtension, Row, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::io;

pub const CREATE_LEDGER: &str = "CREATE TABLE tool_operations (
    goal_id TEXT NOT NULL,
    request_id TEXT NOT NULL CHECK(length(request_id) = 32),
    plan_id TEXT NOT NULL,
    definition_sha256 TEXT NOT NULL CHECK(length(definition_sha256) = 64),
    charged_calls INTEGER CHECK(charged_calls IN (0,1)),
    state TEXT NOT NULL,
    PRIMARY KEY (goal_id,request_id),
    UNIQUE (goal_id,plan_id),
    FOREIGN KEY (goal_id,plan_id) REFERENCES model_operations(goal_id,request_id) ON DELETE RESTRICT
) STRICT;";

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ToolReceipt {
    pub request_id: String,
    pub plan_id: String,
    pub definition_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub charged_calls: Option<u8>,
    pub state: EffectState,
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

    let (count, spent): (u32, u32) = tx.query_row(
        "SELECT count(*), coalesce(sum(coalesce(charged_calls,1)),0) FROM tool_operations WHERE goal_id=?1",
        [goal.as_str()], |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if count >= 8 || spent >= u32::from(limit) {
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
    })
}

pub fn get(database: &Connection, goal: &GoalId, request: &str) -> io::Result<Option<ToolReceipt>> {
    database
        .query_row(
            "SELECT request_id,plan_id,definition_sha256,charged_calls,state FROM tool_operations
         WHERE goal_id=?1 AND request_id=?2",
            params![goal.as_str(), request],
            decode,
        )
        .optional()
        .map_err(io::Error::other)
}

fn decode(row: &Row<'_>) -> rusqlite::Result<ToolReceipt> {
    Ok(ToolReceipt {
        request_id: row.get(0)?,
        plan_id: row.get(1)?,
        definition_sha256: row.get(2)?,
        charged_calls: row.get(3)?,
        state: EffectState::from_db(&row.get::<_, String>(4)?)?,
    })
}
