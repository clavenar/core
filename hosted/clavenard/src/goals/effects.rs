//! Goal-scoped provider requests, accounting, and confirmed tool evidence.

use super::{Goal, GoalId, GoalState, Goals, persistence_error};
use crate::broker::{ActiveEffect, EffectKind, ProviderOutcome};
use crate::definitions::Provider;
use crate::ledger::{self, Dispatch, EffectState, ReserveError};
use crate::protocol::{ErrorCode, Reply};
use crate::store::Store;
use crate::tool_ledger::ToolEvidence;
use std::io;

impl Goals {
    pub(super) fn shutdown_effect(&mut self) -> io::Result<()> {
        self.reap_effect();
        let Some(active) = self.active_effect.take() else {
            return Ok(());
        };
        let store = self
            .store
            .as_mut()
            .expect("provider runs require durable state");
        hold_unconfirmed(store, &active)
    }

    pub(super) fn reap_effect(&mut self) {
        let Some(active) = self.active_effect.as_mut() else {
            return;
        };
        let outcome = match active.poll() {
            Ok(None) => return,
            Ok(Some(outcome)) => outcome,
            Err(error) => {
                eprintln!("clavenard provider reply: {error}");
                ProviderOutcome::Unknown
            }
        };
        let active = self
            .active_effect
            .take()
            .expect("active provider was polled above");
        let store = self
            .store
            .as_mut()
            .expect("provider runs require durable state");
        let settled = match outcome {
            ProviderOutcome::Model(result) => store
                .complete_model(&active.goal, &active.request_id, result)
                .map(drop),
            ProviderOutcome::Tool(result) => store
                .complete_tool(&active.goal, &active.request_id, result)
                .map(drop),
            ProviderOutcome::Unknown => hold_unconfirmed(store, &active),
        };
        if let Err(error) = settled {
            let _ = persistence_error(error);
        }
    }

    pub(super) fn stop_effect(&mut self, goal: &GoalId, request: Option<(EffectKind, &str)>) {
        if self.active_effect.as_ref().is_some_and(|active| {
            &active.goal == goal
                && request.is_none_or(|(kind, request)| {
                    kind == active.kind && request == active.request_id
                })
        }) {
            self.active_effect = None;
        }
    }

    pub(super) fn reserve_tool(
        &mut self,
        owner: libc::uid_t,
        id: GoalId,
        request: String,
        plan: String,
    ) -> Reply {
        let Some(goal) = self.goals.get(&id).filter(|goal| goal.owner == owner) else {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        };
        if !goal.summary.egress.permits_providers() {
            return Reply::error(
                ErrorCode::Forbidden,
                "the offline goal cannot use providers",
            );
        }
        if !ledger::valid_id(&request) || !ledger::valid_id(&plan) {
            return Reply::error(ErrorCode::InvalidRequest, "invalid tool or plan request ID");
        }
        let Some(definition) = goal
            .summary
            .definition
            .as_ref()
            .and_then(|pin| self.definitions.lookup(pin))
        else {
            return Reply::error(
                ErrorCode::Unavailable,
                "this goal has no available tool definition",
            );
        };
        let Some(tool) = &definition.mcp else {
            return Reply::error(
                ErrorCode::Forbidden,
                "the current definition has no approved MCP tool",
            );
        };
        if !matches!(goal.summary.state, GoalState::Ready | GoalState::Running) {
            return Reply::error(
                ErrorCode::InvalidState,
                "the goal no longer accepts new tool reservations",
            );
        }
        let Some(store) = self.store.as_mut() else {
            return Reply::error(
                ErrorCode::Unavailable,
                "tool reservations need durable state",
            );
        };
        match store.reserve_tool(&id, request, plan, &definition.pin.sha256, tool.calls) {
            Ok(operation) => Reply::ToolOperation { id, operation },
            Err(ReserveError::Forbidden) => Reply::error(
                ErrorCode::Forbidden,
                "the tool requires a confirmed search decision owned by this goal",
            ),
            Err(error) => reservation_error(error),
        }
    }

    pub(super) fn dispatch_tool(&mut self, owner: libc::uid_t, id: GoalId, request: &str) -> Reply {
        let Some(goal) = self.goals.get(&id).filter(|goal| goal.owner == owner) else {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        };
        if !goal.summary.egress.permits_providers() {
            return Reply::error(
                ErrorCode::Forbidden,
                "the offline goal cannot use providers",
            );
        }
        if !ledger::valid_id(request) {
            return Reply::error(ErrorCode::InvalidRequest, "invalid tool request ID");
        }
        let Some(definition) = goal
            .summary
            .definition
            .as_ref()
            .and_then(|pin| self.definitions.lookup(pin))
        else {
            return Reply::error(
                ErrorCode::Unavailable,
                "this goal has no available tool definition",
            );
        };
        let Some(tool) = &definition.mcp else {
            return Reply::error(
                ErrorCode::Forbidden,
                "the current definition has no approved MCP tool",
            );
        };
        let Some(store) = self.store.as_mut() else {
            return Reply::error(ErrorCode::Unavailable, "tool dispatch needs durable state");
        };
        let prior = match store.tool_operation(&id, request) {
            Ok(Some(prior)) => prior,
            Ok(None) => return Reply::error(ErrorCode::NotFound, "tool operation does not exist"),
            Err(error) => return persistence_error(error),
        };
        if prior.state != EffectState::Reserved {
            return Reply::ToolOperation {
                id,
                operation: prior,
            };
        }
        let Some(broker) = &self.broker else {
            return Reply::error(ErrorCode::Unavailable, "this daemon has no provider worker");
        };
        if goal.summary.state != GoalState::Ready || self.active_effect.is_some() {
            return Reply::error(
                ErrorCode::Limit,
                "no provider worker is available for this goal",
            );
        }
        match store.dispatch_tool(&id, request, &definition.pin.sha256) {
            Ok(Dispatch::Previous(operation)) => Reply::ToolOperation { id, operation },
            Ok(Dispatch::Started(operation)) => {
                match broker.search(
                    id.clone(),
                    operation.request_id.clone(),
                    definition.workflow,
                    tool.port,
                ) {
                    Ok(worker) => {
                        self.active_effect = Some(worker);
                        Reply::ToolOperation { id, operation }
                    }
                    Err(error) => {
                        eprintln!("clavenard tool provider launch: {error}");
                        match store.cancel_tool(&id, request) {
                            Ok(Some(operation)) => Reply::ToolOperation { id, operation },
                            Ok(None) => {
                                Reply::error(ErrorCode::NotFound, "tool operation disappeared")
                            }
                            Err(error) => persistence_error(error),
                        }
                    }
                }
            }
            Err(error) => reservation_error(error),
        }
    }

    pub(super) fn cancel_tool(&mut self, owner: libc::uid_t, id: GoalId, request: &str) -> Reply {
        let Some(goal) = self.goals.get(&id).filter(|goal| goal.owner == owner) else {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        };
        if goal.summary.state == GoalState::Paused {
            return Reply::error(
                ErrorCode::InvalidState,
                "the current logical checkpoint is paused",
            );
        }
        if !ledger::valid_id(request) {
            return Reply::error(ErrorCode::InvalidRequest, "invalid tool request ID");
        }
        let Some(store) = self.store.as_mut() else {
            return Reply::error(
                ErrorCode::Unavailable,
                "tool reservations need durable state",
            );
        };
        match store.cancel_tool(&id, request) {
            Ok(Some(operation)) => {
                self.stop_effect(&id, Some((EffectKind::Tool, request)));
                Reply::ToolOperation { id, operation }
            }
            Ok(None) => Reply::error(ErrorCode::NotFound, "tool operation does not exist"),
            Err(error) => persistence_error(error),
        }
    }

    pub(super) fn tool_budget(&self, owner: libc::uid_t, id: GoalId) -> Reply {
        let Some(goal) = self.goals.get(&id).filter(|goal| goal.owner == owner) else {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        };
        let Some(pin) = goal.summary.definition.as_ref() else {
            return Reply::error(ErrorCode::InvalidState, "the goal has no tool definition");
        };
        let Some(store) = &self.store else {
            return Reply::error(ErrorCode::Unavailable, "tool budgets need durable state");
        };
        let limit = self
            .definitions
            .lookup(pin)
            .and_then(|definition| definition.mcp.as_ref())
            .map(|tool| tool.calls);
        match store.tool_budget(&id, limit) {
            Ok(budget) => Reply::ToolBudget { id, budget },
            Err(error) => persistence_error(error),
        }
    }

    pub(super) fn tool_status(&self, owner: libc::uid_t, id: GoalId, request: &str) -> Reply {
        if self.goals.get(&id).is_none_or(|goal| goal.owner != owner) {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        }
        if !ledger::valid_id(request) {
            return Reply::error(ErrorCode::InvalidRequest, "invalid tool request ID");
        }
        let Some(store) = &self.store else {
            return Reply::error(
                ErrorCode::Unavailable,
                "tool reservations need durable state",
            );
        };
        match store.tool_operation(&id, request) {
            Ok(Some(operation)) => Reply::ToolOperation { id, operation },
            Ok(None) => Reply::error(ErrorCode::NotFound, "tool operation does not exist"),
            Err(error) => persistence_error(error),
        }
    }

    pub(super) fn reserve_model(
        &mut self,
        owner: libc::uid_t,
        id: GoalId,
        request_id: String,
        tokens: u32,
    ) -> Reply {
        let Some(goal) = self.goals.get(&id).filter(|goal| goal.owner == owner) else {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        };
        if !goal.summary.egress.permits_providers() {
            return Reply::error(
                ErrorCode::Forbidden,
                "the offline goal cannot use providers",
            );
        }
        if !ledger::valid_id(&request_id) || tokens == 0 {
            return Reply::error(
                ErrorCode::InvalidRequest,
                "expected a request ID and a positive token reservation",
            );
        }
        let Some(definition) = goal
            .summary
            .definition
            .as_ref()
            .and_then(|pin| self.definitions.lookup(pin))
        else {
            return Reply::error(
                ErrorCode::Unavailable,
                "this goal has no available model definition",
            );
        };
        let Some(store) = self.store.as_mut() else {
            return Reply::error(
                ErrorCode::Unavailable,
                "model reservations need durable state",
            );
        };
        if !matches!(goal.summary.state, GoalState::Ready | GoalState::Running) {
            return Reply::error(
                ErrorCode::InvalidState,
                "the goal no longer accepts new model reservations",
            );
        }
        match store.reserve_model(
            &id,
            request_id,
            &definition.pin.sha256,
            tokens,
            definition.model_tokens,
        ) {
            Ok(operation) => Reply::ModelOperation { id, operation },
            Err(error) => reservation_error(error),
        }
    }

    pub(super) fn dispatch_model(
        &mut self,
        owner: libc::uid_t,
        id: GoalId,
        request_id: &str,
    ) -> Reply {
        let Some(goal) = self.goals.get(&id).filter(|goal| goal.owner == owner) else {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        };
        if !goal.summary.egress.permits_providers() {
            return Reply::error(
                ErrorCode::Forbidden,
                "the offline goal cannot use providers",
            );
        }
        if !ledger::valid_id(request_id) {
            return Reply::error(ErrorCode::InvalidRequest, "invalid model request ID");
        }
        let Some(definition) = goal
            .summary
            .definition
            .as_ref()
            .and_then(|pin| self.definitions.lookup(pin))
        else {
            return Reply::error(
                ErrorCode::Unavailable,
                "this goal has no available model definition",
            );
        };
        let Some(provider) = &definition.provider else {
            return Reply::error(
                ErrorCode::Unavailable,
                "the agent definition has no provider",
            );
        };
        if !matches!(goal.summary.state, GoalState::Ready | GoalState::Running) {
            return Reply::error(
                ErrorCode::InvalidState,
                "the goal no longer accepts new model work",
            );
        }
        let Some(store) = self.store.as_mut() else {
            return Reply::error(ErrorCode::Unavailable, "model dispatch needs durable state");
        };
        let tokens = provider
            .required_tokens()
            .expect("registered model usage fits the budget");
        if let Provider::OllamaLocal { .. } = provider
            && let Some(prior) = match store.model_operation(&id, request_id) {
                Ok(prior) => prior,
                Err(error) => return persistence_error(error),
            }
        {
            if prior.state != EffectState::Reserved {
                return Reply::ModelOperation {
                    id,
                    operation: prior,
                };
            }
            if self.broker.is_none() {
                return Reply::error(ErrorCode::Unavailable, "this daemon has no provider worker");
            }
            if goal.summary.state != GoalState::Ready || self.active_effect.is_some() {
                return Reply::error(
                    ErrorCode::Limit,
                    "no provider worker is available for this goal",
                );
            }
        }
        match store.dispatch_model(&id, request_id, &definition.pin.sha256, tokens) {
            Ok(Dispatch::Previous(operation)) => Reply::ModelOperation { id, operation },
            Ok(Dispatch::Started(started)) => {
                let settled = match provider {
                    Provider::Mock { .. } => store
                        .complete_model(
                            &id,
                            &started.request_id,
                            provider.mock_result().expect("validated mock model result"),
                        )
                        .map(Some),
                    Provider::OllamaLocal { model, port } => {
                        let broker = self
                            .broker
                            .as_ref()
                            .expect("provider availability was checked");
                        match broker.plan(
                            id.clone(),
                            started.request_id.clone(),
                            definition.workflow,
                            model,
                            *port,
                        ) {
                            Ok(worker) => {
                                self.active_effect = Some(worker);
                                return Reply::ModelOperation {
                                    id,
                                    operation: started,
                                };
                            }
                            Err(error) => {
                                eprintln!("clavenard model provider launch: {error}");
                                store.cancel_model(&id, &started.request_id)
                            }
                        }
                    }
                };
                match settled {
                    Ok(Some(operation)) => Reply::ModelOperation { id, operation },
                    Ok(None) => Reply::error(ErrorCode::NotFound, "model operation does not exist"),
                    Err(error) => persistence_error(error),
                }
            }
            Err(error) => reservation_error(error),
        }
    }

    pub(super) fn cancel_model(
        &mut self,
        owner: libc::uid_t,
        id: GoalId,
        request_id: &str,
    ) -> Reply {
        let Some(goal) = self.goals.get(&id).filter(|goal| goal.owner == owner) else {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        };
        if goal.summary.state == GoalState::Paused {
            return Reply::error(
                ErrorCode::InvalidState,
                "the current logical checkpoint is paused",
            );
        }
        if !ledger::valid_id(request_id) {
            return Reply::error(ErrorCode::InvalidRequest, "invalid model request ID");
        }
        let Some(store) = self.store.as_mut() else {
            return Reply::error(
                ErrorCode::Unavailable,
                "model reservations need durable state",
            );
        };
        match store.cancel_model(&id, request_id) {
            Ok(Some(operation)) => {
                self.stop_effect(&id, Some((EffectKind::Model, request_id)));
                Reply::ModelOperation { id, operation }
            }
            Ok(None) => Reply::error(ErrorCode::NotFound, "model operation does not exist"),
            Err(error) => persistence_error(error),
        }
    }

    pub(super) fn model_budget(&self, owner: libc::uid_t, id: GoalId) -> Reply {
        let Some(goal) = self.goals.get(&id).filter(|goal| goal.owner == owner) else {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        };
        let Some(pin) = goal.summary.definition.as_ref() else {
            return Reply::error(ErrorCode::InvalidState, "the goal has no model definition");
        };
        let Some(store) = &self.store else {
            return Reply::error(
                ErrorCode::Unavailable,
                "model reservations need durable state",
            );
        };
        let limit = self
            .definitions
            .lookup(pin)
            .map(|definition| definition.model_tokens);
        match store.model_budget(&id, limit) {
            Ok(budget) => Reply::ModelBudget { id, budget },
            Err(error) => persistence_error(error),
        }
    }

    pub(super) fn model_status(&self, owner: libc::uid_t, id: GoalId, request_id: &str) -> Reply {
        if self.goals.get(&id).is_none_or(|goal| goal.owner != owner) {
            return Reply::error(ErrorCode::NotFound, "goal does not exist");
        }
        if !ledger::valid_id(request_id) {
            return Reply::error(ErrorCode::InvalidRequest, "invalid model request ID");
        }
        let Some(store) = &self.store else {
            return Reply::error(
                ErrorCode::Unavailable,
                "model reservations need durable state",
            );
        };
        match store.model_operation(&id, request_id) {
            Ok(Some(operation)) => Reply::ModelOperation { id, operation },
            Ok(None) => Reply::error(ErrorCode::NotFound, "model operation does not exist"),
            Err(error) => persistence_error(error),
        }
    }

    pub(super) fn approved_tool_text(
        &self,
        goal: &Goal,
        request: &str,
    ) -> Result<(ToolEvidence, String), Reply> {
        if !ledger::valid_id(request) {
            return Err(Reply::error(
                ErrorCode::InvalidRequest,
                "invalid tool evidence request ID",
            ));
        }
        let store = self.store.as_ref().ok_or_else(|| {
            Reply::error(ErrorCode::Unavailable, "tool evidence needs durable state")
        })?;
        let pin = goal.summary.definition.as_ref().ok_or_else(|| {
            Reply::error(
                ErrorCode::Forbidden,
                "the goal has no approved tool definition",
            )
        })?;
        let receipt = store
            .tool_operation(&goal.summary.id, request)
            .map_err(persistence_error)?
            .filter(|tool| {
                tool.state == EffectState::Completed && tool.definition_sha256 == pin.sha256
            })
            .ok_or_else(|| {
                Reply::error(
                    ErrorCode::Forbidden,
                    "the goal has no matching confirmed tool result",
                )
            })?;
        let text = receipt
            .result
            .and_then(|result| result.text)
            .filter(|text| text.contains("Hello"))
            .ok_or_else(|| {
                Reply::error(
                    ErrorCode::Forbidden,
                    "the confirmed text does not match the greeting workflow",
                )
            })?;
        let evidence = ToolEvidence::from_text(receipt.request_id, receipt.plan_id, &text);
        Ok((evidence, text))
    }
}

fn hold_unconfirmed(store: &mut Store, active: &ActiveEffect) -> io::Result<()> {
    match active.kind {
        EffectKind::Model => store
            .cancel_model(&active.goal, &active.request_id)
            .map(drop),
        EffectKind::Tool => store
            .cancel_tool(&active.goal, &active.request_id)
            .map(drop),
    }
}

fn reservation_error(error: ReserveError) -> Reply {
    match error {
        ReserveError::Conflict => Reply::error(
            ErrorCode::Conflict,
            "request ID identifies a different reservation",
        ),
        ReserveError::Limit => Reply::error(
            ErrorCode::Limit,
            "reservation is outside the remaining budget",
        ),
        ReserveError::NotFound => Reply::error(ErrorCode::NotFound, "operation does not exist"),
        ReserveError::Forbidden => {
            Reply::error(ErrorCode::Forbidden, "the operation is not authorized")
        }
        ReserveError::Storage(error) => persistence_error(error),
    }
}
