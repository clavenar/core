use clv_abi::agent::{DefinitionPin, ORGANIZE_FILE_V5, SHA256_BYTES};
use clv_abi::audit::{DenialDetail, DenialEvent};
use clv_abi::budget::{HttpsRxBudget, HttpsTxBudget, ModelTokenBudget};
use clv_abi::goal::{GoalDeadline, GoalStatus};
use clv_abi::net::{
    HttpsAuditOutcome, HttpsAuditRecord, HttpsAuditWithCollection, HttpsAuditWithResult,
    HttpsAuditWithTiming, HttpsAuditWithTraffic, HttpsDenial, HttpsPeer, HttpsRequest,
    HttpsResultDigest, HttpsStatus, McpToken, valid_mcp_token,
};
use clv_abi::{MESSAGE_MAX_BYTES, TaskCompletion, model::ModelPlan};
use core::task::Poll;
use sha2::{Digest, Sha256};

use super::super::{Scheduler, Task, TaskState, TrapFrame, definition::ORGANIZE_FILE_V5_ACTION};
use super::{Goal, checkpoint::NativeReceipt};
use crate::arch::monotonic_nanos;
use crate::fs::ramfs::{RamFs, RenameSourceVersion};
use crate::programs::{NETD_TASK_INDEX, SHELL_TASK_INDEX};

type PeerSettings = ([u8; 4], bool, u64, bool, bool);

const PEER_SETTINGS: [Option<PeerSettings>; HttpsPeer::COUNT] =
    include!(concat!(env!("OUT_DIR"), "/https-peer-settings.rs"));
const PEER_FINGERPRINTS: [Option<[u8; SHA256_BYTES]>; HttpsPeer::COUNT] =
    include!(concat!(env!("OUT_DIR"), "/https-peer-fingerprints.rs"));
const MODEL_FINGERPRINTS: [Option<[u8; SHA256_BYTES]>; HttpsPeer::COUNT] =
    include!(concat!(env!("OUT_DIR"), "/https-model-fingerprints.rs"));
const HTTPS_CLEANUP_GRACE_NS: u64 = 250_000_000;

pub(crate) enum HttpsServiceTimeout {
    Claim,
    Cleanup,
}

pub(super) fn peer_settings(peer: HttpsPeer) -> Option<PeerSettings> {
    PEER_SETTINGS[peer as usize]
}

fn peer_fingerprint(peer: HttpsPeer) -> Option<&'static [u8; SHA256_BYTES]> {
    PEER_FINGERPRINTS[peer as usize].as_ref()
}

pub(super) fn checkpoint_fingerprint(
    peer: HttpsPeer,
    operation: HttpsRequest,
) -> Option<&'static [u8; SHA256_BYTES]> {
    match operation {
        HttpsRequest::ModelPlan => MODEL_FINGERPRINTS[peer as usize].as_ref(),
        _ => peer_fingerprint(peer),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Queued,
    Running,
    // Frame I/O is revoked while netd discards the exchange's sockets.
    FrameBudgetExhausted(HttpsStatus),
    Finished { status: HttpsStatus, length: usize },
}

#[derive(Default)]
pub(in crate::scheduler) struct HttpsState {
    exchange: Option<HttpsExchange>,
    // The caller can collect its result or leave while netd still owes socket cleanup.
    cleanup: Option<HttpsCleanup>,
}

struct HttpsCleanup {
    request: usize,
    started_at: u64,
    // A cancelled launch has no HTTPS result to report.
    status: Option<HttpsStatus>,
}

impl HttpsCleanup {
    fn deadline(&self) -> u64 {
        self.started_at.saturating_add(HTTPS_CLEANUP_GRACE_NS)
    }
}

struct HttpsExchange {
    goal: usize,
    launch: usize,
    id: usize,
    kind: HttpsRequest,
    address: usize,
    admitted_at: u64,
    deadline: u64,
    tx_start: usize,
    rx_start: usize,
    phase: Phase,
    search_source: Option<RenameSourceVersion>,
    token: Option<McpToken>,
    result: [u8; MESSAGE_MAX_BYTES],
}

impl HttpsExchange {
    fn has_checkpoint_receipt(&self, status: HttpsStatus) -> bool {
        matches!(
            (self.kind, status),
            (
                HttpsRequest::McpCall | HttpsRequest::McpRead,
                HttpsStatus::Complete | HttpsStatus::McpRpcError
            ) | (HttpsRequest::McpCall, HttpsStatus::McpToolFailed)
                | (HttpsRequest::ModelPlan, HttpsStatus::Complete)
        )
    }

    fn finish(
        &mut self,
        tasks: &mut [Task],
        goal: Option<&mut Goal>,
        status: HttpsStatus,
        length: usize,
    ) {
        self.token = None;
        self.phase = Phase::Finished { status, length };
        self.record_outcome(goal, HttpsAuditOutcome::Status(status));
        if let Some(owner) = tasks.iter_mut().find(|task| task.has_launch(self.launch)) {
            owner.state.wake_from(TaskState::WaitingForHttpsResult);
        }
    }

    fn record_outcome(&self, goal: Option<&mut Goal>, outcome: HttpsAuditOutcome) {
        if let Some(goal) = goal.filter(|goal| goal.handle == self.goal) {
            self.reconcile_model_tokens(goal);
            let record = HttpsAuditRecord {
                request: self.id,
                child: self.launch,
                operation: self.kind,
                peer: goal.https_peer,
                outcome,
            };
            // Only the active exchange can spend the goal's HTTPS frame budgets.
            let timing = HttpsAuditWithTiming {
                traffic: HttpsAuditWithTraffic {
                    exchange: record,
                    tx_bytes: goal.https_tx.sent.saturating_sub(self.tx_start),
                    rx_bytes: goal.https_rx.received.saturating_sub(self.rx_start),
                },
                elapsed_ns: monotonic_nanos().saturating_sub(self.admitted_at),
            };
            // Protected results stay in the caller's reply buffer.
            let result = match self.phase {
                Phase::Finished {
                    status: HttpsStatus::Complete,
                    length,
                } if !goal.protects_output()
                    && self.kind.audits_result()
                    && (self.kind != HttpsRequest::ModelPlan
                        || goal.live_member(self.launch).is_some_and(|member| {
                            member
                                .replies
                                .remaining()
                                .is_none_or(|remaining| length <= remaining)
                        })) =>
                {
                    Some(HttpsResultDigest {
                        length,
                        sha256: Sha256::digest(&self.result[..length]).into(),
                    })
                }
                _ => None,
            };
            goal.audit.https.record(
                HttpsAuditWithCollection {
                    exchange: HttpsAuditWithResult { timing, result },
                    collected: false,
                }
                .encode(),
            );
        }
    }

    fn reconcile_model_tokens(&self, goal: &mut Goal) {
        if self.kind != HttpsRequest::ModelPlan {
            return;
        }
        goal.model_tokens = Some(match self.phase {
            Phase::Finished {
                status: HttpsStatus::Complete,
                length,
            } => {
                let plan = ModelPlan::decode(&self.result[..length])
                    .expect("a completed model exchange has a verified result");
                ModelTokenBudget::Measured {
                    prompt: plan.prompt_tokens,
                    generated: plan.generated_tokens,
                }
            }
            _ if goal.https_tx.sent == self.tx_start => ModelTokenBudget::Released,
            _ => ModelTokenBudget::Reserved,
        });
    }
}

impl Scheduler {
    pub(crate) fn goal_https_fingerprint(
        &self,
        handle: usize,
        deliver: impl FnOnce(&[u8; SHA256_BYTES]) -> bool,
    ) -> Option<()> {
        let peer = self.shell_goal(handle)?.https_peer;
        deliver(peer_fingerprint(peer)?).then_some(())
    }

    pub(crate) fn submit_https(
        &mut self,
        fs: &RamFs,
        kind: HttpsRequest,
        network_available: bool,
    ) -> Result<usize, HttpsStatus> {
        let (_, member, binding) = self.current_agent_member().ok_or(HttpsStatus::Denied)?;
        let launch = member.handle;
        let native_organizer = binding
            .definition
            .and_then(DefinitionPin::decode)
            .is_some_and(|pin| pin.id == ORGANIZE_FILE_V5);
        let result = self.admit_https(fs, kind, network_available, launch, native_organizer);
        if let Err(status) = result
            && let Some(goal) = self.goal.as_mut()
        {
            let denial = HttpsDenial {
                child: launch,
                operation: kind,
                peer: goal.https_peer,
                status,
            };
            goal.audit.https_denials.record(denial);
            let event = DenialEvent {
                goal: goal.handle,
                detail: DenialDetail::Https(denial),
            };
            self.record_denial(event);
        }
        result
    }

    fn admit_https(
        &mut self,
        fs: &RamFs,
        kind: HttpsRequest,
        network_available: bool,
        launch: usize,
        native_organizer: bool,
    ) -> Result<usize, HttpsStatus> {
        let service_ready = self.netd_ready();
        let goal = self.goal.as_mut().ok_or(HttpsStatus::Denied)?;
        let operation = kind.into();
        if let Some(denial) = goal.egress_denial(operation) {
            self.record_egress_denial(Some(launch), operation, denial);
            return Err(match denial {
                clv_abi::audit::EgressDenial::GuestOnly | clv_abi::audit::EgressDenial::Secret => {
                    HttpsStatus::EgressDenied
                }
                clv_abi::audit::EgressDenial::Offline => HttpsStatus::Offline,
                clv_abi::audit::EgressDenial::Internal => HttpsStatus::InternalEgressDenied,
            });
        }
        let (ipv4, bearer_required, timeout_ns, resource_enabled, model_enabled) =
            peer_settings(goal.https_peer).ok_or(HttpsStatus::Denied)?;
        let address = goal.https_peer.address_register(ipv4);
        let grant = kind.grant_bit();
        if goal.https_grants & grant == 0
            || kind == HttpsRequest::McpRead && !resource_enabled
            || kind == HttpsRequest::ModelPlan && !model_enabled
        {
            return Err(HttpsStatus::Denied);
        }
        if kind == HttpsRequest::ModelPlan && !goal.can_reserve_model_tokens() {
            return Err(HttpsStatus::ModelTokenBudgetExhausted);
        }
        let search_source = if kind == HttpsRequest::McpCall && native_organizer {
            let files = &self.tasks[self.current].fs;
            let source = goal
                .organizer_input(files, ORGANIZE_FILE_V5_ACTION)
                .and_then(|fd| files.rename_source_version(fs, fd, goal.handle).ok())
                .filter(|&source| goal.has_local_search_match(launch, Some(source)))
                .ok_or(HttpsStatus::LocalSearchRequired)?;
            Some(source)
        } else {
            None
        };
        if kind.is_mcp() && bearer_required && goal.mcp_token.is_none() {
            return Err(HttpsStatus::AuthenticationRequired);
        }
        let now = monotonic_nanos();
        let limit = now.saturating_add(timeout_ns);
        let deadline = match goal.deadline {
            GoalDeadline::Unlimited => limit,
            GoalDeadline::At(at) if at > now => limit.min(at),
            _ => return Err(HttpsStatus::TimedOut),
        };
        if !network_available
            || !cfg!(feature = "tls-probe")
            || !service_ready
            || self.https.exchange.is_some()
            || self.https.cleanup.is_some()
        {
            return Err(HttpsStatus::Unavailable);
        }
        let id = match kind {
            HttpsRequest::Probe => launch,
            HttpsRequest::McpInit
            | HttpsRequest::McpList
            | HttpsRequest::McpCall
            | HttpsRequest::McpRead
            | HttpsRequest::ModelPlan => {
                let id = self.next_handle;
                self.next_handle = id.checked_add(1).ok_or(HttpsStatus::Unavailable)?;
                id
            }
        };
        let exchange = self.https.exchange.insert(HttpsExchange {
            goal: goal.handle,
            launch,
            id,
            kind,
            address,
            admitted_at: now,
            deadline,
            tx_start: goal.https_tx.sent,
            rx_start: goal.https_rx.received,
            phase: Phase::Queued,
            search_source,
            token: None,
            result: [0; MESSAGE_MAX_BYTES],
        });
        if kind.is_mcp()
            && let Some(token) = goal.mcp_token.as_ref()
        {
            let bytes = token.as_bytes();
            exchange.token.insert(McpToken::empty()).buffer()[..bytes.len()].copy_from_slice(bytes);
            goal.mcp_token = None;
        }
        goal.https_grants &= !grant;
        if kind == HttpsRequest::ModelPlan {
            goal.model_tokens = Some(ModelTokenBudget::Reserved);
        }
        self.wake_netd(true, false);
        Ok(id)
    }

    pub(crate) fn poll_https(
        &mut self,
        request: usize,
        include_body: bool,
        copy: impl FnOnce(&[u8]) -> bool,
    ) -> Option<(usize, Option<usize>)> {
        let exchange = self.https.exchange.as_ref()?;
        if exchange.id != request
            || !self
                .current_agent_member()
                .is_some_and(|(goal, member, _)| {
                    goal.handle == exchange.goal && member.handle == exchange.launch
                })
        {
            return None;
        }
        let (network_status, length) = match exchange.phase {
            Phase::Finished { status, length } => (status, length),
            _ => return Some((0, None)),
        };
        let status = if exchange.has_checkpoint_receipt(network_status) {
            match self.poll_native_checkpoint_result(exchange.launch) {
                Some(Poll::Pending) => return Some((0, None)),
                Some(Poll::Ready(status)) => status,
                None => network_status,
            }
        } else {
            network_status
        };
        let copied = if status == HttpsStatus::Complete
            && (matches!(
                exchange.kind,
                HttpsRequest::McpCall | HttpsRequest::McpRead | HttpsRequest::ModelPlan
            ) || include_body
                && matches!(exchange.kind, HttpsRequest::Probe | HttpsRequest::McpList))
        {
            if length != 0 && !copy(&exchange.result[..length]) {
                return None;
            }
            Some(length)
        } else {
            None
        };
        if status == network_status
            && let Some(goal) = self.goal.as_mut()
        {
            goal.audit.record_https_collection(request);
            if copied.is_some_and(|length| length != 0)
                && let Some(source) = exchange.search_source
                && let Some(member) = goal.live_member_mut(exchange.launch)
            {
                member.native_search_source = Some(source);
            }
        }
        self.https.exchange = None;
        Some((status as usize, copied))
    }

    pub(crate) fn wait_for_https_result(&mut self, frame: &mut TrapFrame) {
        // Even with every task asleep, NIC input or the exchange deadline can wake the agent.
        self.block_current_or_idle(frame, TaskState::WaitingForHttpsResult, true);
    }

    pub(crate) fn https_queued(&self) -> bool {
        self.https
            .exchange
            .as_ref()
            .is_some_and(|exchange| exchange.phase == Phase::Queued)
    }

    pub(crate) fn set_mcp_token(
        &mut self,
        handle: usize,
        length: usize,
        read: impl FnOnce(&mut [u8]) -> bool,
    ) -> bool {
        if self.current != SHELL_TASK_INDEX || !cfg!(feature = "tls-probe") {
            return false;
        }
        let Some(goal) = self.goal.as_mut().filter(|goal| {
            goal.handle == handle
                && goal.status() == GoalStatus::Ready
                && goal.egress_denial(HttpsRequest::McpInit.into()).is_none()
                && HttpsRequest::ALL
                    .into_iter()
                    .any(|kind| kind.is_mcp() && goal.https_grants & kind.grant_bit() != 0)
        }) else {
            return false;
        };
        let mut token = McpToken::empty();
        let Some(bytes) = token.buffer().get_mut(..length) else {
            return false;
        };
        if !read(bytes) || !valid_mcp_token(bytes) {
            return false;
        }
        goal.mcp_token = Some(token);
        true
    }

    pub(crate) fn take_https(
        &mut self,
        copy_token: impl FnOnce(&[u8]) -> bool,
    ) -> Option<(usize, usize, u64, HttpsRequest)> {
        let exchange = self
            .https
            .exchange
            .as_mut()
            .filter(|exchange| exchange.phase == Phase::Queued)?;
        if monotonic_nanos() >= exchange.deadline {
            // Leave the expired request queued for the timer to resolve and recover netd.
            return None;
        }
        if let Some(token) = exchange.token.as_ref() {
            if !copy_token(token.as_bytes()) {
                return None;
            }
            exchange.token = None;
        }
        exchange.phase = Phase::Running;
        Some((
            exchange.id,
            exchange.address,
            exchange.deadline,
            exchange.kind,
        ))
    }

    pub(crate) fn https_pending(&self) -> bool {
        self.https.cleanup.is_some()
            || self
                .https
                .exchange
                .as_ref()
                .is_some_and(|exchange| !matches!(exchange.phase, Phase::Finished { .. }))
    }

    pub(crate) fn https_service_deadline(&self) -> Option<u64> {
        self.https
            .cleanup
            .as_ref()
            .map(HttpsCleanup::deadline)
            .or_else(|| {
                self.https
                    .exchange
                    .as_ref()
                    .filter(|exchange| !matches!(exchange.phase, Phase::Finished { .. }))
                    .map(|exchange| exchange.deadline)
            })
    }

    /// Resolves expired requests and reports missed service deadlines.
    pub(crate) fn poll_https_deadline(&mut self) -> Option<HttpsServiceTimeout> {
        let now = monotonic_nanos();
        if let Some(cleanup) = &self.https.cleanup {
            return (now >= cleanup.deadline()).then_some(HttpsServiceTimeout::Cleanup);
        }
        let exchange = self.https.exchange.as_mut()?;
        if now < exchange.deadline {
            return None;
        }
        // If the cutoff belongs to the owning goal, its cancellation settles this exchange.
        // The clock can cross that boundary between the scheduler and device polls.
        if self.goal.as_ref().is_some_and(|goal| {
            goal.handle == exchange.goal && goal.deadline == GoalDeadline::At(exchange.deadline)
        }) {
            return None;
        }
        let phase = exchange.phase;
        let status = match phase {
            Phase::Queued | Phase::Running => HttpsStatus::TimedOut,
            Phase::FrameBudgetExhausted(status) => status,
            Phase::Finished { .. } => return None,
        };
        exchange.finish(self.tasks, self.goal.as_mut(), status, 0);
        if phase == Phase::Queued {
            return Some(HttpsServiceTimeout::Claim);
        }
        let cleanup = HttpsCleanup {
            request: exchange.id,
            started_at: exchange.deadline,
            status: Some(status),
        };
        let overdue = now >= cleanup.deadline();
        self.https.cleanup = Some(cleanup);
        self.wake_netd(true, true);
        overdue.then_some(HttpsServiceTimeout::Cleanup)
    }

    pub(crate) fn https_deadline(&self, request: usize) -> Option<u64> {
        if let Some(exchange) = &self.https.exchange
            && exchange.id == request
            && exchange.phase == Phase::Running
        {
            return Some(exchange.deadline);
        }
        // The expired cutoff wakes the scoped receive with a timestamp and no frame.
        let cleanup = self.https.cleanup.as_ref()?;
        (cleanup.request == request && cleanup.status == Some(HttpsStatus::TimedOut))
            .then_some(cleanup.started_at)
    }

    pub(crate) fn https_transmit_budget(
        &mut self,
        request: usize,
        length: usize,
    ) -> Option<&mut HttpsTxBudget> {
        let (phase, goal) = self.https_frame_context(request)?;
        let budget = &mut goal.https_tx;
        if budget.remaining.is_some_and(|remaining| length > remaining) {
            *phase = Phase::FrameBudgetExhausted(HttpsStatus::TransmitBudgetExhausted);
            return None;
        }
        Some(budget)
    }

    pub(crate) fn https_receive_budget(
        &mut self,
        request: usize,
        length: usize,
    ) -> Option<&mut HttpsRxBudget> {
        let (phase, goal) = self.https_frame_context(request)?;
        let budget = &mut goal.https_rx;
        if budget.remaining.is_some_and(|remaining| length > remaining) {
            *phase = Phase::FrameBudgetExhausted(HttpsStatus::ReceiveBudgetExhausted);
            return None;
        }
        Some(budget)
    }

    fn https_frame_context(&mut self, request: usize) -> Option<(&mut Phase, &mut Goal)> {
        let exchange = self
            .https
            .exchange
            .as_mut()
            .filter(|exchange| exchange.id == request && exchange.phase == Phase::Running)?;
        let goal = self
            .goal
            .as_mut()
            .filter(|goal| goal.handle == exchange.goal)?;
        Some((&mut exchange.phase, goal))
    }

    pub(crate) fn complete_https(
        &mut self,
        request: usize,
        status: HttpsStatus,
        length: usize,
        copy: impl FnOnce(&mut [u8]) -> bool,
    ) -> Option<HttpsStatus> {
        let now = monotonic_nanos();
        if let Some(cleanup) = &self.https.cleanup
            && cleanup.request == request
        {
            if now >= cleanup.deadline() {
                return None;
            }
            // This call acknowledges cleanup. The terminal result was already recorded.
            return self.https.cleanup.take()?.status;
        }
        let exchange = self
            .https
            .exchange
            .as_mut()
            .filter(|exchange| exchange.id == request)?;
        let status = match exchange.phase {
            Phase::Running if now >= exchange.deadline => HttpsStatus::TimedOut,
            Phase::Running => status,
            Phase::FrameBudgetExhausted(status) => status,
            _ => return None,
        };
        let length = if status == HttpsStatus::Complete
            && (exchange.kind.audits_result() || exchange.kind == HttpsRequest::McpList)
        {
            let result = exchange.result.get_mut(..length)?;
            if !copy(result) {
                return None;
            }
            length
        } else {
            0
        };
        let launch = exchange.launch;
        let (status, length) = if status == HttpsStatus::Complete
            && exchange.kind == HttpsRequest::ModelPlan
            && ModelPlan::decode(&exchange.result[..length]).is_none()
        {
            (HttpsStatus::InvalidResponse, 0)
        } else {
            (status, length)
        };
        let receipt = if exchange.has_checkpoint_receipt(status)
            && let Some(goal) = self
                .goal
                .as_ref()
                .filter(|goal| goal.checkpoint_child == Some(launch))
            && let Some(member) = goal.live_member(launch)
        {
            let (status, body) = if member
                .replies
                .remaining()
                .is_some_and(|remaining| length > remaining)
            {
                // Preserve accounting from a verified plan while withholding its action.
                let usage = if exchange.kind == HttpsRequest::ModelPlan {
                    &exchange.result[1..length]
                } else {
                    &[]
                };
                (HttpsStatus::CheckpointReplyLimit, usage)
            } else {
                (status, &exchange.result[..length])
            };
            NativeReceipt::capture(
                exchange.kind,
                status,
                body,
                goal.https_tx.sent.saturating_sub(exchange.tx_start),
                goal.https_rx.received.saturating_sub(exchange.rx_start),
            )
        } else {
            None
        };
        exchange.finish(self.tasks, self.goal.as_mut(), status, length);
        if let Some(receipt) = receipt {
            self.write_native_checkpoint_result(launch, receipt);
        }
        Some(status)
    }

    pub(super) fn revoke_organizer_https(&mut self, goal: usize) {
        let Some(exchange) = self
            .https
            .exchange
            .as_mut()
            .filter(|exchange| exchange.goal == goal && exchange.search_source.is_some())
        else {
            return;
        };
        let status = match exchange.phase {
            Phase::Queued | Phase::Running => HttpsStatus::FileGrantRevoked,
            Phase::FrameBudgetExhausted(status) => status,
            Phase::Finished { .. } => return,
        };
        if exchange.phase != Phase::Queued {
            self.https.cleanup = Some(HttpsCleanup {
                request: exchange.id,
                started_at: monotonic_nanos(),
                status: Some(status),
            });
        }
        exchange.finish(self.tasks, self.goal.as_mut(), status, 0);
        self.wake_netd(true, true);
    }

    pub(in crate::scheduler) fn stop_https_task(
        &mut self,
        index: usize,
        completion: TaskCompletion,
    ) {
        if index == NETD_TASK_INDEX {
            self.https.cleanup = None;
            if let Some(exchange) = &mut self.https.exchange {
                let status = match exchange.phase {
                    Phase::FrameBudgetExhausted(status) => status,
                    Phase::Finished { .. } => return,
                    _ => HttpsStatus::Unavailable,
                };
                exchange.finish(self.tasks, self.goal.as_mut(), status, 0);
            }
            return;
        }
        let Some(exchange) = &self.https.exchange else {
            return;
        };
        if !self.tasks[index].has_launch(exchange.launch) {
            return;
        }
        if !matches!(exchange.phase, Phase::Finished { .. }) {
            if let TaskCompletion::Cancelled(reason) = completion {
                exchange.record_outcome(self.goal.as_mut(), HttpsAuditOutcome::Cancelled(reason));
            } else if let Some(goal) = self
                .goal
                .as_mut()
                .filter(|goal| goal.handle == exchange.goal)
            {
                exchange.reconcile_model_tokens(goal);
            }
        }
        if matches!(
            exchange.phase,
            Phase::Running | Phase::FrameBudgetExhausted(_)
        ) {
            self.https.cleanup = Some(HttpsCleanup {
                request: exchange.id,
                started_at: monotonic_nanos(),
                status: None,
            });
        }
        self.https.exchange = None;
        self.wake_netd(true, true);
    }
}
