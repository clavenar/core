use clv_abi::budget::HttpsTxBudget;
use clv_abi::goal::GoalDeadline;
use clv_abi::net::{HTTPS_PROBE_TIMEOUT_NS, HttpsPeer, HttpsRequest, HttpsStatus};
use clv_abi::{LaunchParent, MESSAGE_MAX_BYTES};

use super::super::{Scheduler, TaskState};
use crate::arch::monotonic_nanos;
use crate::programs::NETD_TASK_INDEX;

const PEER_ADDRESSES: [Option<[u8; 4]>; 2] =
    include!(concat!(env!("OUT_DIR"), "/https-peer-addresses.rs"));

pub(super) fn peer_address(peer: HttpsPeer) -> Option<[u8; 4]> {
    PEER_ADDRESSES[peer as usize]
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Queued,
    Running,
    // Frame I/O is revoked while netd discards the exchange's sockets.
    TransmitBudgetExhausted,
    Finished { status: HttpsStatus, length: usize },
}

pub(in crate::scheduler) struct HttpsExchange {
    goal: usize,
    launch: usize,
    id: usize,
    kind: HttpsRequest,
    address: usize,
    deadline: u64,
    phase: Phase,
    result: [u8; MESSAGE_MAX_BYTES],
}

impl Scheduler {
    pub(crate) fn submit_https(
        &mut self,
        kind: HttpsRequest,
        network_available: bool,
    ) -> Result<usize, HttpsStatus> {
        let (_, member, _) = self.current_agent_member().ok_or(HttpsStatus::Denied)?;
        let launch = member.handle;
        let goal = self.goal.as_mut().ok_or(HttpsStatus::Denied)?;
        if goal.guest_only {
            goal.record_guest_only_egress(LaunchParent::Agent(launch), kind.into());
            return Err(HttpsStatus::EgressDenied);
        }
        let ipv4 = peer_address(goal.https_peer).ok_or(HttpsStatus::Denied)?;
        let address = goal.https_peer.address_register(ipv4);
        let grant = match kind {
            HttpsRequest::Probe => &mut goal.https_available,
            HttpsRequest::McpInit => &mut goal.mcp_init_available,
            HttpsRequest::McpList => &mut goal.mcp_list_available,
            HttpsRequest::McpCall => &mut goal.mcp_call_available,
        };
        if !*grant {
            return Err(HttpsStatus::Denied);
        }
        let now = monotonic_nanos();
        let limit = now.saturating_add(HTTPS_PROBE_TIMEOUT_NS);
        let deadline = match goal.deadline {
            GoalDeadline::Unlimited => limit,
            GoalDeadline::At(at) if at > now => limit.min(at),
            _ => return Err(HttpsStatus::TimedOut),
        };
        if !network_available
            || !cfg!(feature = "tls-probe")
            || self.tasks[NETD_TASK_INDEX].state == TaskState::Stopped
            || self.https.is_some()
        {
            return Err(HttpsStatus::Unavailable);
        }
        let id = match kind {
            HttpsRequest::Probe => launch,
            HttpsRequest::McpInit | HttpsRequest::McpList | HttpsRequest::McpCall => {
                let id = self.next_handle;
                self.next_handle = id.checked_add(1).ok_or(HttpsStatus::Unavailable)?;
                id
            }
        };
        self.https = Some(HttpsExchange {
            goal: goal.handle,
            launch,
            id,
            kind,
            address,
            deadline,
            phase: Phase::Queued,
            result: [0; MESSAGE_MAX_BYTES],
        });
        *grant = false;
        self.wake_netd(true, false);
        Ok(id)
    }

    pub(crate) fn poll_https(
        &mut self,
        request: usize,
        copy: impl FnOnce(&[u8]) -> bool,
    ) -> Option<(usize, Option<usize>)> {
        let exchange = self.https.as_ref()?;
        if exchange.id != request
            || !self
                .current_agent_member()
                .is_some_and(|(goal, member, _)| {
                    goal.handle == exchange.goal && member.handle == exchange.launch
                })
        {
            return None;
        }
        let (status, length) = match exchange.phase {
            Phase::Finished { status, length } => (status, length),
            Phase::Queued if monotonic_nanos() >= exchange.deadline => (HttpsStatus::TimedOut, 0),
            _ => return Some((0, None)),
        };
        let copied = if exchange.kind == HttpsRequest::McpCall && status == HttpsStatus::Complete {
            if !copy(&exchange.result[..length]) {
                return None;
            }
            Some(length)
        } else {
            None
        };
        self.https = None;
        Some((status as usize, copied))
    }

    pub(crate) fn https_queued(&self) -> bool {
        self.https
            .as_ref()
            .is_some_and(|exchange| exchange.phase == Phase::Queued)
    }

    pub(crate) fn take_https(&mut self) -> Option<(usize, usize, u64, HttpsRequest)> {
        let exchange = self
            .https
            .as_mut()
            .filter(|exchange| exchange.phase == Phase::Queued)?;
        if monotonic_nanos() >= exchange.deadline {
            exchange.phase = Phase::Finished {
                status: HttpsStatus::TimedOut,
                length: 0,
            };
            return None;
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
        self.https
            .as_ref()
            .is_some_and(|exchange| !matches!(exchange.phase, Phase::Finished { .. }))
    }

    pub(crate) fn https_deadline(&self, request: usize) -> Option<u64> {
        let exchange = self.https.as_ref()?;
        (exchange.id == request && exchange.phase == Phase::Running).then_some(exchange.deadline)
    }

    pub(crate) fn https_transmit_budget(
        &mut self,
        request: usize,
        length: usize,
    ) -> Option<&mut HttpsTxBudget> {
        let exchange = self
            .https
            .as_mut()
            .filter(|exchange| exchange.id == request && exchange.phase == Phase::Running)?;
        let goal = self
            .goal
            .as_mut()
            .filter(|goal| goal.handle == exchange.goal)?;
        let budget = &mut goal.https_tx;
        if budget.remaining.is_some_and(|remaining| length > remaining) {
            exchange.phase = Phase::TransmitBudgetExhausted;
            return None;
        }
        Some(budget)
    }

    pub(crate) fn complete_https(
        &mut self,
        request: usize,
        status: HttpsStatus,
        length: usize,
        copy: impl FnOnce(&mut [u8]) -> bool,
    ) -> Option<HttpsStatus> {
        let exchange = self
            .https
            .as_mut()
            .filter(|exchange| exchange.id == request)?;
        let status = match exchange.phase {
            Phase::Running if monotonic_nanos() >= exchange.deadline => HttpsStatus::TimedOut,
            Phase::Running => status,
            Phase::TransmitBudgetExhausted => HttpsStatus::TransmitBudgetExhausted,
            _ => return None,
        };
        let length = if exchange.kind == HttpsRequest::McpCall && status == HttpsStatus::Complete {
            let result = exchange.result.get_mut(..length)?;
            if !copy(result) {
                return None;
            }
            length
        } else {
            0
        };
        exchange.phase = Phase::Finished { status, length };
        Some(status)
    }

    pub(in crate::scheduler) fn stop_https_task(&mut self, index: usize) {
        let Some(exchange) = &mut self.https else {
            return;
        };
        if self.tasks[index].has_launch(exchange.launch) {
            self.https = None;
            self.wake_netd(true, true);
        } else if index == NETD_TASK_INDEX {
            let status = match exchange.phase {
                Phase::TransmitBudgetExhausted => HttpsStatus::TransmitBudgetExhausted,
                Phase::Finished { .. } => return,
                _ => HttpsStatus::Unavailable,
            };
            exchange.phase = Phase::Finished { status, length: 0 };
        }
    }
}
