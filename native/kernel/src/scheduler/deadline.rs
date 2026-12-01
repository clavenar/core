//! Earliest outstanding wakeup on the native scheduler's monotonic clock.
use super::Scheduler;
use crate::drivers::virtio::net::Nic;
use crate::network::Network;

pub(crate) fn next_deadline(scheduler: &Scheduler, network: &Network) -> Option<u64> {
    let restart_deadline = network.restart_deadline();
    scheduler
        .goal_deadline_ns()
        .into_iter()
        .chain(scheduler.netd_deadline())
        .chain(scheduler.netd_startup_deadline())
        .chain(scheduler.https_service_deadline())
        .chain(scheduler.host_reply_deadline())
        .chain(scheduler.journal_save_deadline())
        .chain(scheduler.denial_watch_deadline())
        .chain(scheduler.external_review_deadline_ns())
        .chain(network.nic.as_ref().and_then(Nic::deadline))
        .chain(restart_deadline)
        .min()
}
