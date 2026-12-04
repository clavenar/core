//! Native network service supervision and bounded device recovery.
use crate::arch::monotonic_nanos;
use crate::drivers::ethernet::{self as net, Nic};
use crate::drivers::uart;
use crate::drivers::virtio::net::{Nic as VirtioNic, NicStartup};
use crate::drivers::virtio::rng::{NetSeeds, Rng};
use crate::fs::ramfs::RamFs;
use crate::scheduler::{HttpsServiceTimeout, Scheduler};
use clv_abi::TaskCompletion;
use core::{ops::ControlFlow, task::Poll};

const RESTART_LIMIT: u8 = 3;
const HEALTHY_BEFORE_RESTART_NS: u64 = 2_000_000_000;

pub(crate) struct Network {
    pub(crate) nic: Option<Nic>,
    restart_entropy: Option<Rng>,
    restarts: u8,
    pending_restart: Option<NetdRestart>,
}

#[derive(Clone, Copy)]
enum NetdFailure {
    Fault,
    FailedExit,
    StartupTimeout,
    ClaimTimeout,
    CleanupTimeout,
    Device,
}

impl NetdFailure {
    const fn name(self) -> &'static [u8] {
        match self {
            Self::Fault => b"fault",
            Self::FailedExit => b"failed-exit",
            Self::StartupTimeout => b"startup-timeout",
            Self::ClaimTimeout => b"claim-timeout",
            Self::CleanupTimeout => b"cleanup-timeout",
            Self::Device => b"device",
        }
    }
}

enum NetdRestart {
    StartingNic { startup: NicStartup, entropy: Rng },
    ReadingEntropy { nic: VirtioNic, entropy: Rng },
}

impl NetdRestart {
    fn deadline(&self) -> Option<u64> {
        match self {
            Self::StartingNic { startup, .. } => Some(startup.deadline()),
            Self::ReadingEntropy { entropy, .. } => entropy.seed_deadline(),
        }
    }

    fn needs_timer_poll(&self) -> bool {
        // Reset acknowledgement and NIC configuration need explicit checks.
        match self {
            Self::StartingNic { .. } => true,
            Self::ReadingEntropy { entropy, .. } => !entropy.waiting_for_seed(),
        }
    }
}

impl Network {
    pub(crate) const fn new(nic: Option<Nic>, restart_entropy: Option<Rng>) -> Self {
        Self {
            nic,
            restart_entropy,
            restarts: 0,
            pending_restart: None,
        }
    }

    pub(crate) fn start(&self, scheduler: &mut Scheduler, seeds: NetSeeds) {
        if let Some(nic) = &self.nic {
            scheduler.start_netd(nic.mac(), seeds, false);
            nic.enable_interrupt();
        }
    }

    pub(crate) fn restart_deadline(&self) -> Option<u64> {
        self.pending_restart
            .as_ref()
            .and_then(NetdRestart::deadline)
    }

    pub(crate) fn needs_timer_poll(&self) -> bool {
        self.pending_restart
            .as_ref()
            .is_some_and(NetdRestart::needs_timer_poll)
    }

    pub(crate) fn stop_current(
        &mut self,
        scheduler: &mut Scheduler,
        fs: &mut RamFs,
        outcome: TaskCompletion,
    ) {
        let ready_since = scheduler.netd_ready_since();
        scheduler.stop_current(fs, outcome);
        if scheduler.is_netd() {
            match outcome {
                TaskCompletion::Faulted(_) => self.begin_restart(NetdFailure::Fault, ready_since),
                TaskCompletion::Exited(status) if status != 0 && self.nic.is_some() => {
                    self.begin_restart(NetdFailure::FailedExit, ready_since);
                }
                _ => net::shutdown(&mut self.nic),
            }
        }
    }

    pub(crate) fn recover_netd(&mut self, scheduler: &mut Scheduler, fs: &mut RamFs) {
        self.restart_service(scheduler, fs, NetdFailure::Device);
    }

    fn restart_service(&mut self, scheduler: &mut Scheduler, fs: &mut RamFs, failure: NetdFailure) {
        let ready_since = scheduler.netd_ready_since();
        scheduler.stop_netd(fs);
        self.begin_restart(failure, ready_since);
    }

    /// Advances recovery and checks deadlines on a timer wake.
    pub(crate) fn poll_timer(&mut self, scheduler: &mut Scheduler, fs: &mut RamFs) {
        if self.pending_restart.as_ref().is_some_and(|restart| {
            restart.needs_timer_poll()
                || restart
                    .deadline()
                    .is_some_and(|deadline| monotonic_nanos() >= deadline)
        }) {
            self.poll_restart(scheduler);
        }
        let startup_expired = scheduler
            .netd_startup_deadline()
            .is_some_and(|deadline| monotonic_nanos() >= deadline);
        let service_timeout = if startup_expired {
            Some(NetdFailure::StartupTimeout)
        } else {
            match scheduler.poll_https_deadline() {
                Some(HttpsServiceTimeout::Claim) => Some(NetdFailure::ClaimTimeout),
                Some(HttpsServiceTimeout::Cleanup) => Some(NetdFailure::CleanupTimeout),
                None => None,
            }
        };
        if let Some(failure) = service_timeout {
            uart::write(match failure {
                NetdFailure::StartupTimeout => b"netd startup timed out\r\n",
                NetdFailure::ClaimTimeout => b"netd HTTPS claim timed out\r\n",
                NetdFailure::CleanupTimeout => b"netd HTTPS cleanup timed out\r\n",
                _ => unreachable!("only service deadlines are polled here"),
            });
            self.restart_service(scheduler, fs, failure);
        } else if self
            .nic
            .as_ref()
            .and_then(Nic::deadline)
            .is_some_and(|at| monotonic_nanos() >= at)
        {
            self.poll_nic(scheduler, fs);
        } else {
            scheduler.wake_netd(false, false);
        }
    }

    pub(crate) fn poll_nic(&mut self, scheduler: &mut Scheduler, fs: &mut RamFs) {
        let Some(nic) = &mut self.nic else { return };
        match nic.poll() {
            Ok(ready) => scheduler.wake_netd(ready.receive, ready.transmit),
            Err(error) if error.requires_restart() => {
                error.report();
                self.recover_netd(scheduler, fs);
            }
            Err(error) => {
                net::retire(&mut self.nic, error);
                // Wake the service so its pending call can return an error.
                scheduler.wake_netd(true, true);
            }
        }
    }

    fn begin_restart(&mut self, failure: NetdFailure, ready_since: Option<u64>) {
        uart::write(b"netd restart cause=");
        uart::write(failure.name());
        uart::write(b"\r\n");
        let recovered = self.restarts == 0
            || ready_since.is_some_and(|since| {
                monotonic_nanos().saturating_sub(since) >= HEALTHY_BEFORE_RESTART_NS
            });
        if self.restarts < RESTART_LIMIT
            && recovered
            && matches!(&self.nic, Some(Nic::Virtio(_)))
            && let Some(entropy) = self.restart_entropy.take()
            && let Some(Nic::Virtio(nic)) = self.nic.take()
        {
            self.restarts += 1;
            self.pending_restart = Some(NetdRestart::StartingNic {
                startup: nic.begin_restart(),
                entropy,
            });
            uart::write(b"netd restart pending\r\n");
            return;
        }
        net::shutdown(&mut self.nic);
        uart::write(b"netd restart unavailable\r\n");
    }

    pub(crate) fn restart_rng(&self) -> Option<&Rng> {
        match self.pending_restart.as_ref()? {
            NetdRestart::ReadingEntropy { entropy, .. } => Some(entropy),
            NetdRestart::StartingNic { .. } => None,
        }
    }

    pub(crate) fn poll_restart(&mut self, scheduler: &mut Scheduler) {
        let Some(restart) = self.pending_restart.take() else {
            return;
        };
        self.pending_restart = match restart {
            NetdRestart::StartingNic {
                startup,
                mut entropy,
            } => match startup.poll() {
                ControlFlow::Continue(startup) => {
                    Some(NetdRestart::StartingNic { startup, entropy })
                }
                ControlFlow::Break(Some(nic)) => {
                    entropy.begin_net_seeds(true);
                    Some(NetdRestart::ReadingEntropy { nic, entropy })
                }
                ControlFlow::Break(None) => None,
            },
            NetdRestart::ReadingEntropy { nic, mut entropy } => match entropy.poll_net_seeds() {
                Poll::Pending => Some(NetdRestart::ReadingEntropy { nic, entropy }),
                Poll::Ready(Some(seeds)) => {
                    scheduler.start_netd(nic.mac(), seeds, true);
                    nic.enable_interrupt();
                    // The entropy read acknowledged reset and returned its DMA storage.
                    self.restart_entropy = Some(entropy);
                    self.nic = Some(Nic::Virtio(nic));
                    return;
                }
                Poll::Ready(None) => {
                    nic.shutdown();
                    None
                }
            },
        };
        if self.pending_restart.is_none() {
            uart::write(b"netd restart unavailable\r\n");
        }
    }
}
