use super::control::Control;
use clv_abi::net::{ETHERNET_HEADER_BYTES, MAX_FRAME_BYTES};
use core::ops::ControlFlow;
use core::task::Poll;

use super::control::DeviceStatus;
use super::mmio::Device;
use super::queue::{Queue, QueueError, QueueMemory};
use crate::arch::monotonic_nanos;
use crate::drivers::{plic, uart};

const NETWORK_DEVICE: u32 = 1;
const MAC_FEATURE: u32 = 1 << 5;
const RECEIVE_QUEUE: u32 = 0;
const TRANSMIT_QUEUE: u32 = 1;
const TIMEOUT_NS: u64 = 500_000_000;

#[cfg(feature = "qemu-netd-restart-test")]
const NETD_TEST_CASE: Option<&str> = option_env!("CLV_QEMU_NETD_TEST");

// The modern header and a standard Ethernet frame without its FCS.
const NETWORK_HEADER_BYTES: usize = 12;
pub(crate) const BUFFER_BYTES: usize = NETWORK_HEADER_BYTES + MAX_FRAME_BYTES;

// Keep both buffers reserved even if the device does not acknowledge reset.
static mut RECEIVE: QueueMemory<BUFFER_BYTES> = QueueMemory::empty();
static mut TRANSMIT: QueueMemory<BUFFER_BYTES> = QueueMemory::empty();

pub(crate) enum NetError {
    Device,
    ResetRequested,
    ResetTimeout,
    ConfigTimeout,
    Queue,
    FrameLength,
    TransmitTimeout,
}

impl NetError {
    pub(crate) fn requires_restart(&self) -> bool {
        matches!(self, Self::ResetRequested | Self::TransmitTimeout)
    }

    pub(crate) fn report(self) {
        uart::write(match self {
            Self::Device => b"virtio net unavailable\r\n",
            Self::ResetRequested => b"virtio net device requested reset\r\n",
            Self::ResetTimeout => b"virtio net reset timed out\r\n",
            Self::ConfigTimeout => b"virtio net configuration timed out\r\n",
            Self::Queue => b"virtio net queue error\r\n",
            Self::FrameLength => b"virtio net invalid transmit length\r\n",
            Self::TransmitTimeout => b"virtio net transmit timed out\r\n",
        });
    }
}

impl From<QueueError> for NetError {
    fn from(_: QueueError) -> Self {
        Self::Queue
    }
}

pub(crate) struct Nic {
    device: Device,
    receive: Queue<BUFFER_BYTES>,
    transmit: Queue<BUFFER_BYTES>,
    mac: [u8; 6],
    transmit_deadline: Option<u64>,
    #[cfg(feature = "qemu-netd-restart-test")]
    hold_transmit_completion: bool,
    #[cfg(feature = "qemu-netd-restart-test")]
    fixture_reset_requested: bool,
}

pub(crate) struct NicStartup {
    phase: StartupPhase,
    deadline: u64,
    #[cfg(feature = "qemu-netd-restart-test")]
    reset_ack_after: u64,
}

enum StartupPhase {
    Reset(Device),
    Configure(Nic),
    Cleanup(Device),
}

impl NicStartup {
    fn new(device: Device) -> Self {
        device.request_reset();
        Self {
            phase: StartupPhase::Reset(device),
            deadline: deadline(),
            #[cfg(feature = "qemu-netd-restart-test")]
            reset_ack_after: 0,
        }
    }

    pub(crate) fn deadline(&self) -> u64 {
        self.deadline
    }

    pub(crate) fn poll(mut self) -> ControlFlow<Option<Nic>, Self> {
        let now = monotonic_nanos();
        let expired = now >= self.deadline;
        self.phase = match self.phase {
            StartupPhase::Reset(device) => {
                if expired {
                    NetError::ResetTimeout.report();
                    return ControlFlow::Break(None);
                }
                let acknowledged = device.reset_acknowledged();
                #[cfg(feature = "qemu-netd-restart-test")]
                let acknowledged = acknowledged && now >= self.reset_ack_after;
                if !acknowledged {
                    StartupPhase::Reset(device)
                } else {
                    // SAFETY: The acknowledged reset returned both resident queues.
                    let nic = Nic {
                        device,
                        receive: unsafe { Queue::new(&raw mut RECEIVE, RECEIVE_QUEUE) },
                        transmit: unsafe { Queue::new(&raw mut TRANSMIT, TRANSMIT_QUEUE) },
                        mac: [0; 6],
                        transmit_deadline: None,
                        #[cfg(feature = "qemu-netd-restart-test")]
                        hold_transmit_completion: false,
                        #[cfg(feature = "qemu-netd-restart-test")]
                        fixture_reset_requested: false,
                    };
                    self.deadline = deadline();
                    if nic.device.negotiate(MAC_FEATURE) == Some(MAC_FEATURE) {
                        StartupPhase::Configure(nic)
                    } else {
                        StartupPhase::cleanup(nic.device, NetError::Device)
                    }
                }
            }
            StartupPhase::Configure(mut nic) => match nic.poll_configuration(expired) {
                Poll::Pending => StartupPhase::Configure(nic),
                Poll::Ready(Err(error)) => {
                    self.deadline = deadline();
                    StartupPhase::cleanup(nic.device, error)
                }
                Poll::Ready(Ok(())) => {
                    report_mac(nic.mac);
                    return ControlFlow::Break(Some(nic));
                }
            },
            StartupPhase::Cleanup(device) => {
                if device.reset_acknowledged() {
                    return ControlFlow::Break(None);
                }
                if expired {
                    NetError::ResetTimeout.report();
                    return ControlFlow::Break(None);
                }
                StartupPhase::Cleanup(device)
            }
        };
        ControlFlow::Continue(self)
    }
}

impl StartupPhase {
    fn cleanup(device: Device, error: NetError) -> Self {
        error.report();
        device.request_reset();
        Self::Cleanup(device)
    }
}

impl Nic {
    /// # Safety
    /// Call once on the QEMU RV64 virt boot hart with the transport windows
    /// accessible. Keep the NIC's MMIO window and DMA storage identity-mapped.
    pub(crate) unsafe fn attach() -> Option<Self> {
        // SAFETY: The caller guarantees access to the transport windows.
        let device = unsafe { Device::discover(NETWORK_DEVICE) }?;
        let mut startup = NicStartup::new(device);
        let nic = loop {
            match startup.poll() {
                ControlFlow::Break(nic) => break nic,
                ControlFlow::Continue(pending) => startup = pending,
            }
            core::hint::spin_loop();
        };
        #[cfg(feature = "qemu-netd-restart-test")]
        let nic = nic.map(|mut nic| {
            nic.hold_transmit_completion = matches!(
                NETD_TEST_CASE,
                Some("transmit-timeout" | "transmit-timeout-syscall")
            );
            nic
        });
        nic
    }

    pub(crate) fn begin_restart(self) -> NicStartup {
        plic::disable(self.interrupt_source());
        let startup = NicStartup::new(self.device);
        // QEMU acknowledges reset immediately. Hold its observation in the fixture image.
        #[cfg(feature = "qemu-netd-restart-test")]
        let startup = NicStartup {
            reset_ack_after: match NETD_TEST_CASE {
                Some("reset-delay" | "device-reset" | "device-reset-syscall") => {
                    monotonic_nanos().saturating_add(400_000_000)
                }
                Some("reset-timeout") => u64::MAX,
                _ => 0,
            },
            ..startup
        };
        startup
    }

    pub(crate) fn base(&self) -> usize {
        self.device.base()
    }

    pub(crate) fn interrupt_source(&self) -> u32 {
        self.device.interrupt_source()
    }

    pub(crate) fn enable_interrupt(&self) {
        plic::enable(self.interrupt_source());
    }

    pub(crate) fn acknowledge_interrupt(&self) {
        self.device.acknowledge_interrupt();
    }

    pub(crate) fn deadline(&self) -> Option<u64> {
        // The fixture models a status change without a device configuration interrupt.
        #[cfg(feature = "qemu-netd-restart-test")]
        if self.fixture_reset_requested {
            return Some(0);
        }
        self.transmit_deadline
    }

    pub(crate) fn mac(&self) -> [u8; 6] {
        self.mac
    }

    pub(crate) fn shutdown(self) {
        plic::disable(self.interrupt_source());
        // Keep the DMA buffers reserved while reset takes effect.
        self.device.request_reset();
    }

    fn poll_configuration(&mut self, expired: bool) -> Poll<Result<(), NetError>> {
        if expired {
            return Poll::Ready(Err(NetError::ConfigTimeout));
        }
        // SAFETY: Negotiating VIRTIO_NET_F_MAC exposes the six MAC bytes at offset zero.
        let Some(mac) = (unsafe { self.device.try_config_bytes(0) }) else {
            return Poll::Pending;
        };
        self.mac = mac;
        if !self.receive.configure_interrupting(&self.device)
            || !self.transmit.configure_interrupting(&self.device)
        {
            return Poll::Ready(Err(NetError::Device));
        }
        self.receive.offer_receive()?;
        if !self.device.start() {
            return Poll::Ready(Err(NetError::Device));
        }
        self.receive.notify(&self.device);
        Poll::Ready(Ok(()))
    }

    fn check_status(status: DeviceStatus) -> Result<(), NetError> {
        if status.reset_requested() {
            Err(NetError::ResetRequested)
        } else if status.operational() {
            Ok(())
        } else {
            Err(NetError::Device)
        }
    }

    pub(crate) fn transmit_ready(&mut self) -> Result<bool, NetError> {
        Self::check_status(self.device.status())?;
        self.poll_transmit()
    }

    fn poll_transmit(&mut self) -> Result<bool, NetError> {
        // The restart fixture lets the first frame reach the wire while hiding its completion.
        #[cfg(feature = "qemu-netd-restart-test")]
        let observe_completion = !self.hold_transmit_completion;
        #[cfg(not(feature = "qemu-netd-restart-test"))]
        let observe_completion = true;
        if observe_completion {
            self.transmit.complete()?;
        }
        if !self.transmit.is_pending() {
            self.transmit_deadline = None;
            return Ok(true);
        }
        if self
            .transmit_deadline
            .is_none_or(|at| monotonic_nanos() >= at)
        {
            return Err(NetError::TransmitTimeout);
        }
        Ok(false)
    }

    /// Check queue readiness for the service without consuming a received frame.
    pub(crate) fn poll(&mut self) -> Result<Readiness, NetError> {
        let status = self.device.status();
        #[cfg(feature = "qemu-netd-restart-test")]
        let status = if self.fixture_reset_requested {
            status.with_reset_request()
        } else {
            status
        };
        Self::check_status(status)?;
        let transmit = self.poll_transmit();
        // In this fixture boot, wake the parked call so that it observes the expired deadline.
        #[cfg(feature = "qemu-netd-restart-test")]
        let transmit = match transmit {
            Err(NetError::TransmitTimeout)
                if self.hold_transmit_completion
                    && NETD_TEST_CASE == Some("transmit-timeout-syscall") =>
            {
                // Hand the expired send to the saved syscall and let it run before the next tick.
                self.transmit_deadline = None;
                Ok(true)
            }
            result => result,
        };
        let transmit = transmit?;
        Ok(Readiness {
            receive: self.receive.has_completion(),
            transmit,
        })
    }

    pub(crate) fn receive_frame<'a>(
        &mut self,
        packet: &'a mut [u8; BUFFER_BYTES],
    ) -> Result<Option<&'a [u8]>, NetError> {
        let status = self.device.status();
        Self::check_status(status)?;
        let Some(length) = self.receive.receive(packet)? else {
            return Ok(None);
        };
        self.receive.offer_receive()?;
        self.receive.notify(&self.device);
        let frame = packet
            .get(NETWORK_HEADER_BYTES..length)
            .filter(|frame| frame.len() >= ETHERNET_HEADER_BYTES);
        // The QEMU fixture's private link signals when to simulate the status bit.
        #[cfg(feature = "qemu-netd-restart-test")]
        if frame.is_some_and(|frame| frame[12..].starts_with(b"\x88\xb5CLVRESET")) {
            match NETD_TEST_CASE {
                Some("device-reset") => self.fixture_reset_requested = true,
                Some("device-reset-syscall") => Self::check_status(status.with_reset_request())?,
                _ => {}
            }
        }
        Ok(frame)
    }

    pub(crate) fn send_frame(&mut self, frame: &[u8]) -> Result<(), NetError> {
        if !(ETHERNET_HEADER_BYTES..=MAX_FRAME_BYTES).contains(&frame.len()) {
            return Err(NetError::FrameLength);
        }
        // The zero header requests ordinary Ethernet transmission without offloads.
        let mut packet = [0; BUFFER_BYTES];
        let length = NETWORK_HEADER_BYTES + frame.len();
        packet[NETWORK_HEADER_BYTES..length].copy_from_slice(frame);
        self.transmit.offer_send(&packet[..length])?;
        self.transmit.notify(&self.device);
        self.transmit_deadline = Some(deadline());
        Ok(())
    }
}

pub(crate) struct Readiness {
    pub(crate) receive: bool,
    pub(crate) transmit: bool,
}

pub(crate) fn retire(interface: &mut Option<Nic>, error: NetError) {
    shutdown(interface);
    error.report();
}

pub(crate) fn shutdown(interface: &mut Option<Nic>) {
    if let Some(nic) = interface.take() {
        nic.shutdown();
    }
}

fn report_mac(mac: [u8; 6]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut address = [b':'; 17];
    for (index, byte) in mac.into_iter().enumerate() {
        address[index * 3] = HEX[(byte >> 4) as usize];
        address[index * 3 + 1] = HEX[(byte & 0xf) as usize];
    }
    uart::write(b"virtio net ready mac=");
    uart::write(&address);
    uart::write(b"\r\n");
}

fn deadline() -> u64 {
    monotonic_nanos().saturating_add(TIMEOUT_NS)
}
