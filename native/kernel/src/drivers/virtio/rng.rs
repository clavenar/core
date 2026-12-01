use super::control::Control;
use clv_abi::net::CRYPTO_SEED_BYTES;
use core::task::Poll;

use super::mmio::Device;
use super::queue::{Queue, QueueError, QueueMemory};
use crate::arch::monotonic_nanos;
use crate::drivers::{plic, uart};

const ENTROPY_DEVICE: u32 = 4;
const REQUEST_QUEUE: u32 = 0;
const TRANSPORT_SEED_BYTES: usize = size_of::<u64>();
const PROBE_TIMEOUT_NS: u64 = 500_000_000;

// The kernel reserves this DMA storage even if the device fails to reset.
static mut ENTROPY: QueueMemory<CRYPTO_SEED_BYTES> = QueueMemory::empty();

#[derive(Default)]
pub(crate) struct NetSeeds {
    pub(crate) transport: u64,
    pub(crate) crypto: Option<[u8; CRYPTO_SEED_BYTES]>,
}

enum ProbeError {
    Device,
    Queue,
    Timeout,
    ResetTimeout,
}

impl From<QueueError> for ProbeError {
    fn from(_: QueueError) -> Self {
        Self::Queue
    }
}

pub(crate) struct Rng {
    device: Device,
    request: Option<SeedRequest>,
}

impl Rng {
    /// # Safety
    /// Discover once on the QEMU virt boot hart with the transport windows
    /// accessible. Keep the selected window and DMA storage identity-mapped.
    pub(crate) unsafe fn discover() -> Option<Self> {
        // SAFETY: The caller supplies the virt transport mappings.
        let device = unsafe { Device::discover(ENTROPY_DEVICE) }?;
        Some(Self {
            device,
            request: None,
        })
    }

    pub(crate) fn base(&self) -> usize {
        self.device.base()
    }

    pub(crate) fn interrupt_source(&self) -> u32 {
        self.device.interrupt_source()
    }

    pub(crate) fn acknowledge_interrupt(&self) {
        self.device.acknowledge_interrupt();
    }

    pub(crate) fn net_seeds(&mut self) -> Option<NetSeeds> {
        self.begin_net_seeds(false);
        loop {
            if let Poll::Ready(seeds) = self.poll_net_seeds() {
                return seeds;
            }
            core::hint::spin_loop();
        }
    }

    pub(crate) fn begin_net_seeds(&mut self, interrupting: bool) {
        assert!(self.request.is_none());
        let deadline = monotonic_nanos().saturating_add(PROBE_TIMEOUT_NS);
        self.device.request_reset();
        if interrupting {
            plic::enable(self.interrupt_source());
        }
        self.request = Some(SeedRequest {
            phase: SeedPhase::ResetBeforeRead,
            deadline,
            interrupting,
        });
    }

    pub(crate) fn seed_deadline(&self) -> Option<u64> {
        self.request.as_ref().map(|request| request.deadline)
    }

    pub(crate) fn waiting_for_seed(&self) -> bool {
        self.request
            .as_ref()
            .is_some_and(|request| matches!(request.phase, SeedPhase::Read(_)))
    }

    pub(crate) fn poll_net_seeds(&mut self) -> Poll<Option<NetSeeds>> {
        let request = self.request.as_mut().expect("seed read started");
        let Poll::Ready(result) = request.poll(&self.device) else {
            return Poll::Pending;
        };
        if request.interrupting {
            plic::disable(self.interrupt_source());
        }
        self.request = None;
        Poll::Ready(match result {
            Ok(seeds) => {
                uart::write(b"virtio rng ready\r\n");
                Some(seeds)
            }
            Err(error) => {
                uart::write(match error {
                    ProbeError::Device => b"virtio rng unavailable\r\n",
                    ProbeError::Queue => b"virtio rng queue error\r\n",
                    ProbeError::Timeout => b"virtio rng timed out\r\n",
                    ProbeError::ResetTimeout => b"virtio rng reset timed out\r\n",
                });
                None
            }
        })
    }
}

struct SeedRequest {
    phase: SeedPhase,
    deadline: u64,
    interrupting: bool,
}

enum SeedPhase {
    ResetBeforeRead,
    Read(SeedReader),
    ResetAfterRead(Option<Result<NetSeeds, ProbeError>>),
}

impl SeedRequest {
    fn poll(&mut self, device: &Device) -> Poll<Result<NetSeeds, ProbeError>> {
        let expired = monotonic_nanos() >= self.deadline;
        let reset_pending = if expired {
            Poll::Ready(Err(ProbeError::ResetTimeout))
        } else {
            Poll::Pending
        };
        let result = match &mut self.phase {
            SeedPhase::ResetBeforeRead => {
                if !device.reset_acknowledged() {
                    return reset_pending;
                }
                if expired {
                    Err(ProbeError::Timeout)
                } else {
                    match SeedReader::start(device, self.interrupting) {
                        Ok(reader) => {
                            self.phase = SeedPhase::Read(reader);
                            return Poll::Pending;
                        }
                        Err(error) => Err(error),
                    }
                }
            }
            SeedPhase::Read(reader) => match reader.poll(device, expired) {
                Ok(None) => return Poll::Pending,
                Ok(Some(seeds)) => Ok(seeds),
                // The boot and restart paths both allow a transport-only seed.
                Err(error) => reader
                    .transport
                    .map(|transport| NetSeeds {
                        transport,
                        crypto: None,
                    })
                    .ok_or(error),
            },
            SeedPhase::ResetAfterRead(result) => {
                if !device.reset_acknowledged() {
                    return reset_pending;
                }
                // SAFETY: The acknowledged reset returned ownership of the DMA storage.
                unsafe { (&raw mut ENTROPY).write_volatile(QueueMemory::empty()) };
                return Poll::Ready(result.take().expect("seed read awaiting reset"));
            }
        };
        device.request_reset();
        self.phase = SeedPhase::ResetAfterRead(Some(result));
        Poll::Pending
    }
}

struct SeedReader {
    queue: Queue<CRYPTO_SEED_BYTES>,
    transport: Option<u64>,
    bytes: [u8; CRYPTO_SEED_BYTES],
    filled: usize,
}

impl SeedReader {
    fn start(device: &Device, interrupting: bool) -> Result<Self, ProbeError> {
        if device.negotiate(0).is_none() {
            return Err(ProbeError::Device);
        }
        // SAFETY: The device acknowledged reset before this read was started.
        let mut queue = unsafe { Queue::new(&raw mut ENTROPY, REQUEST_QUEUE) };
        let configured = if interrupting {
            queue.configure_interrupting(device)
        } else {
            queue.configure(device)
        };
        if !configured || !device.start() {
            return Err(ProbeError::Device);
        }
        let mut reader = Self {
            queue,
            transport: None,
            bytes: [0; CRYPTO_SEED_BYTES],
            filled: 0,
        };
        // Publish after DRIVER_OK so starting and notifying cannot both request the same bytes.
        reader.request(device, TRANSPORT_SEED_BYTES)?;
        Ok(reader)
    }

    fn request(&mut self, device: &Device, length: usize) -> Result<(), ProbeError> {
        self.queue.offer_receive_bytes(length)?;
        self.queue.notify(device);
        Ok(())
    }

    fn poll(&mut self, device: &Device, expired: bool) -> Result<Option<NetSeeds>, ProbeError> {
        if expired {
            return Err(ProbeError::Timeout);
        }
        if !device.operational() {
            return Err(ProbeError::Device);
        }
        let mut bytes = [0; CRYPTO_SEED_BYTES];
        let Some(length) = self.queue.receive(&mut bytes)? else {
            return Ok(None);
        };
        let end = self.filled + length;
        self.bytes[self.filled..end].copy_from_slice(&bytes[..length]);
        self.filled = end;
        let target = if self.transport.is_some() {
            CRYPTO_SEED_BYTES
        } else {
            TRANSPORT_SEED_BYTES
        };
        if end < target {
            self.request(device, target - end)?;
            return Ok(None);
        }
        if let Some(transport) = self.transport {
            return Ok(Some(NetSeeds {
                transport,
                crypto: Some(self.bytes),
            }));
        }
        let transport = u64::from_le_bytes(*self.bytes.first_chunk().unwrap());
        if cfg!(any(feature = "http-probe", feature = "tls-probe")) {
            self.transport = Some(transport);
            self.filled = 0;
            self.request(device, CRYPTO_SEED_BYTES)?;
            Ok(None)
        } else {
            Ok(Some(NetSeeds {
                transport,
                crypto: None,
            }))
        }
    }
}
