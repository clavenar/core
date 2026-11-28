use clv_abi::net::CRYPTO_SEED_BYTES;

use super::mmio::Device;
use super::queue::{Queue, QueueError, QueueMemory};
use crate::arch::monotonic_nanos;
use crate::drivers::uart;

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
}

impl Rng {
    /// # Safety
    /// Discover once on the QEMU virt boot hart with the transport windows
    /// accessible. Keep the selected window and DMA storage identity-mapped.
    pub(crate) unsafe fn discover() -> Option<Self> {
        // SAFETY: The caller supplies the virt transport mappings.
        let device = unsafe { Device::discover(ENTROPY_DEVICE) }?;
        Some(Self { device })
    }

    pub(crate) fn base(&self) -> usize {
        self.device.base()
    }

    pub(crate) fn net_seeds(&mut self) -> Option<NetSeeds> {
        let want_crypto = cfg!(any(feature = "http-probe", feature = "tls-probe"));
        match self.sample(want_crypto) {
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
        }
    }

    fn sample(&mut self, want_crypto: bool) -> Result<NetSeeds, ProbeError> {
        let deadline = monotonic_nanos().saturating_add(PROBE_TIMEOUT_NS);
        if !self.device.reset(deadline) {
            return Err(ProbeError::ResetTimeout);
        }
        // SAFETY: The acknowledged reset returned ownership of the queue storage.
        let mut queue = unsafe { Queue::new(&raw mut ENTROPY, REQUEST_QUEUE) };
        let seeds = read_seeds(&self.device, &mut queue, want_crypto, deadline);
        if !self.device.reset(deadline) {
            return Err(ProbeError::ResetTimeout);
        }
        // SAFETY: The acknowledged reset returned exclusive ownership of the storage.
        unsafe { (&raw mut ENTROPY).write_volatile(QueueMemory::empty()) };
        seeds
    }
}

fn read_seeds(
    device: &Device,
    queue: &mut Queue<CRYPTO_SEED_BYTES>,
    want_crypto: bool,
    deadline: u64,
) -> Result<NetSeeds, ProbeError> {
    if device.negotiate(0).is_none() || !queue.configure(device) || !device.start() {
        return Err(ProbeError::Device);
    }
    // Publish the first request after DRIVER_OK so starting the device and
    // notifying it cannot both request entropy for the same descriptor.
    let transport = u64::from_le_bytes(read_sample::<TRANSPORT_SEED_BYTES>(
        device, queue, deadline,
    )?);
    let crypto = if want_crypto {
        read_sample(device, queue, deadline).ok()
    } else {
        None
    };
    Ok(NetSeeds { transport, crypto })
}

fn read_sample<const N: usize>(
    device: &Device,
    queue: &mut Queue<CRYPTO_SEED_BYTES>,
    deadline: u64,
) -> Result<[u8; N], ProbeError> {
    if monotonic_nanos() >= deadline {
        return Err(ProbeError::Timeout);
    }
    queue.offer_receive_bytes(N)?;
    queue.notify(device);

    let mut seed = [0; N];
    let mut bytes = [0; CRYPTO_SEED_BYTES];
    let mut filled = 0;
    while monotonic_nanos() < deadline {
        if !device.operational() {
            return Err(ProbeError::Device);
        }
        if let Some(length) = queue.receive(&mut bytes)? {
            let end = filled + length;
            seed[filled..end].copy_from_slice(&bytes[..length]);
            filled = end;
            if filled == N {
                return Ok(seed);
            }
            queue.offer_receive_bytes(N - filled)?;
            queue.notify(device);
        }
        core::hint::spin_loop();
    }
    Err(ProbeError::Timeout)
}
