pub(crate) mod block;
pub(crate) mod console;
pub(crate) mod control;
mod mmio;
#[cfg(target_arch = "riscv64")]
use mmio::Device;
#[cfg(target_arch = "riscv64")]
pub(crate) use mmio::{MAX_MMIO_WINDOWS, configure_mmio};
#[cfg(target_arch = "x86_64")]
pub(crate) use mmio::{MICROVM_MMIO_PAGE, configure_microvm, microvm_slots};
#[cfg(target_arch = "x86_64")]
mod pci;
#[cfg(target_arch = "x86_64")]
use pci::Device;
pub(crate) mod net;
mod queue;
pub(crate) mod rng;
