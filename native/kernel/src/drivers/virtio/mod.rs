pub(crate) mod block;
pub(crate) mod console;
pub(crate) mod control;
#[cfg(target_arch = "riscv64")]
mod mmio;
#[cfg(target_arch = "riscv64")]
use mmio::Device;
#[cfg(target_arch = "x86_64")]
mod pci;
#[cfg(target_arch = "x86_64")]
use pci::Device;
pub(crate) mod net;
mod queue;
pub(crate) mod rng;
