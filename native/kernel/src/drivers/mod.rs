pub(crate) mod ethernet;
#[cfg(target_arch = "riscv64")]
pub(crate) mod gem;
#[cfg(target_arch = "riscv64")]
pub(crate) mod plic;
#[cfg(target_arch = "riscv64")]
pub(crate) mod rtc;
#[cfg(target_arch = "riscv64")]
pub(crate) mod spi_sd;
#[cfg(target_arch = "riscv64")]
pub(crate) mod uart;
#[cfg(target_arch = "x86_64")]
pub(crate) use crate::arch::amd64::serial as uart;
pub(crate) mod virtio;
