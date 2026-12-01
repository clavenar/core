#[cfg(target_arch = "x86_64")]
mod amd64;
#[cfg(target_arch = "riscv64")]
pub(crate) mod riscv64;
#[cfg(target_arch = "riscv64")]
pub(crate) use riscv64::order_device_accesses;
#[cfg(target_arch = "riscv64")]
pub(crate) use riscv64::timer::monotonic_nanos;
