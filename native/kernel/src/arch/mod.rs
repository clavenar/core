#[cfg(target_arch = "x86_64")]
pub(crate) mod amd64;
#[cfg(target_arch = "riscv64")]
pub(crate) mod riscv64;
#[cfg(target_arch = "riscv64")]
pub(crate) use riscv64::order_device_accesses;
#[cfg(target_arch = "riscv64")]
pub(crate) use riscv64::timer::monotonic_nanos;

#[cfg(target_arch = "riscv64")]
pub(crate) use crate::memory::sv39::activate_root;
#[cfg(target_arch = "x86_64")]
pub(crate) use amd64::paging::{activate_root, smap_enabled};

#[cfg(target_arch = "x86_64")]
pub(crate) use amd64::{fpu, timer::monotonic_nanos, trap::TrapFrame};
#[cfg(target_arch = "riscv64")]
pub(crate) use riscv64::{fpu, trap::TrapFrame};

#[cfg(target_arch = "x86_64")]
pub(crate) fn order_device_accesses() {
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
}
