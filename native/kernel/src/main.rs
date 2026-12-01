#![no_std]
#![no_main]

mod arch;
#[cfg(target_arch = "riscv64")]
mod console;
#[cfg(target_arch = "riscv64")]
mod drivers;
#[cfg(target_arch = "riscv64")]
mod fs;
#[cfg(target_arch = "riscv64")]
mod host_bridge;
#[cfg(target_arch = "riscv64")]
mod image_limits;
#[cfg(target_arch = "riscv64")]
mod ipc;
#[cfg(target_arch = "riscv64")]
mod memory;
#[cfg(target_arch = "riscv64")]
mod programs;
#[cfg(target_arch = "riscv64")]
mod rv64_boot;
#[cfg(target_arch = "riscv64")]
mod scheduler;
#[cfg(target_arch = "riscv64")]
mod syscall;

pub(crate) const BOOT_BANNER: &str = concat!(
    "Clavenar kernel booted (v",
    env!("CARGO_PKG_VERSION"),
    ")\r\n"
);
