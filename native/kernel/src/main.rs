#![no_std]
#![no_main]

mod arch;
mod boot_files;
mod boot_storage;
mod console;
mod drivers;
mod fs;
mod host_bridge;
mod image_limits;
mod ipc;
mod memory;
mod network;
mod programs;
#[cfg(target_arch = "riscv64")]
mod rv64_boot;
mod scheduler;
mod syscall;

pub(crate) const BOOT_BANNER: &str = concat!(
    "Clavenar kernel booted (v",
    env!("CARGO_PKG_VERSION"),
    ")\r\n"
);
