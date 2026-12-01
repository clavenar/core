//! Local xAPIC on the single-CPU QEMU PC.
use super::{pci::Devices, pvh::BootInfo};
use clavenar_kernel_portable::frame::FRAME_SIZE;
use core::arch::{asm, x86_64::__cpuid};
use core::sync::atomic::{AtomicUsize, Ordering};

static BASE: AtomicUsize = AtomicUsize::new(0);

/// Reserve the CPU's MMIO page before constructing any task address space.
pub(super) fn discover(map: &BootInfo, devices: &Devices) {
    if __cpuid(1).edx & (1 << 9) == 0 {
        return;
    }
    let (low, high): (u32, u32);
    // SAFETY: An integrated APIC advertises the IA32_APIC_BASE MSR.
    unsafe {
        asm!("rdmsr", in("ecx") 0x1bu32, out("eax") low, out("edx") high,
             options(nostack, preserves_flags));
    }
    let base = (low as usize) & !(FRAME_SIZE - 1);
    // The reference PC places its xAPIC in the 32-bit device aperture.
    if high != 0
        || low & 0xc00 != 0x800
        || base < 0xc000_0000
        || map.overlaps_ram(base, base + FRAME_SIZE)
        || devices.iter().any(|dev| {
            dev.transport
                .windows()
                .any(|window| window.pages().any(|page| page == base))
        })
    {
        return;
    }
    BASE.store(base, Ordering::Relaxed);
}

pub(super) fn page() -> Option<usize> {
    let base = BASE.load(Ordering::Relaxed);
    (base != 0).then_some(base)
}

pub(super) fn version() -> Option<u8> {
    // All active roots map the register page as supervisor-only uncached MMIO.
    let version = unsafe { ((page()? + 0x30) as *const u32).read_volatile() } as u8;
    (0x10..=0xfe).contains(&version).then_some(version)
}
