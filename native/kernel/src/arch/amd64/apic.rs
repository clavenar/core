//! Local xAPIC on the single-CPU QEMU PC.
use super::{boot::BootInfo, pci::Devices};
use clavenar_kernel_portable::frame::FRAME_SIZE;
use core::arch::{asm, x86_64::__cpuid};
use core::sync::atomic::{AtomicUsize, Ordering};

pub(super) const TIMER_VECTOR: usize = 48;
const EOI: usize = 0xb0;
const TIMER_LVT: usize = 0x320;
const INITIAL_COUNT: usize = 0x380;
const CURRENT_COUNT: usize = 0x390;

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
        || map.mmio.pages().any(|page| page == base)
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

#[derive(Clone, Copy)]
pub(super) struct LocalApic(usize);

impl LocalApic {
    pub(super) fn mapped() -> Option<Self> {
        page().map(Self)
    }

    pub(super) fn get() -> Option<Self> {
        let apic = Self::mapped()?;
        (0x10..=0xfe).contains(&apic.version()).then_some(apic)
    }

    fn read(self, register: usize) -> u32 {
        // The aligned register page is uncached and supervisor-only in every root.
        unsafe { ((self.0 + register) as *const u32).read_volatile() }
    }

    fn write(self, register: usize, value: u32) {
        unsafe { ((self.0 + register) as *mut u32).write_volatile(value) };
    }

    pub(super) fn version(self) -> u8 {
        self.read(0x30) as u8
    }

    pub(super) fn start_measurement(self) {
        // Keep the 8259 in virtual-wire mode while the local timer is masked.
        self.write(0xf0, (self.read(0xf0) & !0xff) | 0x1ff);
        self.write(0x350, 7 << 8); // LINT0 forwards external PIC interrupts.
        self.write(TIMER_LVT, 1 << 16);
        self.write(0x3e0, 3); // Divide the APIC bus clock by 16.
        self.write(INITIAL_COUNT, u32::MAX);
    }

    pub(super) fn enable_timer(self) {
        self.write(TIMER_LVT, TIMER_VECTOR as u32);
    }

    pub(super) fn count_down(self, count: u32) {
        self.write(INITIAL_COUNT, count);
    }

    pub(super) fn acknowledge(self) {
        self.write(EOI, 0);
    }

    pub(super) fn finish_measurement(self) -> u32 {
        let elapsed = u32::MAX - self.read(CURRENT_COUNT);
        self.write(INITIAL_COUNT, 0);
        elapsed
    }
}
