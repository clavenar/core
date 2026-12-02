use core::ptr::{without_provenance, without_provenance_mut};
use core::sync::atomic::{AtomicU32, Ordering};

use crate::{arch::order_device_accesses, drivers::uart};

// The single-hart QEMU virt PLIC assigns context 1 to hart 0 supervisor mode.
pub(crate) const BASE: usize = 0x0c00_0000;
const ENABLE_PAGE: usize = BASE + 0x2000;
const CONTEXT_PAGE: usize = BASE + 0x20_1000;
const ENABLE: usize = ENABLE_PAGE + 0x80;
const THRESHOLD: usize = CONTEXT_PAGE;
const CLAIM_COMPLETE: usize = CONTEXT_PAGE + 4;

pub(crate) const REGISTER_BYTES: usize = CLAIM_COMPLETE - BASE + size_of::<u32>();
pub(crate) const MMIO_PAGES: [usize; 3] = [BASE, ENABLE_PAGE, CONTEXT_PAGE];
static HANDLE: AtomicU32 = AtomicU32::new(0);
static SOURCES: AtomicU32 = AtomicU32::new(31);

pub(crate) fn configure(handle: u32, sources: u32) {
    HANDLE.store(handle, Ordering::Relaxed);
    SOURCES.store(sources, Ordering::Relaxed);
}

pub(crate) fn firmware_handle() -> Option<u32> {
    let handle = HANDLE.load(Ordering::Relaxed);
    (handle != 0).then_some(handle)
}

pub(crate) fn supports_source(source: u32) -> bool {
    source != 0 && source <= SOURCES.load(Ordering::Relaxed)
}

pub(crate) fn configure_uart() {
    write(THRESHOLD, 0);
    for bank in 0..=SOURCES.load(Ordering::Relaxed) / 32 {
        write(ENABLE + size_of::<u32>() * bank as usize, 0);
    }
    enable(uart::interrupt_source());
}

pub(crate) fn enable(source: u32) {
    if let Some((register, mask)) = enable_bit(source) {
        write(BASE + size_of::<u32>() * source as usize, 1);
        write(register, read(register) | mask);
    }
}

pub(crate) fn disable(source: u32) {
    if let Some((register, mask)) = enable_bit(source) {
        write(register, read(register) & !mask);
    }
}

fn enable_bit(source: u32) -> Option<(usize, u32)> {
    supports_source(source).then(|| {
        (
            ENABLE + size_of::<u32>() * (source / 32) as usize,
            1 << (source % 32),
        )
    })
}

pub(crate) fn claim() -> u32 {
    read(CLAIM_COMPLETE)
}

pub(crate) fn complete(source: u32) {
    // The device must see its acknowledgement before the PLIC accepts completion.
    order_device_accesses();
    write(CLAIM_COMPLETE, source);
}

fn read(register: usize) -> u32 {
    // SAFETY: These registers are aligned and mapped in every supervisor address space.
    unsafe { without_provenance::<u32>(register).read_volatile() }
}

fn write(register: usize, value: u32) {
    // SAFETY: These registers are aligned, mapped and owned by the boot hart.
    unsafe { without_provenance_mut::<u32>(register).write_volatile(value) };
}
