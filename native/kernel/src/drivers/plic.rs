use core::ptr::{without_provenance, without_provenance_mut};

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

pub(crate) fn configure_uart() {
    write(THRESHOLD, 0);
    write(ENABLE, 0);
    enable(uart::interrupt_source());
}

pub(crate) fn enable(source: u32) {
    write(BASE + 4 * source as usize, 1);
    write(ENABLE, read(ENABLE) | (1 << source));
}

pub(crate) fn disable(source: u32) {
    write(ENABLE, read(ENABLE) & !(1 << source));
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
