use core::arch::asm;
use core::ptr::{without_provenance, without_provenance_mut};

// The single-hart QEMU virt PLIC assigns context 1 to hart 0 supervisor mode.
const BASE: usize = 0x0c00_0000;
const ENABLE_PAGE: usize = BASE + 0x2000;
const CONTEXT_PAGE: usize = BASE + 0x20_1000;
const ENABLE: usize = ENABLE_PAGE + 0x80;
const THRESHOLD: usize = CONTEXT_PAGE;
const CLAIM_COMPLETE: usize = CONTEXT_PAGE + 4;

pub(crate) const UART_SOURCE: u32 = 10;
pub(crate) const MMIO_PAGES: [usize; 3] = [BASE, ENABLE_PAGE, CONTEXT_PAGE];

pub(crate) fn configure_uart() {
    write(THRESHOLD, 0);
    write(ENABLE, 0);
    enable(UART_SOURCE);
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
    // SAFETY: Order the device's interrupt acknowledgement before completing at the PLIC.
    unsafe { asm!("fence iorw, iorw", options(nostack)) };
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
