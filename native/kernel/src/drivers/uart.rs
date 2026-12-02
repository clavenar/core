use core::ptr::{without_provenance, without_provenance_mut};
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use crate::{
    drivers::plic,
    memory::{frame::FRAME_SIZE, sv39},
};

const QEMU_BASE: usize = 0x1000_0000;
static BASE: AtomicUsize = AtomicUsize::new(QEMU_BASE);
static SHIFT: AtomicU32 = AtomicU32::new(0);
static INTERRUPT: AtomicU32 = AtomicU32::new(10);
const INTERRUPT_ENABLE: usize = 1;
const LINE_STATUS: usize = 5;
const RX_INTERRUPT: u8 = 1 << 0;
const RX_READY: u8 = 1 << 0;
const TX_READY: u8 = 1 << 5;

/// # Safety
/// The boot hart must supply an initialized UART from the platform firmware.
/// Configure it before console access and before enabling interrupts.
pub(crate) unsafe fn configure(base: u64, bytes: u64, shift: u32, interrupt: u32) -> Option<()> {
    if shift > 3 || !plic::supports_source(interrupt) {
        return None;
    }
    let base = usize::try_from(base).ok()?;
    let page = base & !(FRAME_SIZE - 1);
    let last = LINE_STATUS << shift;
    if last as u64 >= bytes
        || base.checked_add(last)? & !(FRAME_SIZE - 1) != page
        || !sv39::supports_mmio_page(page)
    {
        return None;
    }
    BASE.store(base, Ordering::Relaxed);
    SHIFT.store(shift, Ordering::Relaxed);
    INTERRUPT.store(interrupt, Ordering::Relaxed);
    Some(())
}

pub(crate) fn mmio_page() -> usize {
    BASE.load(Ordering::Relaxed) & !(FRAME_SIZE - 1)
}

pub(crate) fn interrupt_source() -> u32 {
    INTERRUPT.load(Ordering::Relaxed)
}

fn register(index: usize) -> usize {
    BASE.load(Ordering::Relaxed) + (index << SHIFT.load(Ordering::Relaxed))
}

pub(crate) fn write(bytes: &[u8]) {
    for &byte in bytes {
        write_byte(byte);
    }
}

pub(crate) fn write_byte(byte: u8) {
    let line_status = without_provenance::<u8>(register(LINE_STATUS));
    let transmit = without_provenance_mut::<u8>(register(0));

    // SAFETY: The platform maps these byte-wide UART registers. OpenSBI has
    // configured the UART for console output before handing off to us.
    unsafe {
        while line_status.read_volatile() & TX_READY == 0 {
            core::hint::spin_loop();
        }
        transmit.write_volatile(byte);
    }
}

pub(crate) fn read_byte() -> Option<u8> {
    if !input_ready() {
        return None;
    }
    let receive = without_provenance::<u8>(register(0));

    // SAFETY: The selected UART has a byte ready in its receive register.
    Some(unsafe { receive.read_volatile() })
}

pub(crate) fn set_receive_interrupt(enabled: bool) {
    let interrupt_enable = without_provenance_mut::<u8>(register(INTERRUPT_ENABLE));
    // SAFETY: The UART is mapped in supervisor mode and its divisor latch is closed.
    // Only received data uses interrupts. Output still polls the line status.
    unsafe { interrupt_enable.write_volatile(if enabled { RX_INTERRUPT } else { 0 }) };
}

fn input_ready() -> bool {
    let line_status = without_provenance::<u8>(register(LINE_STATUS));
    // SAFETY: The selected UART exposes a byte-wide status register.
    unsafe { line_status.read_volatile() & RX_READY != 0 }
}

#[cfg(feature = "qemu-uart-input-test")]
pub(crate) fn wait_for_test_input() {
    while !input_ready() {
        core::hint::spin_loop();
    }
}
