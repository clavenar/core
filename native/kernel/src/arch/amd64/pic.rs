//! Cascaded 8259 interrupt controllers on the QEMU PC.
use super::io::{read_u8, write_u8};
use core::sync::atomic::{AtomicU16, Ordering};

static PENDING: AtomicU16 = AtomicU16::new(0);

pub(super) fn initialize() {
    for (port, byte) in [
        (0x20, 0x11),
        (0xa0, 0x11),
        (0x21, 32),
        (0xa1, 40),
        (0x21, 4),
        (0xa1, 2),
        (0x21, 1),
        (0xa1, 1),
    ] {
        write_u8(port, byte);
    }
    write_u8(0xa1, 0xff);
    write_u8(0x21, 0xef); // COM1; the kernel selects its timer after calibration.
}

pub(super) fn set_pit_enabled(enabled: bool) {
    let mask = read_u8(0x21);
    let next = if enabled { mask & !1 } else { mask | 1 };
    if next != mask {
        write_u8(0x21, next);
    }
}

pub(crate) fn pci_line(line: u8, pin: u8) -> Option<u8> {
    // IRQs with fixed edge-triggered PC assignments cannot carry PCI INTx.
    ((1..=4).contains(&pin) && matches!(line, 5 | 7 | 9..=12 | 15)).then_some(line)
}

pub(crate) fn enable(line: u8) {
    let bit = 1 << (line % 8);
    let elcr = 0x4d0 + u16::from(line / 8);
    write_u8(elcr, read_u8(elcr) | bit);
    let mask = if line < 8 { 0x21 } else { 0xa1 };
    write_u8(mask, read_u8(mask) & !bit);
    if line >= 8 {
        write_u8(0x21, read_u8(0x21) & !(1 << 2));
    }
}

pub(super) fn acknowledge(line: u8) {
    if matches!(line, 7 | 15) {
        let port = if line == 7 { 0x20 } else { 0xa0 };
        write_u8(port, 0x0b);
        if read_u8(port) & 0x80 == 0 {
            if line == 15 {
                write_u8(0x20, 0x20);
            }
            return;
        }
    }
    match line {
        0 => {}
        4 => super::serial::interrupt(),
        _ => {
            // Clear every function sharing this level before acknowledging the PIC.
            for dev in super::pci::endpoints().filter(|dev| dev.irq == Some(line)) {
                unsafe { (dev.transport.isr.base as *const u8).read_volatile() };
            }
            PENDING.fetch_or(1 << line, Ordering::Relaxed);
        }
    }
    if line >= 8 {
        write_u8(0xa0, 0x20);
    }
    write_u8(0x20, 0x20);
}

pub(super) fn take_pending() -> impl Iterator<Item = u32> {
    let lines = PENDING.swap(0, Ordering::Relaxed);
    (0..16).filter(move |line| lines & (1 << line) != 0)
}
