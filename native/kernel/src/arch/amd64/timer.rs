use super::io::write_u8;
use core::sync::atomic::{AtomicU64, Ordering};

static TICKS: AtomicU64 = AtomicU64::new(0);
const PIT_DIVISOR: u16 = 11932;

pub(super) fn initialize() {
    // Remap the cascaded 8259 PICs to vectors 32..47 in 8086 mode.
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
    write_u8(0x21, 0xee); // IRQ0 (PIT) and IRQ4 (COM1) are installed.
    // PIT channel zero, periodic rate generator, low then high counter byte.
    write_u8(0x43, 0x34);
    for byte in PIT_DIVISOR.to_le_bytes() {
        write_u8(0x40, byte);
    }
}

pub(super) fn interrupt() {
    TICKS.fetch_add(1, Ordering::Relaxed);
    write_u8(0x20, 0x20);
}

pub(super) fn fired() -> bool {
    TICKS.load(Ordering::Relaxed) != 0
}
