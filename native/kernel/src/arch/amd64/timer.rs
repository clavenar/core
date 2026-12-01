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

const PIT_HZ: u64 = 1_193_182;
static TSC_HZ: AtomicU64 = AtomicU64::new(0);
static ORIGIN: AtomicU64 = AtomicU64::new(0);

pub(super) fn ticks() -> u64 {
    let (low, high): (u32, u32);
    // LFENCE orders the reading against earlier guest instructions.
    unsafe {
        core::arch::asm!("lfence", "rdtsc", out("eax") low, out("edx") high, options(nostack, preserves_flags))
    }
    (u64::from(high) << 32) | u64::from(low)
}

pub(super) fn calibrate() -> Option<u64> {
    use super::io::read_u8;
    // PIT channel two provides a known interval without depending on an IRQ.
    let speaker = read_u8(0x61);
    write_u8(0x61, speaker & !3);
    write_u8(0x43, 0xb0);
    for byte in PIT_DIVISOR.to_le_bytes() {
        write_u8(0x42, byte);
    }
    let start = ticks();
    write_u8(0x61, (speaker & !2) | 1);
    let elapsed = (0..10_000_000)
        .find_map(|_| (read_u8(0x61) & 0x20 != 0).then(|| ticks().saturating_sub(start)));
    write_u8(0x61, speaker);
    let hz =
        u64::try_from(u128::from(elapsed?) * u128::from(PIT_HZ) / u128::from(PIT_DIVISOR)).ok()?;
    if hz == 0 {
        return None;
    }
    TSC_HZ.store(hz, Ordering::Relaxed);
    ORIGIN.store(start, Ordering::Relaxed);
    Some(hz)
}

pub(crate) fn ticks_to_nanos(ticks: u64) -> u64 {
    let hz = TSC_HZ.load(Ordering::Relaxed);
    u64::try_from(u128::from(ticks) * 1_000_000_000 / u128::from(hz)).unwrap_or(u64::MAX)
}

pub(crate) fn monotonic_nanos() -> u64 {
    ticks_to_nanos(ticks().saturating_sub(ORIGIN.load(Ordering::Relaxed)))
}
