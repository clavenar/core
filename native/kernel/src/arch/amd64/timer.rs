use super::io::write_u8;
use core::sync::atomic::{AtomicU64, Ordering};

const PIT_DIVISOR: u16 = 11932;

pub(super) fn initialize() {
    super::pic::initialize();
    // PIT channel zero, periodic rate generator, low then high counter byte.
    write_u8(0x43, 0x34);
    for byte in PIT_DIVISOR.to_le_bytes() {
        write_u8(0x40, byte);
    }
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

pub(super) fn calibrate() -> Option<(u64, u64)> {
    use super::io::read_u8;
    // PIT channel two provides a known interval without depending on an IRQ.
    let speaker = read_u8(0x61);
    write_u8(0x61, speaker & !3);
    write_u8(0x43, 0xb0);
    for byte in PIT_DIVISOR.to_le_bytes() {
        write_u8(0x42, byte);
    }
    let apic = super::apic::LocalApic::get();
    if let Some(apic) = apic {
        apic.start_measurement();
    }
    let start = ticks();
    write_u8(0x61, (speaker & !2) | 1);
    let elapsed = (0..10_000_000)
        .find_map(|_| (read_u8(0x61) & 0x20 != 0).then(|| ticks().saturating_sub(start)));
    let local_count = apic.map_or(0, |apic| apic.finish_measurement());
    write_u8(0x61, speaker);
    let hz =
        u64::try_from(u128::from(elapsed?) * u128::from(PIT_HZ) / u128::from(PIT_DIVISOR)).ok()?;
    if hz == 0 {
        return None;
    }
    TSC_HZ.store(hz, Ordering::Relaxed);
    ORIGIN.store(start, Ordering::Relaxed);
    let local_hz = u64::from(local_count) * PIT_HZ / u64::from(PIT_DIVISOR);
    Some((hz, local_hz))
}

pub(crate) fn ticks_to_nanos(ticks: u64) -> u64 {
    let hz = TSC_HZ.load(Ordering::Relaxed);
    u64::try_from(u128::from(ticks) * 1_000_000_000 / u128::from(hz)).unwrap_or(u64::MAX)
}

pub(crate) fn monotonic_nanos() -> u64 {
    ticks_to_nanos(ticks().saturating_sub(ORIGIN.load(Ordering::Relaxed)))
}
