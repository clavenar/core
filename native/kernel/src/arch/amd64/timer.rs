use super::io::write_u8;
use crate::scheduler::deadline::{QUANTUM_NS, cpu_slice};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const PIT_DIVISOR: u16 = 11932;

pub(super) fn initialize() {
    super::pic::initialize();
}

static ELAPSED: AtomicBool = AtomicBool::new(false);
static ARMED_NS: AtomicU64 = AtomicU64::new(u64::MAX);
static LOCAL_HZ: AtomicU64 = AtomicU64::new(0);

/// Round up so an interval never expires early because of the hardware divisor.
fn counter(interval_ns: u64, hz: u64, max: u32) -> u32 {
    (u128::from(interval_ns) * u128::from(hz))
        .div_ceil(1_000_000_000)
        .clamp(1, u128::from(max)) as u32
}

fn arm_after(interval_ns: u64) {
    let local_hz = LOCAL_HZ.load(Ordering::Relaxed);
    if local_hz != 0 {
        super::apic::LocalApic::mapped()
            .unwrap()
            .count_down(counter(interval_ns, local_hz, u32::MAX));
    } else {
        write_u8(0x43, 0x30); // PIT channel zero, mode zero, one interrupt on terminal count.
        for byte in (counter(interval_ns, PIT_HZ, u16::MAX.into()) as u16).to_le_bytes() {
            write_u8(0x40, byte);
        }
        super::pic::set_pit_enabled(true);
    }
}

pub(super) fn interrupt() {
    ELAPSED.store(true, Ordering::Relaxed);
}

pub(super) fn take_interrupt() -> bool {
    ELAPSED.swap(false, Ordering::Relaxed)
}

pub(super) fn arm_idle(deadline: Option<u64>, poll_devices: bool) {
    let now = monotonic_nanos();
    let interval = deadline.map(|deadline| deadline.saturating_sub(now));
    match (poll_devices, interval) {
        (true, ns) => arm_after(ns.unwrap_or(QUANTUM_NS).min(QUANTUM_NS)),
        (false, Some(ns)) => arm_after(ns),
        (false, None) if LOCAL_HZ.load(Ordering::Relaxed) != 0 => {
            super::apic::LocalApic::mapped().unwrap().count_down(0);
        }
        (false, None) => super::pic::set_pit_enabled(false),
    }
}

pub(super) fn arm_running(deadline: Option<u64>, remaining: Option<u64>) {
    let now = monotonic_nanos();
    let slice = now.saturating_add(cpu_slice(remaining));
    arm_at(now, deadline.map_or(slice, |deadline| deadline.min(slice)));
}

pub(super) fn arm_earlier(deadline: u64) {
    // A syscall from an already running task must not extend its current slice.
    if deadline < ARMED_NS.load(Ordering::Relaxed) {
        arm_at(monotonic_nanos(), deadline);
    }
}

fn arm_at(now: u64, deadline: u64) {
    arm_after(deadline.saturating_sub(now));
    ARMED_NS.store(deadline, Ordering::Relaxed);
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
    // Channel zero runs with IRQ0 masked and works without the speaker port.
    const MODE_ZERO: u8 = 0x30;
    const CHANNEL_ZERO_STATUS: u8 = 0xe2;
    write_u8(0x43, MODE_ZERO);
    let [low, high] = PIT_DIVISOR.to_le_bytes();
    write_u8(0x40, low);
    let apic = super::apic::LocalApic::get();
    if let Some(apic) = apic {
        apic.start_measurement();
    }
    let start = ticks();
    write_u8(0x40, high);
    let mut elapsed = None;
    for _ in 0..10_000_000 {
        write_u8(0x43, CHANNEL_ZERO_STATUS);
        let status = read_u8(0x40);
        if status & 0x3f != MODE_ZERO {
            break;
        }
        // Wait for OUT high after the counter accepts the divisor.
        if status & 0xc0 == 0x80 {
            elapsed = Some(ticks().saturating_sub(start));
            break;
        }
    }
    let local_count = apic.map_or(0, |apic| apic.finish_measurement());
    let hz =
        u64::try_from(u128::from(elapsed?) * u128::from(PIT_HZ) / u128::from(PIT_DIVISOR)).ok()?;
    if hz == 0 {
        return None;
    }
    TSC_HZ.store(hz, Ordering::Relaxed);
    ORIGIN.store(start, Ordering::Relaxed);
    let local_hz = u64::from(local_count) * PIT_HZ / u64::from(PIT_DIVISOR);
    if let Some(apic) = apic.filter(|_| local_hz != 0) {
        apic.enable_timer();
        LOCAL_HZ.store(local_hz, Ordering::Relaxed);
    }
    Some((hz, local_hz))
}

pub(crate) fn ticks_to_nanos(ticks: u64) -> u64 {
    let hz = TSC_HZ.load(Ordering::Relaxed);
    u64::try_from(u128::from(ticks) * 1_000_000_000 / u128::from(hz)).unwrap_or(u64::MAX)
}

pub(crate) fn monotonic_nanos() -> u64 {
    ticks_to_nanos(ticks().saturating_sub(ORIGIN.load(Ordering::Relaxed)))
}
