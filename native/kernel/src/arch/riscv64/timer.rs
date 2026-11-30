use core::arch::asm;
use core::num::NonZeroU32;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use super::interrupt;
use crate::drivers::uart;

const SBI_TIME: usize = 0x5449_4d45;
const SBI_SET_TIMER: usize = 0;
const NANOS_PER_SECOND: u64 = 1_000_000_000;
const QUANTUM_NS: u64 = 2_500_000;
// A positive CPU slice needs enough lead for the SBI call and return to user mode.
const MIN_CPU_SLICE_NS: u64 = 6_400;
const DEFAULT_TIMEBASE_HZ: u32 = 10_000_000;
static TIMEBASE_HZ: AtomicU32 = AtomicU32::new(DEFAULT_TIMEBASE_HZ);
static ARMED_DEADLINE: AtomicU64 = AtomicU64::new(u64::MAX);

pub(super) fn initialize(timebase: Option<NonZeroU32>) -> u32 {
    let hz = timebase.map_or(DEFAULT_TIMEBASE_HZ, NonZeroU32::get);
    TIMEBASE_HZ.store(hz, Ordering::Relaxed);
    hz
}

pub(super) fn ticks_to_nanos(ticks: u64) -> u64 {
    let hz = u64::from(TIMEBASE_HZ.load(Ordering::Relaxed));
    if NANOS_PER_SECOND.is_multiple_of(hz) {
        return ticks.saturating_mul(NANOS_PER_SECOND / hz);
    }
    let whole = (ticks / hz).saturating_mul(NANOS_PER_SECOND);
    whole.saturating_add(ticks % hz * NANOS_PER_SECOND / hz)
}

fn nanos_to_ticks(nanos: u64) -> u64 {
    let hz = u64::from(TIMEBASE_HZ.load(Ordering::Relaxed));
    if NANOS_PER_SECOND.is_multiple_of(hz) {
        return nanos.div_ceil(NANOS_PER_SECOND / hz);
    }
    let whole = (nanos / NANOS_PER_SECOND).saturating_mul(hz);
    whole.saturating_add((nanos % NANOS_PER_SECOND * hz).div_ceil(NANOS_PER_SECOND))
}

fn time_ticks() -> u64 {
    let now: u64;
    // SAFETY: OpenSBI exposes the time counter to the supervisor on QEMU virt.
    unsafe { asm!("rdtime {now}", now = out(reg) now, options(nomem, nostack)) };
    now
}

pub(crate) fn monotonic_nanos() -> u64 {
    ticks_to_nanos(time_ticks())
}

/// Arms the timer for the next quantum, CPU allowance or earlier absolute deadline.
pub(crate) fn arm(deadline_ns: Option<u64>, cpu_remaining_ns: Option<u64>) {
    let slice = match cpu_remaining_ns {
        None => QUANTUM_NS,
        Some(0) => 0,
        Some(remaining) => remaining.clamp(MIN_CPU_SLICE_NS, QUANTUM_NS),
    };
    let slice_end = time_ticks().saturating_add(nanos_to_ticks(slice));
    let next = deadline_ns.map_or(slice_end, |deadline| {
        slice_end.min(nanos_to_ticks(deadline))
    });
    arm_at(next);
}

/// Arms the timer for the next deadline or device poll while no task can run.
/// Returns whether the timer is armed.
pub(super) fn arm_idle(deadline_ns: Option<u64>, poll_devices: bool) -> bool {
    match (poll_devices, deadline_ns) {
        // Poll device progress at the usual scheduler cadence.
        (true, _) => arm(deadline_ns, None),
        (false, Some(deadline)) => arm_at(nanos_to_ticks(deadline)),
        (false, None) => {
            cancel();
            return false;
        }
    }
    true
}

/// Brings the timer forward when a deadline falls before the armed tick.
pub(crate) fn arm_earlier(deadline_ns: u64) {
    let next = nanos_to_ticks(deadline_ns);
    if next < ARMED_DEADLINE.load(Ordering::Relaxed) {
        arm_at(next);
    }
}

fn arm_at(deadline: u64) {
    if !set_deadline(deadline) {
        uart::write(b"SBI timer setup failed\r\n");
        super::idle();
    }

    ARMED_DEADLINE.store(deadline, Ordering::Relaxed);
    interrupt::enable(interrupt::TIMER);
}

pub(crate) fn cancel() {
    if ARMED_DEADLINE.load(Ordering::Relaxed) == u64::MAX {
        return;
    }
    // The next arm supplies a deadline and clears the pending interrupt before enabling STIE.
    // A distant SBI deadline can advance the QEMU instruction clock during WFI.
    interrupt::disable(interrupt::TIMER);
    ARMED_DEADLINE.store(u64::MAX, Ordering::Relaxed);
}

fn set_deadline(deadline: u64) -> bool {
    let error: isize;
    // SAFETY: The SBI TIME call takes an absolute deadline in a0 and returns
    // a result in a0 and a1. The remaining registers are preserved by SBI.
    unsafe {
        asm!(
            "ecall",
            inlateout("a0") deadline => error,
            lateout("a1") _,
            in("a6") SBI_SET_TIMER,
            in("a7") SBI_TIME,
            options(nostack),
        );
    }
    error == 0
}
