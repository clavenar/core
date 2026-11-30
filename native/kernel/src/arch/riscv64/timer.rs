use core::arch::asm;
use core::sync::atomic::{AtomicBool, Ordering};

pub(crate) const INTERRUPT_CAUSE: usize = (1 << (usize::BITS - 1)) | 5;

const SBI_TIME: usize = 0x5449_4d45;
const SBI_SET_TIMER: usize = 0;
const SIE_STIE: usize = 1 << 5;
const QUANTUM_TICKS: u64 = 25_000;
// A positive CPU slice needs enough lead for the SBI call and return to user mode.
const MIN_CPU_SLICE_TICKS: u64 = 64;
// QEMU virt advertises a 10 MHz timebase in /cpus/timebase-frequency.
pub(super) const NANOS_PER_TICK: u64 = 100;
static ARMED: AtomicBool = AtomicBool::new(false);

fn time_ticks() -> u64 {
    let now: u64;
    // SAFETY: OpenSBI exposes the time counter to the supervisor on QEMU virt.
    unsafe { asm!("rdtime {now}", now = out(reg) now, options(nomem, nostack)) };
    now
}

pub(crate) fn monotonic_nanos() -> u64 {
    time_ticks().saturating_mul(NANOS_PER_TICK)
}

/// Arms the timer for the next quantum, CPU allowance or earlier service deadline.
pub(crate) fn arm(service_deadline_ns: Option<u64>, cpu_remaining_ns: Option<u64>) -> bool {
    let slice_ticks = match cpu_remaining_ns {
        None => QUANTUM_TICKS,
        Some(0) => 0,
        Some(remaining) => remaining
            .div_ceil(NANOS_PER_TICK)
            .clamp(MIN_CPU_SLICE_TICKS, QUANTUM_TICKS),
    };
    let slice_end = time_ticks().saturating_add(slice_ticks);
    let next = service_deadline_ns.map_or(slice_end, |deadline| {
        slice_end.min(deadline.div_ceil(NANOS_PER_TICK))
    });
    if !set_deadline(next) {
        return false;
    }

    ARMED.store(true, Ordering::Relaxed);
    // SAFETY: The user trap frame is installed and global supervisor
    // interrupts stay disabled until execution returns to user mode.
    unsafe { asm!("csrs sie, {mask}", mask = in(reg) SIE_STIE, options(nostack)) };
    true
}

pub(crate) fn cancel() {
    if !ARMED.load(Ordering::Relaxed) {
        return;
    }
    // SAFETY: Only the supervisor timer source is masked.
    unsafe { asm!("csrc sie, {mask}", mask = in(reg) SIE_STIE, options(nostack)) };
    // The interrupt stays masked even if firmware cannot clear the deadline.
    let _ = set_deadline(u64::MAX);
    ARMED.store(false, Ordering::Relaxed);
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
