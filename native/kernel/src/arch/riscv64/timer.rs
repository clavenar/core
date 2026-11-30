use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::drivers::uart;

pub(crate) const INTERRUPT_CAUSE: usize = (1 << (usize::BITS - 1)) | 5;

const SBI_TIME: usize = 0x5449_4d45;
const SBI_SET_TIMER: usize = 0;
const TIMER_INTERRUPT_BIT: usize = 1 << 5;
const QUANTUM_TICKS: u64 = 25_000;
// A positive CPU slice needs enough lead for the SBI call and return to user mode.
const MIN_CPU_SLICE_TICKS: u64 = 64;
// QEMU virt advertises a 10 MHz timebase in /cpus/timebase-frequency.
pub(super) const NANOS_PER_TICK: u64 = 100;
static ARMED_DEADLINE: AtomicU64 = AtomicU64::new(u64::MAX);

fn time_ticks() -> u64 {
    let now: u64;
    // SAFETY: OpenSBI exposes the time counter to the supervisor on QEMU virt.
    unsafe { asm!("rdtime {now}", now = out(reg) now, options(nomem, nostack)) };
    now
}

pub(crate) fn monotonic_nanos() -> u64 {
    time_ticks().saturating_mul(NANOS_PER_TICK)
}

/// Arms the timer for the next quantum, CPU allowance or earlier absolute deadline.
pub(crate) fn arm(deadline_ns: Option<u64>, cpu_remaining_ns: Option<u64>) {
    let slice_ticks = match cpu_remaining_ns {
        None => QUANTUM_TICKS,
        Some(0) => 0,
        Some(remaining) => remaining
            .div_ceil(NANOS_PER_TICK)
            .clamp(MIN_CPU_SLICE_TICKS, QUANTUM_TICKS),
    };
    let slice_end = time_ticks().saturating_add(slice_ticks);
    let next = deadline_ns.map_or(slice_end, |deadline| {
        slice_end.min(deadline.div_ceil(NANOS_PER_TICK))
    });
    arm_at(next);
}

/// Arms the timer for the next deadline or device poll while no task can run.
/// Returns false if there is no pending wake source.
pub(super) fn arm_idle(deadline_ns: Option<u64>, poll_devices: bool) -> bool {
    match (poll_devices, deadline_ns) {
        // Poll device progress at the usual scheduler cadence.
        (true, _) => arm(deadline_ns, None),
        (false, Some(deadline)) => arm_at(deadline.div_ceil(NANOS_PER_TICK)),
        (false, None) => return false,
    }
    true
}

/// Brings the timer forward when a deadline falls before the armed tick.
pub(crate) fn arm_earlier(deadline_ns: u64) {
    let next = deadline_ns.div_ceil(NANOS_PER_TICK);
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
    // SAFETY: The user trap frame is installed and global supervisor
    // interrupts stay disabled until execution returns to user mode.
    unsafe { asm!("csrs sie, {mask}", mask = in(reg) TIMER_INTERRUPT_BIT, options(nostack)) };
}

/// Waits inside the supervisor trap handler with the timer interrupt armed.
pub(super) fn wait_for_interrupt() {
    loop {
        let pending: usize;
        // SAFETY: SIE is clear in this handler. A locally enabled timer interrupt
        // wakes WFI, and execution continues here to check the pending bit.
        unsafe {
            asm!("wfi", "csrr {pending}, sip", pending = out(reg) pending, options(nomem, nostack));
        }
        if pending & TIMER_INTERRUPT_BIT != 0 {
            return;
        }
    }
}

pub(crate) fn cancel() {
    if ARMED_DEADLINE.load(Ordering::Relaxed) == u64::MAX {
        return;
    }
    // SAFETY: Only the supervisor timer source is masked.
    unsafe { asm!("csrc sie, {mask}", mask = in(reg) TIMER_INTERRUPT_BIT, options(nostack)) };
    // The interrupt stays masked even if firmware cannot clear the deadline.
    let _ = set_deadline(u64::MAX);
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
