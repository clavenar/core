use core::arch::asm;

const TIMER_CODE: usize = 5;
const EXTERNAL_CODE: usize = 9;
pub(super) const INTERRUPT_FLAG: usize = 1 << (usize::BITS - 1);
pub(super) const TIMER_CAUSE: usize = INTERRUPT_FLAG | TIMER_CODE;
pub(super) const EXTERNAL_CAUSE: usize = INTERRUPT_FLAG | EXTERNAL_CODE;
pub(super) const TIMER: usize = 1 << TIMER_CODE;
pub(super) const EXTERNAL: usize = 1 << EXTERNAL_CODE;

pub(super) fn enable(mask: usize) {
    // SAFETY: The boot hart enables the selected local sources with global SIE clear.
    unsafe { asm!("csrs sie, {mask}", mask = in(reg) mask, options(nostack)) };
}

pub(super) fn disable(mask: usize) {
    // SAFETY: Only the selected local sources are masked.
    unsafe { asm!("csrc sie, {mask}", mask = in(reg) mask, options(nostack)) };
}

/// Waits in the supervisor handler and returns the locally enabled pending sources.
pub(super) fn wait() -> usize {
    loop {
        let pending: usize;
        let enabled: usize;
        // SAFETY: With global SIE clear, a local interrupt wakes WFI in place.
        // Check the pending bits after every wake, including spurious wakes.
        unsafe {
            asm!(
                "wfi",
                "csrr {pending}, sip",
                "csrr {enabled}, sie",
                pending = out(reg) pending,
                enabled = out(reg) enabled,
                options(nomem, nostack),
            );
        }
        let ready = pending & enabled;
        if ready != 0 {
            return ready;
        }
    }
}
