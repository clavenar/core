//! Supervisor-only vector state for tasks on the boot hart.

use crate::programs::TASK_COUNT;
use core::arch::asm;

const MAX_VLEN_BYTES: usize = 32;
pub(super) const STATUS_MASK: usize = 0b11 << 9;
pub(super) const STATUS_CLEAN: usize = 0b10 << 9;
pub(super) const VSTART_OFFSET: usize = core::mem::offset_of!(State, vstart);
pub(super) const VCSR_OFFSET: usize = core::mem::offset_of!(State, vcsr);
pub(super) const VL_OFFSET: usize = core::mem::offset_of!(State, vl);
pub(super) const VTYPE_OFFSET: usize = core::mem::offset_of!(State, vtype);

#[derive(Clone, Copy)]
#[repr(C, align(16))]
struct State {
    registers: [u8; 32 * MAX_VLEN_BYTES],
    vstart: usize,
    vcsr: usize,
    vl: usize,
    vtype: usize,
}

impl State {
    const INITIAL: Self = Self {
        registers: [0; 32 * MAX_VLEN_BYTES],
        vstart: 0,
        vcsr: 0,
        vl: 0,
        vtype: 0,
    };
}

static mut STATES: [State; TASK_COUNT] = [State::INITIAL; TASK_COUNT];

#[unsafe(no_mangle)]
static mut riscv64_active_vector: *mut State = core::ptr::null_mut();

/// Read the vector width on the boot hart after firmware advertises V.
pub(crate) fn supported_width() -> bool {
    let status: usize;
    // SAFETY: Boot runs in supervisor mode with interrupts disabled. On a
    // hart without vector state, the VS field remains zero.
    unsafe {
        asm!("csrs sstatus, {mask}", "csrr {status}, sstatus",
            mask = in(reg) STATUS_MASK, status = out(reg) status, options(nomem, nostack));
    }
    if status & STATUS_MASK == 0 {
        return false;
    }
    let bytes: usize;
    // SAFETY: The VS bits remained set, allowing access to vector CSRs.
    unsafe {
        asm!("csrr {bytes}, vlenb", "csrc sstatus, {mask}",
            bytes = out(reg) bytes, mask = in(reg) STATUS_MASK, options(nomem, nostack));
    }
    matches!(bytes, 16 | MAX_VLEN_BYTES)
}

pub(super) fn activate(task: usize) {
    // SAFETY: The boot hart switches to an admitted task with interrupts disabled.
    unsafe { riscv64_active_vector = (&raw mut STATES).cast::<State>().add(task) };
}

pub(super) fn reset(task: usize) {
    // SAFETY: The address space resets the context while this task is stopped.
    unsafe {
        (&raw mut STATES)
            .cast::<State>()
            .add(task)
            .write(State::INITIAL)
    };
}
