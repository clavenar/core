//! Supervisor-only floating-point state for tasks on the boot hart.

use crate::programs::TASK_COUNT;

pub(super) const STATUS_MASK: usize = 0b11 << 13;
pub(super) const STATUS_CLEAN: usize = 0b10 << 13;
pub(super) const FCSR_OFFSET: usize = core::mem::offset_of!(State, fcsr);

#[repr(C)]
struct State {
    registers: [u64; 32],
    fcsr: usize,
}

impl State {
    const INITIAL: Self = Self {
        registers: [0; 32],
        fcsr: 0,
    };
}

static mut STATES: [State; TASK_COUNT] = [State::INITIAL; TASK_COUNT];

#[unsafe(no_mangle)]
static mut riscv64_active_fp: *mut State = core::ptr::null_mut();

pub(crate) fn activate(task: usize) {
    assert!(task < TASK_COUNT);
    // SAFETY: Only the boot hart changes the active context, with interrupts disabled.
    unsafe { riscv64_active_fp = (&raw mut STATES).cast::<State>().add(task) };
    super::vector::activate(task);
}

pub(crate) fn reset(task: usize) {
    assert!(task < TASK_COUNT);
    // SAFETY: The address space resets the context while this task is stopped.
    unsafe {
        (&raw mut STATES)
            .cast::<State>()
            .add(task)
            .write(State::INITIAL);
    }
    super::vector::reset(task);
}
