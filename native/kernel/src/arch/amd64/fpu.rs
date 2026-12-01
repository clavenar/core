//! Eager x87 and SSE context switching for the single boot CPU.
use crate::programs::TASK_COUNT;
use core::arch::asm;

#[repr(C, align(16))]
pub(super) struct State([u8; 512]);

impl State {
    const fn initial() -> Self {
        let mut bytes = [0; 512];
        bytes[0] = 0x7f;
        bytes[1] = 0x03; // x87 control word
        bytes[24] = 0x80;
        bytes[25] = 0x1f; // masked exceptions, round to nearest
        Self(bytes)
    }
}

#[unsafe(no_mangle)]
static amd64_kernel_fx: State = State::initial();
static mut STATES: [State; TASK_COUNT] = [const { State::initial() }; TASK_COUNT];
#[unsafe(no_mangle)]
static mut amd64_active_fx: *mut State = core::ptr::null_mut();

pub(super) fn initialize() {
    // All supported AMD64 CPUs implement FXSAVE and SSE2. Leave extended
    // register sets disabled until there is a save format for them.
    unsafe {
        asm!("mov {tmp}, cr0", "and {tmp}, -13", "or {tmp}, 0x22", "mov cr0, {tmp}",
             "mov {tmp}, cr4", "btr {tmp}, 18", "or {tmp}, 0x600", "mov cr4, {tmp}",
             "fxrstor64 [rip + amd64_kernel_fx]", tmp = out(reg) _, options(nostack));
    }
}

pub(crate) fn activate(task: usize) {
    assert!(task < TASK_COUNT);
    // Each address space has its own supervisor-only, aligned hardware context.
    unsafe {
        amd64_active_fx = (&raw mut STATES).cast::<State>().add(task);
    }
}

pub(crate) fn reset(task: usize) {
    assert!(task < TASK_COUNT);
    unsafe {
        (&raw mut STATES)
            .cast::<State>()
            .add(task)
            .write(State::initial());
    }
}
