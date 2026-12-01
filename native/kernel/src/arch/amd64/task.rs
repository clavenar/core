use super::{idle, paging::UserEntry, syscall};

pub(super) struct Task {
    image: UserEntry,
    shell: bool,
}

impl Task {
    pub(super) fn new(image: UserEntry, shell: bool) -> Self {
        Self { image, shell }
    }

    pub(super) fn enter(self) -> ! {
        // The task has not run yet and owns its stack and writable pages.
        unsafe { self.image.space.reset_user_memory() };
        assert!(self.image.space.activate());
        syscall::activate(self.image.space.memory, self.shell);
        super::trap::TrapFrame::new_user(
            self.image.ip,
            self.image.space.memory.stack_top(),
            if self.shell { 2 } else { 1 },
            0,
        )
        .enter()
    }
}

static mut READY: [Option<Task>; 2] = [None, None];

pub(super) fn queue(ready: [Option<Task>; 2]) {
    unsafe { (&raw mut READY).write(ready) };
}

pub(super) fn finish() -> ! {
    // Trap entry masks interrupts. Each task can be selected only once.
    if let Some(task) = unsafe { (*(&raw mut READY)).iter_mut().find_map(Option::take) } {
        task.enter()
    }
    idle()
}
