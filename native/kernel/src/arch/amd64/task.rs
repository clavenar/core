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
        unsafe extern "C" {
            fn amd64_enter_user(ip: usize, sp: usize) -> !;
        }
        // The task has not run yet and owns its stack and writable pages.
        unsafe { self.image.space.reset_user_memory() };
        assert!(self.image.space.activate());
        syscall::activate(self.image.space.memory, self.shell);
        // SAFETY: Both the entry and the private stack belong to the active root.
        unsafe {
            amd64_enter_user(
                self.image.ip,
                self.image.space.memory.stack_top() - size_of::<usize>(),
            )
        }
    }
}

static mut BOOT_SHELL: Option<Task> = None;

pub(super) fn queue_shell(shell: Task) {
    // The single boot CPU prepares the shell before launching external code.
    unsafe { (&raw mut BOOT_SHELL).write(Some(shell)) };
}

pub(super) fn finish() -> ! {
    // Trap entry masks interrupts. Each task can be selected only once.
    if let Some(task) = unsafe { (*(&raw mut BOOT_SHELL)).take() } {
        task.enter()
    }
    idle()
}
