use super::trap::TrapFrame;
use crate::fs::calls::with_user_path;
use crate::fs::ramfs::{OpenMode, RamFs, TaskFs};
use crate::memory::usercopy::UserMemory;
use clv_abi::{
    FileReadError, OPEN_READ, READ_SHOW_PROTECTED, SYS_CLOSE, SYS_GETCWD, SYS_OPEN, SYS_OPEN_AT,
    SYS_READ, SYS_READDIR, SYSCALL_ERROR,
};

static mut RAMFS: RamFs = RamFs::new();
static mut HANDLES: TaskFs = TaskFs::empty();

pub(super) fn initialize(shell: bool) {
    if shell {
        // Only the built-in boot shell receives a working directory.
        unsafe { (&raw mut HANDLES).write(TaskFs::at_root()) };
    }
}

pub(super) fn dispatch(frame: &TrapFrame, memory: UserMemory, shell: bool) -> usize {
    // The syscall path runs on the single CPU with interrupts masked.
    let fs = unsafe { &mut *(&raw mut RAMFS) };
    let handles = unsafe { &mut *(&raw mut HANDLES) };
    let (a0, a1, a2, flags) = (frame.rdi, frame.rsi, frame.rdx, frame.r10);
    match frame.rax {
        SYS_OPEN if a2 == OPEN_READ => with_user_path(memory, a0, a1, |path| {
            handles.open(fs, path, OpenMode::Read, shell)
        }),
        SYS_OPEN_AT => with_user_path(memory, a1, a2, |path| handles.open_at(fs, a0, path, shell)),
        SYS_CLOSE => handles.close(fs, a0),
        SYS_GETCWD => handles.getcwd(fs, |path| memory.copy_to_user(path, a0, a1)),
        SYS_READ | SYS_READDIR
            if (flags == 0 || (shell && flags == READ_SHOW_PROTECTED))
                && memory.can_write(a1, a2) =>
        {
            let show = flags == READ_SHOW_PROTECTED;
            let deliver = |_, protected, bytes: &[u8]| {
                if protected && !show {
                    return Err(FileReadError::Protected);
                }
                memory
                    .copy_to_user(bytes, a1, a2)
                    .then_some(())
                    .ok_or(FileReadError::Unavailable)
            };
            let result = if frame.rax == SYS_READ {
                handles.read(fs, a0, a2, false, deliver)
            } else {
                handles.readdir(fs, a0, show, deliver)
            };
            Some(result.unwrap_or_else(|error| error as usize))
        }
        _ => None,
    }
    .unwrap_or(SYSCALL_ERROR)
}
