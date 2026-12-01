use super::trap::TrapFrame;
use crate::fs::calls::{open_mode, path_operation, with_user_path, write_file};
use crate::fs::ramfs::{InitrdAssets, RamFs, TaskFs};
use crate::memory::usercopy::UserMemory;
use clv_abi::{
    FileReadError, READ_SHOW_PROTECTED, SYS_CHDIR, SYS_CLOSE, SYS_GETCWD, SYS_MKDIR, SYS_OPEN,
    SYS_OPEN_AT, SYS_READ, SYS_READDIR, SYS_RMDIR, SYS_UNLINK, SYS_WRITE, SYSCALL_ERROR,
};

static mut RAMFS: RamFs = RamFs::new();
static mut HANDLES: TaskFs = TaskFs::empty();

pub(super) fn mount(assets: InitrdAssets) {
    // Boot has exclusive access before the shell starts.
    assert!(unsafe { (*(&raw mut RAMFS)).mount_initrd(assets) });
}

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
    let [a0, a1, a2, flags, _, _] = frame.arguments();
    match frame.syscall_number() {
        SYS_OPEN => open_mode(a2, shell).and_then(|mode| {
            with_user_path(memory, a0, a1, |path| handles.open(fs, path, mode, shell))
        }),
        SYS_WRITE => write_file(handles, fs, memory, a0, a1, a2),
        SYS_MKDIR | SYS_CHDIR | SYS_UNLINK => {
            path_operation(frame.syscall_number(), handles, fs, memory, a0, a1)
        }
        SYS_RMDIR => with_user_path(memory, a0, a1, |path| {
            handles.rmdir(fs, path, core::iter::once(&*handles), |_| false)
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
            let result = if frame.syscall_number() == SYS_READ {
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
