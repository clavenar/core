#![no_std]
#![no_main]

mod native_syscall;
use core::panic::PanicInfo;
use native_syscall::syscall;

const SYS_EXIT: usize = 1;
const SYS_READ: usize = 6;
const SYS_PIPE_READ: usize = 29;
const SYS_PIPE_WRITE: usize = 30;
const SYS_PIPE_CLOSE: usize = 31;
const PIPE_SELF: usize = 0;

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
extern "C" fn _start(_task: usize, first: usize, grant: usize, count: usize) -> ! {
    let mut input = [0u8];
    if grant != 6
        || count != 2
        || syscall(
            SYS_PIPE_READ,
            PIPE_SELF,
            input.as_mut_ptr().expose_provenance(),
            1,
            0,
            0,
        ) != 0
    {
        exit(1);
    }
    if !write_file_to_stdout(first) || !write_file_to_stdout(first + 1) {
        exit(2);
    }
    exit(if syscall(SYS_PIPE_CLOSE, PIPE_SELF, 0, 0, 0, 0) == 0 {
        0
    } else {
        3
    });
}

fn write_file_to_stdout(handle: usize) -> bool {
    let mut buffer = [0u8; 64];
    let count = syscall(
        SYS_READ,
        handle,
        buffer.as_mut_ptr().expose_provenance(),
        buffer.len(),
        0,
        0,
    );
    let Some(mut remaining) = buffer.get(..count) else {
        return false;
    };
    while !remaining.is_empty() {
        let written = syscall(
            SYS_PIPE_WRITE,
            PIPE_SELF,
            remaining.as_ptr().expose_provenance(),
            remaining.len(),
            0,
            0,
        );
        if written == 0 || written > remaining.len() {
            return false;
        }
        remaining = &remaining[written..];
    }
    count != 0
}

fn exit(status: usize) -> ! {
    syscall(SYS_EXIT, status, 0, 0, 0, 0);
    loop {
        core::hint::spin_loop();
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    exit(4);
}
