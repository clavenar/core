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
    if grant != 6 || count != 2 {
        exit(1);
    }
    let mut buffer = [0u8; 32];
    let length = read_stdin(&mut buffer);
    let Some(input) = buffer.get(..length) else {
        exit(1);
    };
    if !input.is_empty()
        && (!write_stdout(input) || !write_stdout(b"\r\n") || read_stdin(&mut [0u8]) != 0)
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

fn read_stdin(buffer: &mut [u8]) -> usize {
    syscall(
        SYS_PIPE_READ,
        PIPE_SELF,
        buffer.as_mut_ptr().expose_provenance(),
        buffer.len(),
        0,
        0,
    )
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
    buffer
        .get(..count)
        .is_some_and(|bytes| !bytes.is_empty() && write_stdout(bytes))
}

fn write_stdout(mut remaining: &[u8]) -> bool {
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
    true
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
