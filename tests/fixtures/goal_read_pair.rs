#![no_std]
#![no_main]

mod native_syscall;
use core::panic::PanicInfo;
use native_syscall::syscall;

const ERROR: usize = usize::MAX;
const SYS_EXIT: usize = 1;
const SYS_READ: usize = 6;
const SYS_WRITE: usize = 9;

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
extern "C" fn _start(_task: usize, first: usize, grant: usize, second: usize) -> ! {
    if grant != 5
        || first == second
        || syscall(SYS_WRITE, first, b"X".as_ptr().expose_provenance(), 1, 0, 0) != ERROR
        || syscall(
            SYS_WRITE,
            second,
            b"X".as_ptr().expose_provenance(),
            1,
            0,
            0,
        ) != ERROR
    {
        exit(1);
    }
    let first = read_matches(first, b"left\r\n");
    let second = read_matches(second, b"right\r\n");
    exit(match (first, second) {
        (Some(true), Some(true)) => 0,
        (Some(true), None) => 2,
        (None, None) => 3,
        _ => 4,
    });
}

fn read_matches(handle: usize, expected: &[u8]) -> Option<bool> {
    let mut buffer = [0u8; 8];
    let length = syscall(
        SYS_READ,
        handle,
        buffer.as_mut_ptr().expose_provenance(),
        buffer.len(),
        0,
        0,
    );
    (length != ERROR).then(|| buffer.get(..length) == Some(expected))
}

fn exit(status: usize) -> ! {
    syscall(SYS_EXIT, status, 0, 0, 0, 0);
    loop {
        core::hint::spin_loop();
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    exit(5);
}
