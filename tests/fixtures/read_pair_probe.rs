#![no_std]
#![no_main]

mod native_syscall;
use core::panic::PanicInfo;
use native_syscall::syscall;

const ERROR: usize = usize::MAX;
const SYS_EXIT: usize = 1;
const SYS_OPEN: usize = 5;
const SYS_READ: usize = 6;
const SYS_CLOSE: usize = 8;
const SYS_WRITE: usize = 9;
const SYS_SPAWN: usize = 15;
const SYS_OPEN_AT: usize = 17;

fn read_matches(handle: usize, expected: &[u8]) -> bool {
    let mut buffer = [0; 8];
    let length = syscall(
        SYS_READ,
        handle,
        buffer.as_mut_ptr().expose_provenance(),
        buffer.len(),
        0,
        0,
    );
    buffer.get(..length) == Some(expected)
}

fn open_at(directory: usize, path: &[u8]) -> usize {
    syscall(
        SYS_OPEN_AT,
        directory,
        path.as_ptr().expose_provenance(),
        path.len(),
        0,
        0,
    )
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
extern "C" fn _start(_task: usize, first: usize, grant: usize, extra: usize) -> ! {
    if !matches!(grant, 5 | 6) || !read_matches(first, b"left\r\n") {
        exit(1);
    }
    if syscall(SYS_WRITE, first, b"X".as_ptr().expose_provenance(), 1, 0, 0) != ERROR
        || syscall(
            SYS_OPEN,
            b"/pair.txt".as_ptr().expose_provenance(),
            b"/pair.txt".len(),
            0,
            0,
            0,
        ) != ERROR
        || syscall(SYS_SPAWN, 0, 2, first, first, 0) != ERROR
    {
        exit(2);
    }
    if grant == 6 {
        check_list(first, extra);
        exit(0);
    }
    let second = extra;
    if first == second || open_at(second, b"../pair.txt") != ERROR {
        exit(2);
    }
    let leaf = open_at(second, b"leaf.txt");
    let valid = if leaf == ERROR {
        read_matches(second, b"left\r\n")
    } else {
        read_matches(leaf, b"right\r\n")
    };
    exit(if valid { 0 } else { 3 });
}

fn check_list(first: usize, count: usize) {
    if count == 1 {
        if syscall(SYS_CLOSE, first + 1, 0, 0, 0, 0) != ERROR {
            exit(5);
        }
        return;
    }
    if count != 4
        || !read_matches(first + 2, b"left\r\n")
        || !read_matches(first + 3, b"right\r\n")
        || open_at(first + 1, b"leaf.txt") != ERROR
        || syscall(SYS_CLOSE, first, 0, 0, 0, 0) != 0
        || open_at(first + 1, b"../pair.txt") != ERROR
    {
        exit(6);
    }
    let leaf = open_at(first + 1, b"leaf.txt");
    if leaf == first || !read_matches(leaf, b"right\r\n") {
        exit(7);
    }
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
