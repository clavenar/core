#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;

const EXIT: usize = 1;
const READDIR: usize = 7;
const OPEN_AT: usize = 17;
const DIRECTORY_GRANT: usize = 1;
const SHOW_PROTECTED: usize = 1;
const SYSCALL_ERROR: usize = usize::MAX;

fn read_entry(directory: usize, buffer: &mut [u8], flags: usize) -> Option<&[u8]> {
    let length: usize;
    // SAFETY: The buffer is writable for the supplied capacity during the syscall.
    unsafe {
        asm!(
            "ecall",
            in("a7") READDIR,
            inlateout("a0") directory => length,
            in("a1") buffer.as_mut_ptr(),
            in("a2") buffer.len(),
            in("a3") flags,
        );
    }
    buffer.get(..length)
}

fn open_at(directory: usize, name: &[u8]) -> usize {
    let result: usize;
    // SAFETY: The path is readable for the supplied length during the syscall.
    unsafe {
        asm!(
            "ecall",
            in("a7") OPEN_AT,
            inlateout("a0") directory => result,
            in("a1") name.as_ptr(),
            in("a2") name.len(),
        );
    }
    result
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
extern "C" fn _start(_task: usize, directory: usize, grant: usize) -> ! {
    let mut buffer = [0; 64];
    let expected: [&[u8]; 4] = [b"hello.txt", b"about.txt", b"visible.txt", b"work"];
    let visible = grant == DIRECTORY_GRANT
        && read_entry(directory, &mut buffer, SHOW_PROTECTED).is_none()
        && expected
            .into_iter()
            .all(|name| read_entry(directory, &mut buffer, 0) == Some(name))
        && read_entry(directory, &mut buffer, 0) == Some(&[]);
    let opens = open_at(directory, b"visible.txt") != SYSCALL_ERROR
        && open_at(directory, b"guest-only.txt") == SYSCALL_ERROR
        && open_at(directory, b"notes.txt") == SYSCALL_ERROR
        && open_at(directory, b"absent.txt") == SYSCALL_ERROR;
    exit(usize::from(!(visible && opens)));
}

fn exit(status: usize) -> ! {
    // SAFETY: The exit syscall stops this launch and has no memory arguments.
    unsafe { asm!("ecall", in("a7") EXIT, in("a0") status, options(noreturn)) }
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    exit(2)
}
