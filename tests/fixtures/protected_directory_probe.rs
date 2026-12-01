#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;

const EXIT: usize = 1;
const WRITE_CONSOLE: usize = 2;
const READ: usize = 6;
const READDIR: usize = 7;
const OPEN_AT: usize = 17;
const DIRECTORY_GRANT: usize = 1;
const SHOW_PROTECTED: usize = 1;
const SYSCALL_ERROR: usize = usize::MAX;

fn call(number: usize, a0: usize, a1: usize, a2: usize, a3: usize) -> usize {
    let result: usize;
    // SAFETY: Callers provide a live buffer or readable bytes when the call needs memory.
    unsafe {
        asm!(
            "ecall",
            in("a7") number,
            inlateout("a0") a0 => result,
            in("a1") a1,
            in("a2") a2,
            in("a3") a3,
        );
    }
    result
}

fn read_entry(directory: usize, buffer: &mut [u8], flags: usize) -> Option<&[u8]> {
    let length = call(
        READDIR,
        directory,
        buffer.as_mut_ptr().expose_provenance(),
        buffer.len(),
        flags,
    );
    buffer.get(..length)
}

fn open_at(directory: usize, name: &[u8]) -> usize {
    call(
        OPEN_AT,
        directory,
        name.as_ptr().expose_provenance(),
        name.len(),
        0,
    )
}

fn check_revocation(directory: usize, buffer: &mut [u8]) -> bool {
    let nested = open_at(directory, b"work");
    let file = open_at(nested, b"revocation.txt");
    // The test creates this input only for the launch it will revoke.
    if file == SYSCALL_ERROR {
        return true;
    }
    let ready = b"directory descendants ready\r\n";
    call(
        WRITE_CONSOLE,
        ready.as_ptr().expose_provenance(),
        ready.len(),
        0,
        0,
    );
    while read_entry(directory, buffer, 0).is_some() {
        core::hint::spin_loop();
    }
    read_entry(nested, buffer, 0).is_none()
        && call(
            READ,
            file,
            buffer.as_mut_ptr().expose_provenance(),
            buffer.len(),
            0,
        ) == SYSCALL_ERROR
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
extern "C" fn _start(_task: usize, directory: usize, grant: usize) -> ! {
    let mut buffer = [0; 64];
    let expected: [&[u8]; 4] = [b"hello.txt", b"about.txt", b"visible.txt", b"work"];
    let visible = grant == DIRECTORY_GRANT
        && read_entry(directory, &mut buffer, SHOW_PROTECTED).is_none()
        && read_entry(directory, &mut buffer[..1], 0).is_none()
        && expected
            .into_iter()
            .all(|name| read_entry(directory, &mut buffer, 0) == Some(name))
        && read_entry(directory, &mut buffer, 0) == Some(&[]);
    let opens = open_at(directory, b"visible.txt") != SYSCALL_ERROR
        && open_at(directory, b"guest-only.txt") == SYSCALL_ERROR
        && open_at(directory, b"notes.txt") == SYSCALL_ERROR
        && open_at(directory, b"absent.txt") == SYSCALL_ERROR;
    exit(usize::from(
        !(visible && opens && check_revocation(directory, &mut buffer)),
    ));
}

fn exit(status: usize) -> ! {
    // SAFETY: The exit syscall stops this launch and has no memory arguments.
    unsafe { asm!("ecall", in("a7") EXIT, in("a0") status, options(noreturn)) }
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    exit(2)
}
