#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;

const EXIT: usize = 1;
const READDIR: usize = 7;
const DIRECTORY_GRANT: usize = 1;

fn read_entry(directory: usize, buffer: &mut [u8]) -> Option<&[u8]> {
    let length: usize;
    // SAFETY: The buffer is writable for the supplied capacity during the syscall.
    unsafe {
        asm!(
            "ecall",
            in("a7") READDIR,
            inlateout("a0") directory => length,
            in("a1") buffer.as_mut_ptr(),
            in("a2") buffer.len(),
        );
    }
    buffer.get(..length)
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
extern "C" fn _start(_task: usize, directory: usize, grant: usize) -> ! {
    let mut buffer = [0; 64];
    let expected: [&[u8]; 4] = [b"hello.txt", b"about.txt", b"visible.txt", b"work"];
    let visible = grant == DIRECTORY_GRANT
        && expected
            .into_iter()
            .all(|name| read_entry(directory, &mut buffer) == Some(name))
        && read_entry(directory, &mut buffer) == Some(&[]);
    exit(usize::from(!visible));
}

fn exit(status: usize) -> ! {
    // SAFETY: The exit syscall stops this launch and has no memory arguments.
    unsafe { asm!("ecall", in("a7") EXIT, in("a0") status, options(noreturn)) }
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    exit(2)
}
