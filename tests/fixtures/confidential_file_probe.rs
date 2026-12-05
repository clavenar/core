#![no_std]
#![no_main]

mod native_syscall;
use core::panic::PanicInfo;

const FILE: &[u8] = b"sealed.txt";
const CONTENTS: &[u8] = b"classified file payload\r\n";
const DIRECTORY_GRANT: usize = 1;

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
extern "C" fn _start(_task: usize, directory: usize, grant: usize) -> ! {
    let mut buffer = [0; 64];
    let entry = native_syscall::syscall(
        7,
        directory,
        buffer.as_mut_ptr().expose_provenance(),
        buffer.len(),
        0,
        0,
    );
    let handle = native_syscall::syscall(
        17,
        directory,
        FILE.as_ptr().expose_provenance(),
        FILE.len(),
        0,
        0,
    );
    if grant == DIRECTORY_GRANT && entry == 0 && handle == usize::MAX {
        exit(0);
    }
    if grant == DIRECTORY_GRANT && buffer.get(..entry) == Some(FILE) && handle != usize::MAX {
        let length = native_syscall::syscall(
            6,
            handle,
            buffer.as_mut_ptr().expose_provenance(),
            buffer.len(),
            0,
            0,
        );
        if buffer.get(..length) == Some(CONTENTS) {
            exit(1);
        }
    }
    exit(2);
}

fn exit(status: usize) -> ! {
    native_syscall::syscall(1, status, 0, 0, 0, 0);
    loop {
        core::hint::spin_loop();
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    exit(2);
}
