#![no_std]
#![no_main]

use clv::fs;
use clv_abi::{FileReadError, GrantKind};
use core::panic::PanicInfo;

// SAFETY: The kernel enters this unique symbol with an aligned user stack.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
extern "C" fn _start(_task: usize, file: usize, grant: usize) -> ! {
    if grant == 0 {
        // The boot instance has no file grant.
        clv::exit(0);
    }
    assert!(grant == GrantKind::File as usize);

    let untouched = [0xa5; 32];
    let mut buffer = untouched;
    // Distinct lengths let the shell identify the first and last requests.
    for length in 1..=buffer.len() {
        assert!(matches!(
            fs::read_with_options(file, &mut buffer[..length], false),
            Err(FileReadError::Unavailable)
        ));
        assert!(buffer == untouched);
    }
    clv::exit(0)
}

#[panic_handler]
fn panic(_: &PanicInfo<'_>) -> ! {
    clv::exit(1)
}
