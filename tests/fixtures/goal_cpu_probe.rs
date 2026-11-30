#![no_std]
#![no_main]

use clv_abi::{GrantKind, NO_CHILD_HANDLE};
use core::hint::spin_loop;
use core::panic::PanicInfo;

// SAFETY: The kernel enters this unique symbol with an aligned user stack.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
extern "C" fn _start(_task: usize, _file: usize, grant_kind: usize, pipe: usize) -> ! {
    // The delegated file selects the busy helper. It must be stopped by a timer.
    if grant_kind == GrantKind::File as usize && pipe == NO_CHILD_HANDLE {
        clv::print(b"CPU fixture spinning\r\n");
        loop {
            spin_loop();
        }
    }
    // Exercise a full scheduling quantum while keeping timer polls infrequent.
    while !clv::timer_fired() {
        for _ in 0..1024 {
            spin_loop();
        }
    }
    if pipe != NO_CHILD_HANDLE {
        clv::print(b"CPU fixture waiting for stdin\r\n");
        let _ = clv::pipe::read(pipe, &mut [0]);
        clv::exit(1);
    }
    clv::exit(0);
}

#[panic_handler]
fn panic(_: &PanicInfo<'_>) -> ! {
    clv::exit(1);
}
