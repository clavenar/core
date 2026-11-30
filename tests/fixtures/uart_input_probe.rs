#![no_std]
#![no_main]

use core::panic::PanicInfo;

// SAFETY: The kernel enters this unique symbol with an aligned user stack.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
extern "C" fn _start() -> ! {
    let denied = clv::read_console().is_none() && clv::read_console_blocking().is_none();
    clv::exit(usize::from(!denied));
}

#[panic_handler]
fn panic(_: &PanicInfo<'_>) -> ! {
    clv::exit(1);
}
