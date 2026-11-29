#![no_std]
#![no_main]

use clv::LaunchRequest;
use clv_abi::{MESSAGE_MAX_BYTES, ReplyKind};
use core::panic::PanicInfo;

// SAFETY: The kernel enters this unique symbol with an aligned user stack.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
extern "C" fn _start() -> ! {
    let mut request = [0; MESSAGE_MAX_BYTES];
    if !matches!(
        clv::receive_request(&mut request),
        Some(LaunchRequest::Empty)
    ) {
        clv::exit(0);
    }
    let payload = b"hello";
    // Distinct lengths identify the first denial that survived rollover.
    for length in 1..=payload.len() {
        assert!(!clv::send_reply(ReplyKind::Echo, &payload[..length]));
    }
    clv::exit(0);
}

#[panic_handler]
fn panic(_: &PanicInfo<'_>) -> ! {
    clv::exit(1)
}
