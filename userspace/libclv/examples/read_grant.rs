#![no_std]
#![no_main]

use clv_abi::{GrantKind, MESSAGE_MAX_BYTES, ReplyKind};
use core::panic::PanicInfo;

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
extern "C" fn _start(_task: usize, file: usize, grant: usize) -> ! {
    if grant != GrantKind::File as usize {
        clv::exit(2);
    }

    let mut buffer = [0; MESSAGE_MAX_BYTES];
    let Some(bytes) = clv::fs::read(file, &mut buffer) else {
        clv::exit(1);
    };
    clv::exit(usize::from(!clv::send_reply(ReplyKind::FileData, bytes)));
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    clv::exit(1);
}
