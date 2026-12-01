#![no_std]
#![no_main]

use clv::{agent, bridge};
use clv_abi::GrantKind;
use core::panic::PanicInfo;

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
extern "C" fn _start(_task: usize, file: usize, grant: usize) -> ! {
    if grant != GrantKind::File as usize || agent::stage_rename(file, b"final.txt") {
        clv::exit(2);
    }
    if bridge::plan_action().is_err() {
        clv::exit(3);
    }
    clv::exit(usize::from(!agent::stage_granted_rename(file)));
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    clv::exit(4);
}
