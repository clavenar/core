#![no_std]
#![no_main]

use core::panic::PanicInfo;

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
pub extern "C" fn _start() -> ! {
    clv::exit(usize::from(
        clv::running_abi_version() != Some(clv_abi::ABI_VERSION),
    ))
}

#[panic_handler]
fn panic(_: &PanicInfo<'_>) -> ! {
    clv::exit(2)
}
