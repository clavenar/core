#![no_std]
#![no_main]

use clv::LaunchRequest;
use clv_abi::agent::LAUNCH_REQUEST_MAX_BYTES;
use clv_abi::{ABI_VERSION, GrantKind};
use core::{hint::black_box, panic::PanicInfo};

const MODULE: &[u8] = b"\0asm\x01\0\0\0\x01\x06\x01\x60\x01\x7f\x01\x7f\x03\x02\x01\0\x07\x07\x01\x03run\0\0\x0a\x09\x01\x07\0\x20\0\x41\x29\x6a\x0b";

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
extern "C" fn _start(_task: usize, handle: usize, grant: usize) -> ! {
    if clv::running_abi_version() != Some(ABI_VERSION) {
        clv::exit(3);
    }
    let mut request = [0; LAUNCH_REQUEST_MAX_BYTES];
    let code = match clv::receive_request(&mut request) {
        Some(LaunchRequest::Received { kind, bytes, .. }) => {
            let directory = (grant == GrantKind::Directory as usize).then_some(handle);
            clv::wasm::reply_to_request(kind, bytes, directory).unwrap_or(2)
        }
        Some(LaunchRequest::Empty) => clv_wasm::Fuel::new(3)
            .and_then(|mut fuel| {
                clv_wasm::Module::parse(black_box(MODULE))?.run_i32_metered(&[1], &mut fuel)
            })
            .map_or(1, |value| value as u32 as usize),
        None => 2,
    };
    clv::exit(code);
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    clv::exit(2);
}
