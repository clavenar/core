#![no_std]
#![no_main]

use core::{hint::black_box, panic::PanicInfo};

const MODULE: &[u8] = b"\0asm\x01\0\0\0\x01\x05\x01\x60\0\x01\x7f\x03\x02\x01\0\x07\x07\x01\x03run\0\0\x0a\x06\x01\x04\0\x41\x2a\x0b";

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
extern "C" fn _start() -> ! {
    let result = clv_wasm::eval_i32(black_box(MODULE));
    clv::exit(result.map_or(1, |value| value as u32 as usize));
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    clv::exit(2);
}
