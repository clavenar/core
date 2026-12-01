#![no_std]

static VALUES: [u8; 4] = [41, 7, 19, 3];

#[unsafe(no_mangle)]
pub extern "C" fn run(index: i32) -> i32 {
    i32::from(VALUES[(index as usize) & 3]) + 1
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}
