#![no_std]

use core::mem::MaybeUninit;

#[link(wasm_import_module = "wasi_snapshot_preview1")]
unsafe extern "C" {
    fn fd_fdstat_get(fd: u32, result: *mut u8) -> i32;
}

#[unsafe(no_mangle)]
pub extern "C" fn run(fd: i32) -> i32 {
    let mut stat = MaybeUninit::<[u8; 24]>::uninit();
    let result = stat.as_mut_ptr().cast::<u8>();
    // The base rights exercised by this fixture fit in the low word at offset 8.
    unsafe {
        let errno = fd_fdstat_get(fd as u32, result);
        if errno == 0 { result.add(8).cast::<i32>().read_unaligned() } else { -errno }
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}
