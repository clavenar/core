#![no_std]

#[repr(C)]
struct Ciovec {
    base: *const u8,
    length: usize,
}

#[link(wasm_import_module = "wasi_snapshot_preview1")]
unsafe extern "C" {
    fn fd_write(fd: u32, iovecs: *const Ciovec, count: usize, written: *mut usize) -> i32;
}

#[unsafe(no_mangle)]
pub extern "C" fn run(fd: i32) -> i32 {
    const MESSAGE: &[u8] = b"Hi\x1b\n";
    let iovec = Ciovec {
        base: MESSAGE.as_ptr(),
        length: MESSAGE.len(),
    };
    let mut written = 0;
    // The iovec points to static bytes and the count points to a live local.
    let status = unsafe { fd_write(fd as u32, &iovec, 1, &mut written) };
    if status == 0 {
        written as i32
    } else {
        status.wrapping_neg()
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}
