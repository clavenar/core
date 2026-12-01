#![no_std]

#[repr(C)]
struct Iovec {
    base: *mut u8,
    length: usize,
}

#[link(wasm_import_module = "wasi_snapshot_preview1")]
unsafe extern "C" {
    fn fd_read(fd: u32, iovecs: *const Iovec, count: usize, read: *mut usize) -> i32;
}

#[unsafe(no_mangle)]
pub extern "C" fn run(fd: i32) -> i32 {
    let mut buffer = [0; 4];
    let iovec = Iovec {
        base: buffer.as_mut_ptr(),
        length: buffer.len(),
    };
    let mut read = 0;
    // Both destinations refer to live local storage for the duration of the call.
    let status = unsafe { fd_read(fd as u32, &iovec, 1, &mut read) };
    if status == 0 {
        i32::from(buffer[0]) + read as i32
    } else {
        status.wrapping_neg()
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}
