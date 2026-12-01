#![no_std]

#[repr(C)]
struct Iovec {
    base: *mut u8,
    length: usize,
}

#[link(wasm_import_module = "wasi_snapshot_preview1")]
unsafe extern "C" {
    fn fd_read(fd: u32, iovecs: *const Iovec, count: usize, used: *mut usize) -> i32;
    fn fd_write(fd: u32, iovecs: *const Iovec, count: usize, used: *mut usize) -> i32;
}

#[unsafe(no_mangle)]
pub extern "C" fn run() -> i32 {
    let mut buffer = [0; 4];
    let mut iovec = Iovec {
        base: buffer.as_mut_ptr(),
        length: buffer.len(),
    };
    let mut used = 0;
    // Both calls use live storage from this frame.
    let status = unsafe { fd_read(0, &iovec, 1, &mut used) };
    if status != 0 {
        return status;
    }
    iovec.length = used;
    // The fd_read binding limited used to the size of buffer.
    unsafe { fd_write(1, &iovec, 1, &mut used) }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}
