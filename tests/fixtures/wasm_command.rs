#![no_std]

#[repr(C)]
struct Ciovec {
    base: *const u8,
    length: usize,
}

#[link(wasm_import_module = "wasi_snapshot_preview1")]
unsafe extern "C" {
    fn fd_write(fd: u32, iovecs: *const Ciovec, count: usize, written: *mut usize) -> i32;
    fn proc_exit(status: u32) -> !;
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    const MESSAGE: &[u8] = b"exit!\n";
    let iovec = Ciovec {
        base: MESSAGE.as_ptr(),
        length: MESSAGE.len(),
    };
    let mut written = 0;
    // Both pointers remain valid until fd_write returns.
    unsafe {
        fd_write(1, &iovec, 1, &mut written);
        proc_exit(7);
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}
