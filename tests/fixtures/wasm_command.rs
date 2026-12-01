#![no_std]

use core::mem::MaybeUninit;

#[repr(C)]
struct Ciovec {
    base: *const u8,
    length: usize,
}

#[link(wasm_import_module = "wasi_snapshot_preview1")]
unsafe extern "C" {
    fn fd_write(fd: u32, iovecs: *const Ciovec, count: usize, written: *mut usize) -> i32;
    fn fd_close(fd: u32) -> i32;
    fn proc_exit(status: u32) -> !;
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    const MESSAGE: &[u8] = b"exit!\n";
    let iovec = Ciovec {
        base: MESSAGE.as_ptr(),
        length: MESSAGE.len(),
    };
    let mut written = MaybeUninit::uninit();
    // Both pointers remain valid until fd_write returns.
    unsafe {
        fd_write(1, &iovec, 1, written.as_mut_ptr());
        proc_exit(7 + fd_close(1) as u32);
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}
