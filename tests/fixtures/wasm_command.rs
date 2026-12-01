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
    fn args_sizes_get(count: *mut u32, length: *mut u32) -> u32;
    fn args_get(entries: *mut *mut u8, buffer: *mut u8) -> u32;
    fn environ_sizes_get(count: *mut u32, length: *mut u32) -> u32;
    fn proc_exit(status: u32) -> !;
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    const MESSAGE: &[u8] = b"exit!\n";
    static mut SIZES: [u32; 2] = [0; 2];
    static mut POINTERS: [*mut u8; 4] = [core::ptr::null_mut(); 4];
    static mut BYTES: [u8; 64] = [0; 64];
    let iovec = Ciovec {
        base: MESSAGE.as_ptr(),
        length: MESSAGE.len(),
    };
    let mut written = MaybeUninit::uninit();
    // The static buffers cover the full bounds of the WASI argument profile.
    unsafe {
        let count = (&raw mut SIZES).cast::<u32>();
        let length = count.add(1);
        let environment = environ_sizes_get(count, length) | *count | *length;
        let arguments = args_sizes_get(count, length);
        let bytes = (&raw mut BYTES).cast::<u8>();
        let copied = args_get((&raw mut POINTERS).cast(), bytes);
        fd_write(1, &iovec, 1, written.as_mut_ptr());
        proc_exit(
            7 + environment
                + arguments
                + copied
                + *count
                + *length
                + u32::from(*bytes)
                + fd_close(1) as u32,
        );
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}
