#![no_std]

#[repr(C)]
struct Iovec {
    base: *mut u8,
    length: usize,
}

#[link(wasm_import_module = "wasi_snapshot_preview1")]
unsafe extern "C" {
    fn fd_read(fd: u32, iovecs: *const Iovec, count: usize, used: *mut usize) -> u32;
    fn fd_write(fd: u32, iovecs: *const Iovec, count: usize, used: *mut usize) -> u32;
    fn proc_exit(status: u32) -> !;
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() {
    static mut BUFFER: [u8; 4] = [0; 4];
    static mut IOVEC: Iovec = Iovec {
        base: (&raw mut BUFFER).cast::<u8>(),
        length: 4,
    };
    static mut USED: usize = 0;
    // The sealed input and captured output share only the module's four-byte buffer.
    unsafe {
        let status = fd_read(0, &raw const IOVEC, 1, &raw mut USED);
        if status != 0 {
            proc_exit(status);
        }
        IOVEC.length = USED;
        let status = fd_write(1, &raw const IOVEC, 1, &raw mut USED);
        if status != 0 {
            proc_exit(status);
        }
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}
