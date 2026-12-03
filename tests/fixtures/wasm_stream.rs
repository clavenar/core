#![no_std]

#[repr(C)]
struct Iovec {
    base: *mut u8,
    length: usize,
}

#[link(wasm_import_module = "wasi_snapshot_preview1")]
unsafe extern "C" {
    fn fd_read(fd: u32, iovecs: *const Iovec, count: usize, used: *mut usize) -> i32;
    fn fd_tell(fd: u32, offset: *mut u64) -> i32;
    fn fd_write(fd: u32, iovecs: *const Iovec, count: usize, used: *mut usize) -> i32;
    fn fd_sync(fd: u32) -> i32;
    fn fd_datasync(fd: u32) -> i32;
}

#[unsafe(no_mangle)]
pub extern "C" fn run() -> i32 {
    static mut BUFFER: [u8; 4] = [0; 4];
    static mut IOVEC: Iovec = Iovec {
        base: (&raw mut BUFFER).cast::<u8>(),
        length: 4,
    };
    static mut USED: usize = 0;
    static mut POSITION: u64 = 0;
    // Each run starts with fresh linear memory and these regions never overlap.
    unsafe {
        let status = fd_read(0, &raw const IOVEC, 1, &raw mut USED);
        if status != 0 {
            return status;
        }
        let status = fd_tell(0, &raw mut POSITION);
        if status != 0 {
            return status;
        }
        // The fixture reads at most four bytes, so the offset fits in one byte.
        if (&raw const POSITION).cast::<u8>().read() != USED as u8 {
            return 28;
        }
        IOVEC.length = USED;
        let status = fd_write(1, &raw const IOVEC, 1, &raw mut USED);
        if status != 0 {
            return status;
        }
        fd_sync(1) | fd_datasync(1)
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}
