#![no_std]

#[repr(C)]
struct Iovec {
    base: *mut u8,
    length: usize,
}

#[link(wasm_import_module = "wasi_snapshot_preview1")]
unsafe extern "C" {
    fn path_open(
        directory: u32,
        lookup: u32,
        path: *const u8,
        length: usize,
        create: u32,
        rights: u64,
        inheriting: u64,
        flags: u32,
        opened: *mut u32,
    ) -> u32;
    fn fd_read(fd: u32, iovecs: *const Iovec, count: usize, used: *mut usize) -> u32;
    fn fd_write(fd: u32, iovecs: *const Iovec, count: usize, used: *mut usize) -> u32;
    fn proc_exit(status: u32) -> !;
}

fn check(status: u32) {
    if status != 0 {
        unsafe { proc_exit(status) };
    }
}

fn open(path: &[u8]) -> u32 {
    let mut opened = 0;
    let read = 1 << 1;
    check(unsafe { path_open(3, 0, path.as_ptr(), path.len(), 0, read, 0, 0, &mut opened) });
    opened
}

fn read(fd: u32, bytes: &mut [u8]) {
    let iovec = Iovec {
        base: bytes.as_mut_ptr(),
        length: bytes.len(),
    };
    let mut used = 0;
    check(unsafe { fd_read(fd, &iovec, 1, &mut used) });
    if used != bytes.len() {
        unsafe { proc_exit(1) };
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() {
    let left = open(b"left.txt");
    let right = open(b"right.txt");
    let mut bytes = [0; 6];
    read(left, &mut bytes[..3]);
    read(right, &mut bytes[3..]);
    let iovec = Iovec {
        base: bytes.as_mut_ptr(),
        length: bytes.len(),
    };
    let mut used = 0;
    check(unsafe { fd_write(1, &iovec, 1, &mut used) });
    if used != bytes.len() {
        unsafe { proc_exit(1) };
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    unsafe { proc_exit(1) }
}
