#![no_std]

#[link(wasm_import_module = "wasi_snapshot_preview1")]
unsafe extern "C" {
    fn environ_sizes_get(count: *mut u32, length: *mut u32) -> u32;
    fn environ_get(entries: *mut *mut u8, buffer: *mut u8) -> u32;
    fn fd_prestat_get(fd: u32, result: *mut u8) -> u32;
    fn fd_prestat_dir_name(fd: u32, path: *mut u8, len: u32) -> u32;
    fn proc_exit(status: u32) -> !;
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let mut count = 42;
    let mut length = 42;
    // Both size destinations are valid. An empty environment needs no storage.
    unsafe {
        let sizes = environ_sizes_get(&mut count, &mut length);
        let copied = environ_get(core::ptr::null_mut(), core::ptr::null_mut());
        let prestat = fd_prestat_get(3, core::ptr::null_mut());
        let dirname = fd_prestat_dir_name(3, core::ptr::null_mut(), 64);
        proc_exit(sizes | copied | count | length | (prestat ^ 8) | (dirname ^ 8));
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}
