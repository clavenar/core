#![no_std]

#[link(wasm_import_module = "wasi_snapshot_preview1")]
unsafe extern "C" {
    fn args_sizes_get(argc: *mut u32, length: *mut u32) -> u32;
    fn args_get(argv: *mut *mut u8, buffer: *mut u8) -> u32;
    fn proc_exit(status: u32) -> !;
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let mut count = 42;
    let mut length = 42;
    // Both size destinations are valid. An empty vector needs no storage.
    unsafe {
        let sizes = args_sizes_get(&mut count, &mut length);
        let copied = args_get(core::ptr::null_mut(), core::ptr::null_mut());
        proc_exit(sizes | copied | count | length);
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}
