#![no_std]

#[link(wasm_import_module = "wasi_snapshot_preview1")]
unsafe extern "C" {
    fn args_sizes_get(argc: *mut u32, length: *mut u32) -> u32;
    fn args_get(argv: *mut *mut u8, buffer: *mut u8) -> u32;
    fn proc_exit(status: u32) -> !;
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    static mut SIZES: [u32; 2] = [0; 2];
    static mut POINTERS: [*mut u8; 4] = [core::ptr::null_mut(); 4];
    static mut BYTES: [u8; 64] = [0; 64];
    let count = (&raw mut SIZES).cast::<u32>();
    let bytes = (&raw mut BYTES).cast::<u8>();
    // The static buffers cover the full bounds of the command argument profile.
    unsafe {
        let length = count.add(1);
        let sizes = args_sizes_get(count, length);
        let copied = args_get((&raw mut POINTERS).cast(), bytes);
        proc_exit(sizes | copied | (*count << 16) | (*length << 8) | u32::from(*bytes));
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}
