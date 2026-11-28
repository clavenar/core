#![no_std]
#![no_main]

use clv::fs;
use clv_abi::{FileReadError, OPEN_READ, OPEN_WRITE_GUEST_ONLY, OPEN_WRITE_TRUNCATE};
use core::panic::PanicInfo;

const PATH: &[u8] = b"/notes.txt";
const ORIGINAL: &[u8] = b"protected original";
const PREFIX: &[u8] = b"protected ";
const REPLACEMENT: &[u8] = b"ordinary replacement";
const BUFFER_SIZE: usize = 32;

fn write_file(mode: usize, contents: &[u8]) {
    let handle = fs::open(PATH, mode).expect("open fixture file for writing");
    let mut buffer = [0; BUFFER_SIZE];
    let bytes = &mut buffer[..contents.len()];
    bytes.copy_from_slice(contents);
    assert!(
        fs::write(handle, bytes) == Some(bytes.len()),
        "write fixture file"
    );
    assert!(fs::close(handle), "close fixture writer");
}

// SAFETY: The kernel enters this unique symbol with an aligned user stack.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
extern "C" fn _start() -> ! {
    write_file(OPEN_WRITE_GUEST_ONLY, ORIGINAL);
    let retained = fs::open(PATH, OPEN_READ).expect("open protected file for reading");
    let mut prefix = [0; PREFIX.len()];
    assert!(
        fs::read_with_options(retained, &mut prefix, true) == Ok(PREFIX),
        "advance the protected handle through the prefix"
    );

    assert!(fs::unlink(PATH), "unlink the protected pathname");
    write_file(OPEN_WRITE_TRUNCATE, REPLACEMENT);

    let sentinel = [0xa5; BUFFER_SIZE];
    let mut buffer = sentinel;
    assert!(
        fs::read_with_options(retained, &mut buffer, false) == Err(FileReadError::Protected),
        "deny plain read through the retained protected handle"
    );
    assert!(buffer == sentinel, "preserve the destination after denial");
    assert!(
        fs::read_with_options(retained, &mut buffer, true) == Ok(&ORIGINAL[PREFIX.len()..]),
        "read the original file from the retained cursor"
    );

    let replacement = fs::open(PATH, OPEN_READ).expect("open ordinary replacement");
    assert!(
        fs::read(replacement, &mut buffer) == Some(REPLACEMENT),
        "read the replacement normally"
    );
    assert!(fs::close(retained), "close retained handle");
    assert!(fs::close(replacement), "close replacement handle");

    clv::print(b"retained handle test passed\r\n");
    clv::exit(0);
}

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    clv::print(b"retained handle test failed\r\n");
    if let Some(message) = info.message().as_str() {
        clv::print(message.as_bytes());
        clv::print(b"\r\n");
    }
    clv::exit(1);
}
