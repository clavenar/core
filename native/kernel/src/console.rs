use core::sync::atomic::{AtomicBool, Ordering};

use crate::drivers::uart;

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
static AT_LINE_START: AtomicBool = AtomicBool::new(true);

pub(crate) fn record_output(byte: u8) {
    AT_LINE_START.store(byte == b'\n', Ordering::Relaxed);
}

/// Keep asynchronous task diagnostics on their own line after raw console output.
pub(crate) fn start_diagnostic_line() {
    if !AT_LINE_START.load(Ordering::Relaxed) {
        uart::write(b"\r\n");
    }
}

pub(crate) fn write_task(id: usize) {
    uart::write(b"task ");
    uart::write_byte(b'0' + id as u8);
}

pub(crate) fn write_hex(value: usize) {
    uart::write(b"0x");
    for shift in (0..usize::BITS).step_by(4).rev() {
        let digit = (value >> shift) & 0xf;
        uart::write_byte(HEX_DIGITS[digit]);
    }
}

pub(crate) fn write_hex_bytes(bytes: &[u8]) {
    for &byte in bytes {
        uart::write_byte(HEX_DIGITS[usize::from(byte >> 4)]);
        uart::write_byte(HEX_DIGITS[usize::from(byte & 0xf)]);
    }
}
