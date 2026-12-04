use super::io::{read_u8, write_u8};

const COM1: u16 = 0x3f8;

fn output(offset: u16, value: u8) {
    write_u8(COM1 + offset, value);
}
fn input(offset: u16) -> u8 {
    read_u8(COM1 + offset)
}

pub(super) fn initialize() {
    output(1, 0);
    output(3, 0x80);
    output(0, 1);
    output(1, 0);
    output(3, 3);
    output(2, 0xc7);
    output(4, 0x0b); // OUT2 gates the PC UART interrupt line.
}

pub(crate) fn set_receive_interrupt(enabled: bool) {
    output(1, u8::from(enabled));
}

pub(super) fn interrupt() {
    // Deassert the level before acknowledging IRQ4. The waiter drains RX.
    set_receive_interrupt(false);
    RECEIVED.store(true, core::sync::atomic::Ordering::Relaxed);
}

pub(crate) fn read_byte() -> Option<u8> {
    (input(5) & 1 != 0).then(|| input(0))
}

static RECEIVED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub(super) fn take_receive_event() -> bool {
    RECEIVED.swap(false, core::sync::atomic::Ordering::Relaxed)
}

pub(crate) fn write_byte(byte: u8) {
    while input(5) & 0x20 == 0 {
        core::hint::spin_loop();
    }
    output(0, byte);
    crate::console::record_output(byte);
}
pub(crate) fn write(bytes: &[u8]) {
    for &byte in bytes {
        write_byte(byte);
    }
}

#[cfg(feature = "qemu-uart-input-test")]
pub(crate) fn wait_for_test_input() {
    while input(5) & 1 == 0 {
        core::hint::spin_loop();
    }
}

pub(super) struct Writer;

impl core::fmt::Write for Writer {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        write(text.as_bytes());
        Ok(())
    }
}
