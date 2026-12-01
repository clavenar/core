use core::arch::asm;

const COM1: u16 = 0x3f8;

fn output(offset: u16, value: u8) {
    // SAFETY: The single boot CPU owns the QEMU PC's COM1 port range.
    unsafe {
        asm!("out dx, al", in("dx") COM1 + offset, in("al") value, options(nomem, nostack, preserves_flags))
    }
}

fn input(offset: u16) -> u8 {
    let value;
    // SAFETY: The supplied offset names a COM1 register on the reference PC.
    unsafe {
        asm!("in al, dx", in("dx") COM1 + offset, out("al") value, options(nomem, nostack, preserves_flags))
    };
    value
}

pub(super) fn initialize() {
    output(1, 0);
    output(3, 0x80);
    output(0, 1);
    output(1, 0);
    output(3, 3);
    output(2, 0xc7);
    output(4, 3);
}

pub(super) fn write(bytes: &[u8]) {
    for &byte in bytes {
        while input(5) & 0x20 == 0 {
            core::hint::spin_loop();
        }
        output(0, byte);
    }
}

pub(super) struct Writer;

impl core::fmt::Write for Writer {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        write(text.as_bytes());
        Ok(())
    }
}
