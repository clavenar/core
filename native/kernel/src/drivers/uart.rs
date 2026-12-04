use clavenar_kernel_portable::fdt::{ConsoleUart, UartKind};
use core::ptr::{without_provenance, without_provenance_mut};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use crate::{
    drivers::plic,
    memory::{frame::FRAME_SIZE, sv39},
};

const QEMU_BASE: usize = 0x1000_0000;
static BASE: AtomicUsize = AtomicUsize::new(QEMU_BASE);
static SHIFT: AtomicU32 = AtomicU32::new(0);
static INTERRUPT: AtomicU32 = AtomicU32::new(10);
static SIFIVE: AtomicBool = AtomicBool::new(false);
const INTERRUPT_ENABLE: usize = 1;
const LINE_STATUS: usize = 5;
const RX_INTERRUPT: u8 = 1 << 0;
const RX_READY: u8 = 1 << 0;
const TX_READY: u8 = 1 << 5;

const SIFIVE_TXDATA: usize = 0x00;
const SIFIVE_RXDATA: usize = 0x04;
const SIFIVE_RXCTRL: usize = 0x0c;
const SIFIVE_IE: usize = 0x10;
const SIFIVE_IP: usize = 0x14;
const SIFIVE_FIFO_FLAG: u32 = 1 << 31;
const SIFIVE_RX_ENABLE: u32 = 1;
const SIFIVE_RX_WATERMARK: u32 = 1 << 1;

/// # Safety
/// The boot hart must supply an initialized UART from the platform firmware.
/// Configure it before console access and before enabling interrupts.
pub(crate) unsafe fn configure(console: ConsoleUart) -> Option<()> {
    let shift = console.register_shift;
    if shift > 3 || !plic::supports_source(console.interrupt) {
        return None;
    }
    let base = usize::try_from(console.base).ok()?;
    let page = base & !(FRAME_SIZE - 1);
    let (last, width) = match console.kind {
        UartKind::Ns16550 => (LINE_STATUS << shift, 1),
        UartKind::SiFive => (SIFIVE_IP, size_of::<u32>()),
    };
    let last_byte = last + width - 1;
    if base == 0
        || !base.is_multiple_of(width)
        || last_byte as u64 >= console.bytes
        || base.checked_add(last_byte)? & !(FRAME_SIZE - 1) != page
        || !sv39::supports_mmio_page(page)
    {
        return None;
    }
    BASE.store(base, Ordering::Relaxed);
    SHIFT.store(shift, Ordering::Relaxed);
    INTERRUPT.store(console.interrupt, Ordering::Relaxed);
    SIFIVE.store(console.kind == UartKind::SiFive, Ordering::Relaxed);
    if console.kind == UartKind::SiFive {
        write_sifive(SIFIVE_IE, 0);
        // The receive watermark of zero raises the interrupt for the first byte.
        write_sifive(SIFIVE_RXCTRL, SIFIVE_RX_ENABLE);
    }
    Some(())
}

pub(crate) fn mmio_page() -> usize {
    BASE.load(Ordering::Relaxed) & !(FRAME_SIZE - 1)
}

pub(crate) fn interrupt_source() -> u32 {
    INTERRUPT.load(Ordering::Relaxed)
}

fn register(index: usize) -> usize {
    BASE.load(Ordering::Relaxed) + (index << SHIFT.load(Ordering::Relaxed))
}

pub(crate) fn write(bytes: &[u8]) {
    for &byte in bytes {
        write_byte(byte);
    }
}

pub(crate) fn write_byte(byte: u8) {
    if SIFIVE.load(Ordering::Relaxed) {
        while read_sifive(SIFIVE_TXDATA) & SIFIVE_FIFO_FLAG != 0 {
            core::hint::spin_loop();
        }
        write_sifive(SIFIVE_TXDATA, u32::from(byte));
        crate::console::record_output(byte);
        return;
    }
    let line_status = without_provenance::<u8>(register(LINE_STATUS));
    let transmit = without_provenance_mut::<u8>(register(0));

    // SAFETY: The platform maps these byte-wide UART registers. OpenSBI has
    // configured the UART for console output before handing off to us.
    unsafe {
        while line_status.read_volatile() & TX_READY == 0 {
            core::hint::spin_loop();
        }
        transmit.write_volatile(byte);
    }
    crate::console::record_output(byte);
}

pub(crate) fn read_byte() -> Option<u8> {
    if SIFIVE.load(Ordering::Relaxed) {
        // Reading RXDATA consumes a byte unless the FIFO is empty.
        let value = read_sifive(SIFIVE_RXDATA);
        return (value & SIFIVE_FIFO_FLAG == 0).then_some(value as u8);
    }
    if !input_ready() {
        return None;
    }
    let receive = without_provenance::<u8>(register(0));

    // SAFETY: The selected UART has a byte ready in its receive register.
    Some(unsafe { receive.read_volatile() })
}

pub(crate) fn set_receive_interrupt(enabled: bool) {
    if SIFIVE.load(Ordering::Relaxed) {
        write_sifive(SIFIVE_IE, if enabled { SIFIVE_RX_WATERMARK } else { 0 });
        return;
    }
    let interrupt_enable = without_provenance_mut::<u8>(register(INTERRUPT_ENABLE));
    // SAFETY: The UART is mapped in supervisor mode and its divisor latch is closed.
    // Only received data uses interrupts. Output still polls the line status.
    unsafe { interrupt_enable.write_volatile(if enabled { RX_INTERRUPT } else { 0 }) };
}

fn input_ready() -> bool {
    let line_status = without_provenance::<u8>(register(LINE_STATUS));
    // SAFETY: The selected UART exposes a byte-wide status register.
    unsafe { line_status.read_volatile() & RX_READY != 0 }
}

fn read_sifive(offset: usize) -> u32 {
    let address = BASE.load(Ordering::Relaxed) + offset;
    // SAFETY: The selected UART has a mapped, aligned 32-bit register.
    u32::from_le(unsafe { without_provenance::<u32>(address).read_volatile() })
}

fn write_sifive(offset: usize, value: u32) {
    let address = BASE.load(Ordering::Relaxed) + offset;
    // SAFETY: The selected UART has a mapped, aligned 32-bit register.
    unsafe { without_provenance_mut::<u32>(address).write_volatile(value.to_le()) };
}

#[cfg(feature = "qemu-uart-input-test")]
pub(crate) fn wait_for_test_input() {
    while if SIFIVE.load(Ordering::Relaxed) {
        read_sifive(SIFIVE_IP) & SIFIVE_RX_WATERMARK == 0
    } else {
        !input_ready()
    } {
        core::hint::spin_loop();
    }
}
