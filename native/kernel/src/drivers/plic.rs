use clavenar_kernel_portable::fdt::Plic;
use core::ptr::{without_provenance, without_provenance_mut};
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use crate::arch::order_device_accesses;
use crate::drivers::uart;
use crate::memory::{frame::FRAME_SIZE, sv39};

const QEMU_BASE: usize = 0x0c00_0000;
const QEMU_CONTEXT: usize = 1;
const ENABLE_START: usize = 0x2000;
const ENABLE_STRIDE: usize = 0x80;
const CONTEXT_START: usize = 0x20_0000;
const CONTEXT_STRIDE: usize = 0x1000;
const MAX_CONTEXTS: usize = 15_872;

static BASE: AtomicUsize = AtomicUsize::new(QEMU_BASE);
static ENABLE: AtomicUsize =
    AtomicUsize::new(QEMU_BASE + ENABLE_START + ENABLE_STRIDE * QEMU_CONTEXT);
static CONTEXT: AtomicUsize =
    AtomicUsize::new(QEMU_BASE + CONTEXT_START + CONTEXT_STRIDE * QEMU_CONTEXT);
static HANDLE: AtomicU32 = AtomicU32::new(0);
static SOURCES: AtomicU32 = AtomicU32::new(31);

/// # Safety
/// The boot hart configures the firmware's accessible PLIC before interrupt access.
pub(crate) unsafe fn configure(controller: Plic) -> Option<usize> {
    let base = usize::try_from(controller.base).ok()?;
    let bytes = usize::try_from(controller.bytes).ok()?;
    if controller.context >= MAX_CONTEXTS || base == 0 {
        return None;
    }
    let enable = ENABLE_START + ENABLE_STRIDE * controller.context;
    let context = CONTEXT_START + CONTEXT_STRIDE * controller.context;
    if enable + ENABLE_STRIDE > bytes || context + 2 * size_of::<u32>() > bytes {
        return None;
    }
    let enable = base.checked_add(enable)?;
    let context = base.checked_add(context)?;
    if ![base, enable & !(FRAME_SIZE - 1), context]
        .into_iter()
        .all(sv39::supports_mmio_page)
    {
        return None;
    }
    BASE.store(base, Ordering::Relaxed);
    ENABLE.store(enable, Ordering::Relaxed);
    CONTEXT.store(context, Ordering::Relaxed);
    HANDLE.store(controller.handle, Ordering::Relaxed);
    SOURCES.store(controller.sources, Ordering::Relaxed);
    Some(controller.context)
}

pub(crate) fn mmio_pages() -> [usize; 3] {
    [
        BASE.load(Ordering::Relaxed),
        ENABLE.load(Ordering::Relaxed) & !(FRAME_SIZE - 1),
        CONTEXT.load(Ordering::Relaxed),
    ]
}

pub(crate) fn firmware_handle() -> Option<u32> {
    let handle = HANDLE.load(Ordering::Relaxed);
    (handle != 0).then_some(handle)
}

pub(crate) fn supports_source(source: u32) -> bool {
    source != 0 && source <= SOURCES.load(Ordering::Relaxed)
}

pub(crate) fn configure_uart() {
    write(CONTEXT.load(Ordering::Relaxed), 0);
    let enable_base = ENABLE.load(Ordering::Relaxed);
    for bank in 0..=SOURCES.load(Ordering::Relaxed) / 32 {
        write(enable_base + size_of::<u32>() * bank as usize, 0);
    }
    enable(uart::interrupt_source());
}

pub(crate) fn enable(source: u32) {
    if let Some((register, mask)) = enable_bit(source) {
        write(
            BASE.load(Ordering::Relaxed) + size_of::<u32>() * source as usize,
            1,
        );
        write(register, read(register) | mask);
    }
}

pub(crate) fn disable(source: u32) {
    if let Some((register, mask)) = enable_bit(source) {
        write(register, read(register) & !mask);
    }
}

fn enable_bit(source: u32) -> Option<(usize, u32)> {
    supports_source(source).then(|| {
        (
            ENABLE.load(Ordering::Relaxed) + size_of::<u32>() * (source / 32) as usize,
            1 << (source % 32),
        )
    })
}

pub(crate) fn claim() -> u32 {
    read(CONTEXT.load(Ordering::Relaxed) + size_of::<u32>())
}

pub(crate) fn complete(source: u32) {
    // The device must see its acknowledgement before the PLIC accepts completion.
    order_device_accesses();
    write(CONTEXT.load(Ordering::Relaxed) + size_of::<u32>(), source);
}

fn read(register: usize) -> u32 {
    // SAFETY: These registers are aligned and mapped in every supervisor address space.
    unsafe { without_provenance::<u32>(register).read_volatile() }
}

fn write(register: usize, value: u32) {
    // SAFETY: These registers are aligned, mapped and owned by the boot hart.
    unsafe { without_provenance_mut::<u32>(register).write_volatile(value) };
}
