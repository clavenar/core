mod devicetree;
pub(crate) use devicetree::{
    boot_payload, contains_ram, select_console, select_plic, select_virtio, unix_time_offset,
};
mod interrupt;
pub(super) mod timer;
pub(crate) mod trap;

use core::arch::{asm, global_asm};

// Unoptimized scheduler initialization needs additional stack space.
const SUPERVISOR_STACK_BYTES: usize = if cfg!(debug_assertions) {
    192 * 1024
} else {
    160 * 1024
};

global_asm!(
    include_str!("boot.S"),
    supervisor_stack_bytes = const SUPERVISOR_STACK_BYTES,
);

/// # Safety
/// Called once on the boot hart with the DTB address passed in by OpenSBI.
pub(crate) unsafe fn initialize_timer(dtb: *const u8) -> u32 {
    // SAFETY: The caller supplies the firmware-owned DTB before paging.
    let timebase = unsafe { devicetree::timebase_hz(dtb) };
    timer::initialize(timebase)
}

pub(crate) fn order_device_accesses() {
    // SAFETY: This orders coherent DMA memory and MMIO accesses on the RV64 hart.
    unsafe { asm!("fence iorw, iorw", options(nostack)) };
}

pub(crate) fn idle() -> ! {
    timer::cancel();
    interrupt::disable(interrupt::EXTERNAL);
    loop {
        // SAFETY: WFI is available in supervisor mode on this target and
        // does not access memory or modify the stack.
        unsafe { asm!("wfi", options(nomem, nostack)) };
    }
}
