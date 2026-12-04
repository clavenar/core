mod devicetree;
pub(crate) use devicetree::{
    boot_payload, contains_ram, has_double_float, has_vector, is_qemu_virt, select_console,
    select_plic, select_virtio, unix_time_offset, unleashed_ethernet_controller,
    unleashed_network_boot_data, unleashed_sd_controller,
};
pub(crate) mod fpu;
mod interrupt;
pub(super) mod timer;
pub(crate) mod trap;
pub(crate) mod vector;

use core::arch::{asm, global_asm};

// Boot keeps initramfs assets live while recovering journals and starting the scheduler.
// Unoptimized recovery needs extra space for both decoded journal slots.
const SUPERVISOR_STACK_BYTES: usize = if cfg!(debug_assertions) {
    576 * 1024
} else {
    320 * 1024
};

global_asm!(
    include_str!("boot.S"),
    supervisor_stack_bytes = const SUPERVISOR_STACK_BYTES,
);

/// # Safety
/// Called once on the boot hart with the DTB address passed in by OpenSBI.
pub(crate) unsafe fn initialize_timer(dtb: *const u8, qemu_virt: bool) -> Option<u32> {
    // SAFETY: The caller supplies the firmware-owned DTB before paging.
    let timebase = unsafe { devicetree::timebase_hz(dtb) }
        .map(core::num::NonZeroU32::get)
        .or_else(|| qemu_virt.then_some(timer::QEMU_TIMEBASE_HZ))?;
    timer::initialize(timebase);
    Some(timebase)
}

pub(crate) fn stop_before_console(message: &[u8]) -> ! {
    const SBI_DBCN: usize = 0x4442_434e;
    const SBI_WRITE_BYTE: usize = 2;
    const SBI_LEGACY_PUTCHAR: usize = 1;
    const SBI_ERR_NOT_SUPPORTED: isize = -2;
    let mut legacy = false;
    for &byte in message {
        if !legacy {
            let error: isize;
            // SAFETY: SBI DBCN writes the byte in a0 and returns its status in a0 and a1.
            unsafe {
                asm!(
                    "ecall", inlateout("a0") usize::from(byte) => error, lateout("a1") _,
                    in("a6") SBI_WRITE_BYTE, in("a7") SBI_DBCN, options(nostack),
                );
            }
            if error == 0 {
                continue;
            }
            if error != SBI_ERR_NOT_SUPPORTED {
                break;
            }
            legacy = true;
        }
        // SAFETY: The legacy SBI call takes the byte in a0.
        unsafe {
            asm!(
                "ecall", inlateout("a0") usize::from(byte) => _, in("a7") SBI_LEGACY_PUTCHAR,
                options(nostack),
            );
        }
    }
    idle();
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
