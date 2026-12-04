//! AMD64 adapter for GRUB Multiboot2 after firmware boot services exit.

use super::boot::{BootInfo, ModuleRange, records};
use crate::drivers::virtio::BootMmio;
use clavenar_kernel_portable::multiboot2::{MAX_INFORMATION_BYTES, Module, parse};

// This is the Multiboot2 entry magic from the boot loader, forwarded by entry.S.
pub(super) const MAGIC: u32 = 0x36d7_6289;

/// The caller passes the boot-information address while the bootstrap map is active.
pub(super) unsafe fn from_loader(address: usize) -> Option<BootInfo> {
    if !address.is_multiple_of(8) {
        return None;
    }
    let header = unsafe { records::<u32>(address as u64, 2)? };
    let size = usize::try_from(header[0]).ok()?;
    if !(16..=MAX_INFORMATION_BYTES).contains(&size) {
        return None;
    }
    let bytes = unsafe { records::<u8>(address as u64, size)? };
    let information = parse(bytes)?;
    let module = match information.module {
        Module::Absent => Ok(None),
        Module::Ready { address, length } => Ok(Some(ModuleRange {
            address: address.into(),
            size: length.into(),
        })),
        Module::Rejected => Err(()),
    };
    Some(BootInfo {
        regions: information.memory,
        module,
        pci_enabled: true,
        rtc_present: true,
        mmio: BootMmio::empty(),
    })
}
