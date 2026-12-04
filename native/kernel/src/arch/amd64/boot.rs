//! Firmware-independent boot memory and payload on the AMD64 bootstrap map.
use crate::drivers::virtio::BootMmio;
use clavenar_kernel_portable::memory_map::MemoryMap;
use core::{mem, slice};

pub(super) const BOOT_MAPPING_END: usize = 1 << 30;

// The boot loader supplies initialized and immutable records in ordinary RAM.
// Check their entire extent before borrowing through the bootstrap identity map.
pub(super) unsafe fn records<T>(address: u64, count: usize) -> Option<&'static [T]> {
    let start = usize::try_from(address).ok()?;
    let end = start.checked_add(count.checked_mul(mem::size_of::<T>())?)?;
    if start == 0 || !start.is_multiple_of(mem::align_of::<T>()) || end > BOOT_MAPPING_END {
        return None;
    }
    Some(unsafe { slice::from_raw_parts(start as *const T, count) })
}

#[derive(Clone, Copy)]
pub(super) struct ModuleRange {
    pub(super) address: u64,
    pub(super) size: u64,
}

pub(super) struct BootInfo {
    pub(super) regions: MemoryMap<'static>,
    pub(super) module: Result<Option<ModuleRange>, ()>,
    pub(super) pci_enabled: bool,
    pub(super) rtc_present: bool,
    pub(super) mmio: BootMmio,
}

impl BootInfo {
    pub(super) fn payload(&self) -> Result<Option<&[u8]>, ()> {
        let Some(module) = self.module? else {
            return Ok(None);
        };
        let size = usize::try_from(module.size).map_err(|_| ())?;
        let start = usize::try_from(module.address).map_err(|_| ())?;
        if size == 0
            || size > crate::boot_files::MAX_BOOT_PAYLOAD_BYTES
            || !self.contains_ram(start, start.checked_add(size).ok_or(())?)
        {
            return Err(());
        }
        // SAFETY: The firmware adapter supplies a validated module range in the boot map.
        unsafe { records::<u8>(module.address, size) }
            .map(Some)
            .ok_or(())
    }

    pub(super) fn overlaps_ram(&self, start: usize, end: usize) -> bool {
        self.regions.overlaps_ram(start as u64, end as u64)
    }

    pub(super) fn contains_ram(&self, start: usize, end: usize) -> bool {
        self.regions.contains_ram(start as u64, end as u64)
    }

    pub(super) fn usable_bytes(&self) -> Option<u64> {
        self.regions.usable_bytes()
    }
}
