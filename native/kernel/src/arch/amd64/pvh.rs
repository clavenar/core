//! QEMU passes Xen's hvm_start_info and E820-style memory map in low memory.
use clavenar_kernel_portable::memory_map::{MemoryMap, REGION_BYTES};
use core::{mem, slice};

const BOOT_MAPPING_END: usize = 1 << 30;
const START_MAGIC: u32 = 0x336e_c578;

#[repr(C)]
struct StartInfo {
    magic: u32,
    version: u32,
    flags: u32,
    modules: u32,
    modlist: u64,
    cmdline: u64,
    rsdp: u64,
    memory_map: u64,
    memory_count: u32,
    reserved: u32,
}

// The PVH loader supplies initialized and immutable records in ordinary RAM.
// Check their entire extent before borrowing through the bootstrap identity map.
unsafe fn records<T>(address: u64, count: usize) -> Option<&'static [T]> {
    let start = usize::try_from(address).ok()?;
    let end = start.checked_add(count.checked_mul(mem::size_of::<T>())?)?;
    if start == 0 || !start.is_multiple_of(mem::align_of::<T>()) || end > BOOT_MAPPING_END {
        return None;
    }
    Some(unsafe { slice::from_raw_parts(start as *const T, count) })
}

#[repr(C)]
struct Module {
    address: u64,
    size: u64,
    cmdline: u64,
    reserved: u64,
}

pub(super) struct BootInfo {
    start: &'static StartInfo,
    regions: MemoryMap<'static>,
}

impl BootInfo {
    /// The caller must pass the unmodified PVH entry register.
    pub(super) unsafe fn from_loader(address: usize) -> Option<Self> {
        let start = unsafe { records::<StartInfo>(address as u64, 1)? }.first()?;
        if start.magic != START_MAGIC || start.version < 1 || start.memory_count == 0 {
            return None;
        }
        let bytes = (start.memory_count as usize).checked_mul(REGION_BYTES)?;
        if !start.memory_map.is_multiple_of(8) {
            return None;
        }
        let entries = unsafe { records::<u8>(start.memory_map, bytes)? };
        let regions = MemoryMap::new(entries, REGION_BYTES)?;
        Some(Self { start, regions })
    }

    /// Borrow the single direct-boot module while the bootstrap map is active.
    pub(super) fn payload(&self) -> Result<Option<&[u8]>, ()> {
        match self.start.modules {
            0 => return Ok(None),
            1 => {}
            _ => return Err(()),
        }
        // SAFETY: from_loader validated the loader header; records checks each extent.
        let module = unsafe { records::<Module>(self.start.modlist, 1) }
            .ok_or(())?
            .first()
            .ok_or(())?;
        let size = usize::try_from(module.size).map_err(|_| ())?;
        let start = usize::try_from(module.address).map_err(|_| ())?;
        if size == 0
            || size > crate::boot_files::MAX_BOOT_PAYLOAD_BYTES
            || !self.contains_ram(start, start.checked_add(size).ok_or(())?)
        {
            return Err(());
        }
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
