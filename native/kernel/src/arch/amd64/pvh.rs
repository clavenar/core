//! QEMU passes Xen's hvm_start_info and E820-style memory map in low memory.
use super::boot::{BootInfo, ModuleRange, records};
use clavenar_kernel_portable::memory_map::{MemoryMap, REGION_BYTES};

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

#[repr(C)]
struct Module {
    address: u64,
    size: u64,
    cmdline: u64,
    reserved: u64,
}

/// The caller passes the PVH entry register while the loader data is still mapped.
pub(super) unsafe fn from_loader(address: usize) -> Option<BootInfo> {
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
    let module = match start.modules {
        0 => Ok(None),
        1 => unsafe { records::<u8>(start.modlist, size_of::<Module>()) }
            .map(|bytes| {
                // Qboot writes this record on its 32-bit stack. Its fields can
                // be four-byte aligned, so borrow only the checked bytes.
                let module = unsafe { bytes.as_ptr().cast::<Module>().read_unaligned() };
                Some(ModuleRange {
                    address: module.address,
                    size: module.size,
                })
            })
            .ok_or(()),
        _ => Err(()),
    };
    Some(BootInfo { regions, module })
}
