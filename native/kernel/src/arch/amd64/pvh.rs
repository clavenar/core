//! QEMU passes Xen's hvm_start_info and E820-style memory map in low memory.
use super::boot::{BOOT_MAPPING_END, BootInfo, ModuleRange, records};
use crate::drivers::virtio::{MICROVM_MMIO_PAGE, microvm_slots};
use clavenar_kernel_portable::frame::FRAME_SIZE;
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
    let mut boot = BootInfo {
        regions,
        module,
        microvm_slots: 0,
    };
    if !boot.overlaps_ram(MICROVM_MMIO_PAGE, MICROVM_MMIO_PAGE + FRAME_SIZE) {
        // SAFETY: The loader's command line is still in the boot identity map.
        boot.microvm_slots = unsafe { read_microvm_slots(&boot, start.cmdline) }.unwrap_or(0);
    }
    Some(boot)
}

unsafe fn read_microvm_slots(boot: &BootInfo, address: u64) -> Option<u8> {
    const MAX_COMMAND_LINE_BYTES: usize = 1024;
    // Qboot allocates the command line in its low-memory ACPI NVS arena.
    const QBOOT_DATA: core::ops::Range<usize> = 0xd_0000..0xf_0000;
    let start = usize::try_from(address).ok()?;
    let end = start
        .checked_add(MAX_COMMAND_LINE_BYTES)?
        .min(BOOT_MAPPING_END);
    for current in start..end {
        let firmware_data = QBOOT_DATA.contains(&start)
            && current < QBOOT_DATA.end
            && boot
                .regions
                .contains_acpi_nvs(address, (current + 1) as u64);
        if !boot.contains_ram(start, current + 1) && !firmware_data {
            return None;
        }
        // SAFETY: The prefix through this byte is inside approved boot memory.
        if unsafe { records::<u8>(current as u64, 1)? }[0] == 0 {
            let bytes = unsafe { records::<u8>(address, current - start)? };
            return microvm_slots(core::str::from_utf8(bytes).ok()?);
        }
    }
    None
}
