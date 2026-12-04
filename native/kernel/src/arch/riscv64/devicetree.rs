use clavenar_kernel_portable::fdt::{DeviceTree, HEADER_BYTES, declared_size};
use core::num::NonZeroU32;
use core::ops::Range;
use core::{ptr, slice};
use sha2::{Digest, Sha256};

use crate::drivers::{
    gem::FrameCheck,
    plic, rtc, uart,
    virtio::{configure_mmio, rng::NetSeeds},
};

/// # Safety
/// The pointer must be null or refer to the firmware's complete readable DTB.
pub(crate) unsafe fn is_qemu_virt(blob: *const u8) -> bool {
    // SAFETY: Firmware provides the readable DTB.
    unsafe { firmware_tree(blob) }.is_some_and(|tree| tree.is_qemu_virt())
}

/// # Safety
/// The boot hart supplies its complete readable firmware DTB.
pub(crate) unsafe fn has_double_float(blob: *const u8, hart: usize) -> bool {
    // SAFETY: Firmware provides the readable DTB.
    unsafe { firmware_tree(blob) }
        .and_then(|tree| tree.hart_has_double_float(hart as u64))
        .unwrap_or(false)
}

/// # Safety
/// The boot hart supplies its complete readable firmware DTB.
pub(crate) unsafe fn has_vector(blob: *const u8, hart: usize) -> bool {
    // SAFETY: Firmware provides the readable DTB.
    unsafe { firmware_tree(blob) }
        .and_then(|tree| tree.hart_has_vector(hart as u64))
        .unwrap_or(false)
}

/// # Safety
/// The pointer must be null or refer to the firmware's readable DTB in physical
/// memory. The firmware supplies the backing bytes named by the header.
pub(super) unsafe fn timebase_hz(blob: *const u8) -> Option<NonZeroU32> {
    // SAFETY: The caller supplies the complete firmware DTB.
    let tree = unsafe { firmware_tree(blob) }?;
    let value = tree.property(b"cpus", b"timebase-frequency")?;
    NonZeroU32::new(u32::from_be_bytes(value.try_into().ok()?))
}

/// # Safety
/// The pointer must be null or refer to the firmware's complete readable DTB.
pub(crate) unsafe fn contains_ram(blob: *const u8, range: Range<usize>) -> bool {
    // SAFETY: The caller supplies the complete firmware DTB.
    unsafe { firmware_tree(blob) }
        .is_some_and(|tree| tree.contains_ram(range.start as u64, range.end as u64))
}

/// # Safety
/// The boot hart supplies a readable DTB before configuring devices.
pub(crate) unsafe fn select_plic(blob: *const u8, hart: usize) -> Option<usize> {
    // SAFETY: Firmware provides the readable DTB.
    let tree = unsafe { firmware_tree(blob) }?;
    let preferred = tree.console_uart().map(|console| console.interrupt_parent);
    let controller = tree.plic(hart as u64, preferred)?;
    // SAFETY: The reported PLIC belongs to the boot hart and is accessible before paging.
    unsafe { plic::configure(controller) }
}

/// # Safety
/// The firmware owns a readable DTB and initialized its console. Call once
/// on the boot hart before touching UART registers or enabling paging.
pub(crate) unsafe fn select_console(blob: *const u8) -> Option<()> {
    // SAFETY: The caller supplies the complete firmware DTB.
    let tree = unsafe { firmware_tree(blob) }?;
    let console = tree.console_uart()?;
    if console.interrupt_parent != plic::firmware_handle()? {
        return None;
    }
    // SAFETY: The firmware provided the initialized UART and its accessible registers.
    unsafe { uart::configure(console) }
}

/// # Safety
/// The boot hart supplies a readable DTB describing accessible VirtIO registers.
pub(crate) unsafe fn select_virtio(blob: *const u8) -> Option<()> {
    // SAFETY: Firmware provides the DTB and its accessible MMIO windows.
    let tree = unsafe { firmware_tree(blob) }?;
    let controller = plic::firmware_handle()?;
    // SAFETY: The chosen windows use the platform PLIC.
    unsafe { configure_mmio(&tree, controller) }
}

/// # Safety
/// The boot hart supplies a readable DTB describing accessible SPI registers.
pub(crate) unsafe fn unleashed_sd_controller(blob: *const u8) -> Option<usize> {
    // SAFETY: Firmware provides the readable DTB and its accessible MMIO windows.
    usize::try_from(unsafe { firmware_tree(blob) }?.unleashed_sd_controller()?).ok()
}

/// Firmware settings for the board's GEM.
pub(crate) struct UnleashedEthernet {
    pub(crate) base: usize,
    pub(crate) check: Option<FrameCheck>,
    pub(crate) network: bool,
    pub(crate) interrupt: Option<u32>,
}

/// # Safety
/// The boot hart supplies a readable DTB describing accessible Ethernet registers.
pub(crate) unsafe fn unleashed_ethernet_controller(blob: *const u8) -> Option<UnleashedEthernet> {
    // SAFETY: Firmware provides the readable DTB and its accessible MMIO windows.
    let tree = unsafe { firmware_tree(blob) }?;
    let (base, bytes) = tree.unleashed_ethernet_controller()?;
    let arguments = tree
        .property(b"chosen", b"bootargs")
        .and_then(|arguments| arguments.strip_suffix(b"\0"))
        .filter(|arguments| !arguments.contains(&0));
    let enabled = |property: &[u8], option: &[u8]| {
        tree.property(b"chosen", property) == Some(b"")
            || arguments.is_some_and(|arguments| {
                arguments
                    .split(u8::is_ascii_whitespace)
                    .any(|arg| arg == option)
            })
    };
    let check = if bytes < 0x298 {
        None
    } else if enabled(b"clavenar,gem-loopback", b"clavenar.gem-loopback") {
        Some(FrameCheck::Loopback)
    } else if enabled(b"clavenar,gem-peer-check", b"clavenar.gem-peer-check") {
        Some(FrameCheck::Peer)
    } else {
        None
    };
    let network = bytes >= 0x298
        && check.is_none()
        && enabled(b"clavenar,gem-network", b"clavenar.gem-network");
    let interrupt = plic::firmware_handle()
        .and_then(|plic| tree.unleashed_ethernet_interrupt(plic))
        .filter(|&source| plic::supports_source(source) && source != uart::interrupt_source());
    Some(UnleashedEthernet {
        base: usize::try_from(base).ok()?,
        check,
        network,
        interrupt,
    })
}

/// Consume the board firmware's initial entropy and optional wall clock.
///
/// # Safety
/// The boot hart owns the complete DTB. Its seed property, if admitted as
/// usable RAM, must be writable and accessible only to the boot hart.
pub(crate) unsafe fn unleashed_network_boot_data(blob: *mut u8) -> (NetSeeds, Option<i64>) {
    let (seed, time_offset) = {
        // SAFETY: Firmware provides the readable DTB and this hart owns it.
        let Some(tree) = (unsafe { firmware_tree(blob) }) else {
            return (NetSeeds::default(), None);
        };
        let seed = tree.property(b"chosen", b"rng-seed").and_then(|bytes| {
            let start = bytes.as_ptr().addr();
            let end = start.checked_add(bytes.len())?;
            if !(32..=256).contains(&bytes.len())
                || !tree.contains_ram(start as u64, end as u64)
                || bytes.iter().all(|&byte| byte == 0)
            {
                return None;
            }
            let transport = Sha256::new()
                .chain_update(b"Clavenar GEM transport seed\0")
                .chain_update(bytes)
                .finalize();
            let crypto = Sha256::new()
                .chain_update(b"Clavenar GEM cryptographic seed\0")
                .chain_update(bytes)
                .finalize();
            let seeds = NetSeeds {
                transport: u64::from_le_bytes(transport[..size_of::<u64>()].try_into().unwrap()),
                crypto: Some(crypto.into()),
            };
            Some((start - blob.addr()..end - blob.addr(), seeds))
        });
        let time_offset = tree
            .property(b"chosen", b"clavenar,unix-time-offset-ns")
            .and_then(|value| Some(i64::from_be_bytes(value.try_into().ok()?)))
            .filter(|&value| value > 0);
        (seed, time_offset)
    };
    let seeds = seed.map_or_else(NetSeeds::default, |(offsets, seeds)| {
        for offset in offsets {
            // SAFETY: The DTB borrow ended. These offsets are exclusively owned RAM.
            unsafe { blob.add(offset).write_volatile(0) };
        }
        seeds
    });
    (seeds, time_offset)
}

/// # Safety
/// The boot hart supplies a readable DTB describing accessible clock registers.
pub(crate) unsafe fn unix_time_offset(blob: *const u8) -> Option<i64> {
    // SAFETY: Firmware provides the readable DTB.
    let tree = unsafe { firmware_tree(blob) }?;
    let base = usize::try_from(tree.goldfish_rtc()?).ok()?;
    // SAFETY: The firmware advertises both aligned Goldfish time registers.
    unsafe { rtc::monotonic_offset(base) }
}

/// # Safety
/// The firmware DTB and its admitted initramfs range must be readable in
/// physical memory. Call before enabling paging.
pub(crate) unsafe fn boot_payload<'a>(blob: *const u8, capacity: usize) -> Option<&'a [u8]> {
    // SAFETY: The caller supplies the complete firmware DTB.
    let tree = unsafe { firmware_tree(blob) }?;
    let payload = tree.initramfs()?;
    let start = usize::try_from(payload.start).ok()?;
    let end = usize::try_from(payload.end).ok()?;
    let length = end.checked_sub(start)?;
    let dtb_end = blob.addr().checked_add(tree.total_bytes())?;
    unsafe extern "C" {
        static __kernel_end: u8;
    }
    if start < (&raw const __kernel_end).addr()
        || start < dtb_end && blob.addr() < end
        || !(1..=capacity).contains(&length)
    {
        return None;
    }
    // SAFETY: Firmware supplied readable RAM outside the kernel and device tree.
    Some(unsafe { slice::from_raw_parts(ptr::with_exposed_provenance(start), length) })
}

/// The firmware owns a readable DTB covering its declared extent.
unsafe fn firmware_tree<'a>(blob: *const u8) -> Option<DeviceTree<'a>> {
    if blob.is_null() || !blob.addr().is_multiple_of(8) {
        return None;
    }
    // SAFETY: The firmware supplies a readable DTB before paging is enabled.
    let header = unsafe { slice::from_raw_parts(blob, HEADER_BYTES) };
    let total = declared_size(header)?;
    blob.addr().checked_add(total)?;
    // SAFETY: The caller guarantees the firmware DTB covers its declared extent.
    DeviceTree::new(unsafe { slice::from_raw_parts(blob, total) })
}
