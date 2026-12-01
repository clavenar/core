use super::pvh::MemoryMap;
use clavenar_kernel_portable::frame::{Frame, FrameAllocator};
use core::arch::asm;

// The loader reserves these frames as part of the kernel's writable segment.
static mut BOOT_FRAMES: [Frame; 96] = [const { Frame::zeroed() }; 96];

/// Called once with exclusive ownership of the boot CPU and frame pool.
pub(super) unsafe fn boot_allocator(map: &MemoryMap) -> Option<FrameAllocator<'static>> {
    let pool = &raw mut BOOT_FRAMES;
    let start = pool.addr();
    let end = start.checked_add(size_of::<[Frame; 96]>())?;
    if !map.contains_ram(start, end) {
        return None;
    }
    Some(FrameAllocator::new(unsafe { &mut *pool }))
}

/// Installs an allocator-owned PML4 retaining the bootstrap identity map.
pub(super) fn install_root(frames: &mut FrameAllocator<'_>) -> Option<usize> {
    unsafe extern "C" {
        static bootstrap_pdpt: u8;
    }
    let root = frames.allocate_zeroed()?;
    root.words_mut()[0] = (&raw const bootstrap_pdpt).addr() as u64 | 3;
    let address = root.address();
    // SAFETY: The new root maps the current code, stack and all boot data.
    unsafe { asm!("mov cr3, {}", in(reg) address, options(nostack, preserves_flags)) };
    Some(address)
}
